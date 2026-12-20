// LanProxy overlay: status and on/off for the lanproxy-nx sysmodule,
// through its lanp:ctl service (native/ctl/lanproxy_ctl.h).
// Derived from tailscale-nx's overlay (GPL-2.0).
#define TESLA_INIT_IMPL
#include <tesla.hpp>

#include <atomic>
#include <cstdio>
#include <cstring>

#include "lanproxy_ctl.h"
#include "proxy_addr.hpp"

namespace {

    // Atmosphère's sm makes a request for an unregistered service wait, so
    // check existence first (the sysmodule may not be running).
    bool ServiceExists(const char *name) {
        u8 has = 0;
        const SmServiceName sn = smEncodeName(name);
        Result rc = 0;
        tsl::hlp::doWithSmSession([&] { rc = tipcDispatchInOut(smGetServiceSessionTipc(), 65100, sn, has); });
        return R_SUCCEEDED(rc) && (has & 1);
    }

    namespace ctl {

        struct Snapshot {
            bool have = false;
            bool status_ok = false;
            LanproxyCtlStatus status = {};
        };

        Thread g_thread;
        bool g_started = false;
        UEvent g_wake;
        Mutex g_mutex;
        Snapshot g_snap;
        std::atomic<int> g_set_enabled{-1};
        Mutex g_proxy_mutex;
        char g_set_proxy[64] = {};       // pending SetProxy text, empty: none
        std::atomic<bool> g_proxy_pending{false};
        std::atomic<int> g_proxy_result{-1};  // -1 none, 0 failed, 1 saved
        std::atomic<bool> g_quit{false};
        std::atomic<bool> g_wanted{true};

        void Main(void *) {
            Service session = {};
            bool open = false;
            while (!g_quit) {
                if (!g_wanted) {
                    if (open) {
                        serviceClose(&session);
                        open = false;
                    }
                } else if (!open) {
                    bool ok = false;
                    tsl::hlp::doWithSmSession([&] {
                        ok = ServiceExists(LANPROXY_CTL_SERVICE) &&
                             R_SUCCEEDED(smGetService(&session, LANPROXY_CTL_SERVICE));
                    });
                    open = ok;
                }
                Snapshot s;
                s.have = open;
                if (open) {
                    const int want = g_set_enabled.exchange(-1);
                    if (want >= 0) {
                        LanproxyCtlSetEnabled in = {static_cast<uint32_t>(want)};
                        u32 ok = 0;
                        serviceDispatchInOut(&session, 1, in, ok);
                    }
                    if (g_proxy_pending.exchange(false)) {
                        LanproxyCtlSetProxy in = {};
                        mutexLock(&g_proxy_mutex);
                        std::snprintf(in.text, sizeof in.text, "%s", g_set_proxy);
                        mutexUnlock(&g_proxy_mutex);
                        u32 ok = 0;
                        const Result rc = serviceDispatchInOut(&session, 2, in, ok);
                        g_proxy_result = (R_SUCCEEDED(rc) && ok) ? 1 : 0;
                    }
                    s.status_ok = R_SUCCEEDED(serviceDispatchOut(&session, 0, s.status));
                    if (!s.status_ok) {
                        serviceClose(&session);
                        open = false;
                        s.have = false;
                    }
                }
                mutexLock(&g_mutex);
                g_snap = s;
                mutexUnlock(&g_mutex);
                waitSingle(waiterForUEvent(&g_wake), 500'000'000ull);
            }
            if (open) serviceClose(&session);
        }

        void Wake() { ueventSignal(&g_wake); }

        void Start() {
            ueventCreate(&g_wake, true);
            mutexInit(&g_mutex);
            mutexInit(&g_proxy_mutex);
            g_started = R_SUCCEEDED(threadCreate(&g_thread, Main, nullptr, nullptr, 0x4000, 0x2C, -2)) &&
                        R_SUCCEEDED(threadStart(&g_thread));
        }

        void Finish() {
            if (!g_started) return;
            g_quit = true;
            Wake();
            if (R_SUCCEEDED(waitSingleHandle(g_thread.handle, 1'000'000'000ull))) threadClose(&g_thread);
        }

        Snapshot Get() {
            mutexLock(&g_mutex);
            const Snapshot s = g_snap;
            mutexUnlock(&g_mutex);
            return s;
        }

    }  // namespace ctl

    // Built-in IP:port editor (swkbd does not open from an overlay applet).
    // Left/right picks a field, up/down adjusts it (hold to repeat, faster
    // the longer it is held), ZL/ZR -/+100 and X/Y -/+1000 on the port,
    // A sends SetProxy and returns, B cancels.
    class EditGui : public tsl::Gui {
        public:
            EditGui(const uint8_t ipv4[4], uint16_t port) {
                for (int i = 0; i < 4; i++) m_fields[i] = ipv4[i];
                m_fields[4] = port;
            }

            tsl::elm::Element *createUI() override {
                auto *frame = new tsl::elm::OverlayFrame("LanProxy", "Edit proxy");
                auto *list = new tsl::elm::List();
                const char *names[5] = {"IP segment 1", "IP segment 2", "IP segment 3", "IP segment 4", "Port"};
                for (int i = 0; i < 5; i++) {
                    m_items[i] = new tsl::elm::ListItem(names[i], "");
                    list->addItem(m_items[i]);
                }
                m_preview = new tsl::elm::ListItem("Proxy", "");
                list->addItem(m_preview);
                list->addItem(new tsl::elm::ListItem("Left/Right", "choose field"));
                list->addItem(new tsl::elm::ListItem("Up/Down (hold)", "+1 / -1"));
                list->addItem(new tsl::elm::ListItem("ZL/ZR, X/Y", "port -/+100, -/+1000"));
                list->addItem(new tsl::elm::ListItem("A / B", "save / cancel"));
                frame->setContent(list);
                Refresh();
                return frame;
            }

            bool handleInput(u64 keysDown, u64 keysHeld, const HidTouchState &, HidAnalogStickState,
                             HidAnalogStickState) override {
                if (keysDown & HidNpadButton_B) {
                    tsl::goBack();
                    return true;
                }
                if (keysDown & HidNpadButton_A) {
                    char text[64];
                    std::snprintf(text, sizeof text, "%d.%d.%d.%d:%d", m_fields[0], m_fields[1], m_fields[2],
                                  m_fields[3], m_fields[4]);
                    mutexLock(&ctl::g_proxy_mutex);
                    std::snprintf(ctl::g_set_proxy, sizeof ctl::g_set_proxy, "%s", text);
                    mutexUnlock(&ctl::g_proxy_mutex);
                    ctl::g_proxy_result = -1;
                    ctl::g_proxy_pending = true;
                    ctl::Wake();
                    tsl::goBack();
                    return true;
                }
                if (keysDown & (HidNpadButton_AnyLeft | HidNpadButton_AnyRight)) {
                    m_sel = (m_sel + ((keysDown & HidNpadButton_AnyRight) ? 1 : 4)) % 5;
                    requestFocus(m_items[m_sel], tsl::FocusDirection::None, false);
                    Refresh();
                    return true;
                }
                if (keysDown & (HidNpadButton_ZL | HidNpadButton_ZR | HidNpadButton_X | HidNpadButton_Y)) {
                    int delta = 0;
                    if (keysDown & HidNpadButton_ZL) delta -= 100;
                    if (keysDown & HidNpadButton_ZR) delta += 100;
                    if (keysDown & HidNpadButton_X) delta -= 1000;
                    if (keysDown & HidNpadButton_Y) delta += 1000;
                    Adjust(4, delta);  // port shortcuts, wherever the cursor is
                    return true;
                }
                // Up/down: one step on press, then hold-to-repeat with
                // acceleration (every 4 frames after 20, every 2 after 70).
                const int dir = (keysHeld & HidNpadButton_AnyUp) ? 1 : (keysHeld & HidNpadButton_AnyDown) ? -1 : 0;
                if (dir == 0) {
                    m_hold = 0;
                    m_hold_dir = 0;
                    return false;
                }
                if (dir != m_hold_dir) {
                    m_hold_dir = dir;
                    m_hold = 0;
                }
                const bool step = (keysDown & (HidNpadButton_AnyUp | HidNpadButton_AnyDown)) || m_hold == 0 ||
                                  (m_hold > 20 && m_hold % (m_hold > 70 ? 2 : 4) == 0);
                if (step) Adjust(m_sel, dir * (m_hold > 130 ? 5 : 1));
                m_hold++;
                return true;  // consumed: list focus must not move
            }

        private:
            void Adjust(int field, int delta) {
                const int hi = field < 4 ? 255 : 65535;
                int v = m_fields[field] + delta;
                if (v < 0) v = 0;
                if (v > hi) v = hi;
                if (field == 4 && v < 1) v = 1;
                m_fields[field] = v;
                Refresh();
            }

            void Refresh() {
                for (int i = 0; i < 5; i++) {
                    char buf[32];
                    std::snprintf(buf, sizeof buf, "%s%d%s", i == m_sel ? "< " : "", m_fields[i],
                                  i == m_sel ? " >" : "");
                    m_items[i]->setValue(buf);
                }
                char buf[64];
                std::snprintf(buf, sizeof buf, "%d.%d.%d.%d:%d", m_fields[0], m_fields[1], m_fields[2], m_fields[3],
                              m_fields[4]);
                m_preview->setValue(buf);
            }

            int m_fields[5];
            int m_sel = 0;
            int m_hold = 0;
            int m_hold_dir = 0;
            tsl::elm::ListItem *m_items[5] = {};
            tsl::elm::ListItem *m_preview = nullptr;
    };

    class MainGui : public tsl::Gui {
        public:
            tsl::elm::Element *createUI() override {
                auto *frame = new tsl::elm::OverlayFrame("LanProxy", "lanproxy-nx 0.1.3");
                auto *list = new tsl::elm::List();
                m_status = new tsl::elm::ListItem("Status", "");
                list->addItem(m_status);
                m_proxy = new tsl::elm::ListItem("Proxy (A to edit)", "");
                m_proxy->setClickListener([](u64 keys) {
                    if (!(keys & HidNpadButton_A)) return false;
                    uint8_t ipv4[4] = {192, 168, 1, 1};
                    uint16_t port = 7897;
                    const ctl::Snapshot snap = ctl::Get();
                    if (snap.have && snap.status_ok && snap.status.state != LANPROXY_STATE_NO_PROXY) {
                        for (int i = 0; i < 4; i++) ipv4[i] = snap.status.proxy_ipv4[i];
                        port = snap.status.proxy_port;
                    }
                    tsl::changeTo<EditGui>(ipv4, port);
                    return true;
                });
                list->addItem(m_proxy);
                m_toggle = new tsl::elm::ToggleListItem("Capture homebrew TCP", false);
                m_toggle->setStateChangedListener([](bool on) {
                    ctl::g_set_enabled = on ? 1 : 0;
                    ctl::Wake();
                });
                list->addItem(m_toggle);
                m_counts = new tsl::elm::ListItem("Proxied / failed / direct", "");
                list->addItem(m_counts);
                list->addItem(new tsl::elm::ListItem("UDP", "direct"));
                frame->setContent(list);
                Refresh();
                return frame;
            }

            void update() override {
                if (++m_frames % 30 != 0) return;
                Refresh();
            }

        private:
            void Refresh() {
                const int result = ctl::g_proxy_result.exchange(-1);
                if (result >= 0) {
                    m_proxy->setValue(result ? "saved" : "save failed");
                    m_msg_frames = 180;
                }
                if (m_msg_frames > 0) m_msg_frames -= 30;
                const ctl::Snapshot s = ctl::Get();
                if (!s.have || !s.status_ok) {
                    m_status->setValue("sysmodule not running");
                    m_proxy->setValue("-");
                    m_counts->setValue("-");
                    return;
                }
                const LanproxyCtlStatus &st = s.status;
                m_status->setValue(st.state == LANPROXY_STATE_ON    ? "on"
                                   : st.state == LANPROXY_STATE_OFF ? "off"
                                                                    : "no proxy configured");
                char buf[64];
                if (m_msg_frames > 0) {
                    // keep the invalid-input message up
                } else if (st.state == LANPROXY_STATE_NO_PROXY) {
                    m_proxy->setValue("press A to set");
                } else {
                    std::snprintf(buf, sizeof buf, "%u.%u.%u.%u:%u", st.proxy_ipv4[0], st.proxy_ipv4[1], st.proxy_ipv4[2],
                                  st.proxy_ipv4[3], st.proxy_port);
                    m_proxy->setValue(buf);
                }
                if (m_toggle->getState() != (st.state == LANPROXY_STATE_ON) && ctl::g_set_enabled.load() < 0) {
                    m_toggle->setState(st.state == LANPROXY_STATE_ON);
                }
                std::snprintf(buf, sizeof buf, "%u / %u / %u", st.proxied, st.failed, st.direct);
                m_counts->setValue(buf);
            }

            tsl::elm::ListItem *m_status = nullptr;
            tsl::elm::ListItem *m_proxy = nullptr;
            tsl::elm::ToggleListItem *m_toggle = nullptr;
            tsl::elm::ListItem *m_counts = nullptr;
            u32 m_frames = 0;
            int m_msg_frames = 0;
    };

    class LanProxyOverlay : public tsl::Overlay {
        public:
            void initServices() override { ctl::Start(); }
            void exitServices() override { ctl::Finish(); }
            std::unique_ptr<tsl::Gui> loadInitialGui() override { return initially<MainGui>(); }
    };

}  // namespace

int main(int argc, char **argv) {
    return tsl::loop<LanProxyOverlay>(argc, argv);
}
