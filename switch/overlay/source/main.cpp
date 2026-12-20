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
                        serviceDispatchInOut(&session, 2, in, ok);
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

    // System keyboard for "a.b.c.d:port" (number pad with . and : keys).
    // Runs on the GUI thread from the click listener; the ctl thread only
    // dispatches afterwards, so a slow typist never blocks status polls
    // from being queued (they resume when the keyboard closes).
    // Returns false on cancel.
    bool EditProxyText(char *buf, size_t cap) {
        SwkbdConfig kbd;
        if (R_FAILED(swkbdCreate(&kbd, 0))) return false;
        swkbdConfigMakePresetDefault(&kbd);
        swkbdConfigSetType(&kbd, SwkbdType_NumPad);
        swkbdConfigSetLeftOptionalSymbolKey(&kbd, ".");
        swkbdConfigSetRightOptionalSymbolKey(&kbd, ":");
        swkbdConfigSetHeaderText(&kbd, "Proxy IP:port");
        swkbdConfigSetGuideText(&kbd, "e.g. 192.168.1.15:7897");
        swkbdConfigSetInitialText(&kbd, buf);
        swkbdConfigSetStringLenMax(&kbd, 21);  // "255.255.255.255:65535"
        const Result rc = swkbdShow(&kbd, buf, cap);
        swkbdClose(&kbd);
        return R_SUCCEEDED(rc);
    }

    class MainGui : public tsl::Gui {
        public:
            tsl::elm::Element *createUI() override {
                auto *frame = new tsl::elm::OverlayFrame("LanProxy", "lanproxy-nx 0.1.1");
                auto *list = new tsl::elm::List();
                m_status = new tsl::elm::ListItem("Status", "");
                list->addItem(m_status);
                m_proxy = new tsl::elm::ListItem("Proxy (A to edit)", "");
                m_proxy->setClickListener([this](u64 keys) {
                    if (!(keys & HidNpadButton_A)) return false;
                    char text[64] = {};
                    const ctl::Snapshot snap = ctl::Get();
                    if (snap.have && snap.status_ok && snap.status.state != LANPROXY_STATE_NO_PROXY) {
                        std::snprintf(text, sizeof text, "%u.%u.%u.%u:%u", snap.status.proxy_ipv4[0],
                                      snap.status.proxy_ipv4[1], snap.status.proxy_ipv4[2], snap.status.proxy_ipv4[3],
                                      snap.status.proxy_port);
                    }
                    if (!EditProxyText(text, sizeof text)) return true;  // cancelled
                    uint8_t ipv4[4];
                    uint16_t port;
                    if (!lanproxy::ParseProxyAddr(text, ipv4, &port)) {
                        m_proxy->setValue("invalid IP:port, not changed");
                        m_msg_frames = 180;  // ~3 s before Refresh overwrites
                        return true;
                    }
                    mutexLock(&ctl::g_proxy_mutex);
                    std::snprintf(ctl::g_set_proxy, sizeof ctl::g_set_proxy, "%s", text);
                    mutexUnlock(&ctl::g_proxy_mutex);
                    ctl::g_proxy_pending = true;
                    ctl::Wake();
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
