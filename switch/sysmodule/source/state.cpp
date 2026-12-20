#include "state.hpp"

#include <atomic>
#include <cstring>

namespace ams::state {

    namespace {
        constinit os::SdkMutex g_mutex;
        constinit Proxy g_proxy;
        constinit std::atomic<bool> g_enabled = true;
        constinit std::atomic<u32> g_proxied = 0;
        constinit std::atomic<u32> g_failed = 0;
        constinit std::atomic<u32> g_direct = 0;
    }

    void SetProxy(const Proxy &p) {
        std::scoped_lock lk(g_mutex);
        g_proxy = p;
    }

    Proxy GetProxy() {
        std::scoped_lock lk(g_mutex);
        return g_proxy;
    }

    void SetEnabled(bool on) { g_enabled = on; }
    bool Enabled() { return g_enabled.load(); }
    void NoteProxied() { g_proxied++; }
    void NoteFailed() { g_failed++; }
    void NoteDirect() { g_direct++; }

    LanproxyCtlStatus Status() {
        LanproxyCtlStatus s = {};
        s.version = LANPROXY_CTL_VERSION;
        const Proxy p = GetProxy();
        s.state = !p.configured ? LANPROXY_STATE_NO_PROXY : Enabled() ? LANPROXY_STATE_ON : LANPROXY_STATE_OFF;
        std::memcpy(s.proxy_ipv4, p.ipv4, 4);
        s.proxy_port = p.port;
        s.proxied = g_proxied.load();
        s.failed = g_failed.load();
        s.direct = g_direct.load();
        return s;
    }

}
