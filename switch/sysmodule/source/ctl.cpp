// See ctl.hpp. Fixed-size struct parameters only (see lanproxy_ctl.h).
#include <stratosphere.hpp>

#include "config_file.hpp"
#include "ctl.hpp"
#include "proxy_addr.hpp"
#include "lanproxy_ctl.h"
#include "log.hpp"
#include "stack_watch.hpp"
#include "state.hpp"

#define LANPROXY_CTL_INTERFACE_INFO(C, H)                                                                                 \
    AMS_SF_METHOD_INFO(C, H, 0, Result, GetStatus,  (sf::Out<::LanproxyCtlStatus> out), (out))                            \
    AMS_SF_METHOD_INFO(C, H, 1, Result, SetEnabled, (::LanproxyCtlSetEnabled in, sf::Out<u32> out_ok), (in, out_ok)) \
    AMS_SF_METHOD_INFO(C, H, 2, Result, SetProxy,   (::LanproxyCtlSetProxy in, sf::Out<u32> out_ok), (in, out_ok))

AMS_SF_DEFINE_INTERFACE(ams::ctl, ICtl, LANPROXY_CTL_INTERFACE_INFO, 0x6C70636C)

namespace ams::ctl {

    class CtlService {
        public:
            Result GetStatus(sf::Out<::LanproxyCtlStatus> out) {
                out.SetValue(state::Status());
                R_SUCCEED();
            }

            Result SetEnabled(::LanproxyCtlSetEnabled in, sf::Out<u32> out_ok) {
                state::SetEnabled(in.enabled != 0);
                Log("lanproxy: capture %s (overlay)", in.enabled ? "on" : "off");
                out_ok.SetValue(1);
                R_SUCCEED();
            }

            Result SetProxy(::LanproxyCtlSetProxy in, sf::Out<u32> out_ok) {
                in.text[sizeof in.text - 1] = 0;
                state::Proxy proxy;
                if (!lanproxy::ParseProxyAddr(in.text, proxy.ipv4, &proxy.port)) {
                    Log("lanproxy: overlay proxy rejected: %s", in.text);
                    out_ok.SetValue(0);
                    R_SUCCEED();
                }
                proxy.configured = true;
                state::SetProxy(proxy);  // effective for the next connect
                const bool saved = PersistProxyConfig(in.text);
                Log("lanproxy: proxy %s (overlay, config.ini %s)", in.text, saved ? "updated" : "NOT updated");
                out_ok.SetValue(1);
                R_SUCCEED();
            }
    };
    static_assert(IsICtl<CtlService>);

    namespace {

        constexpr sm::ServiceName CtlServiceName = sm::ServiceName::Encode(LANPROXY_CTL_SERVICE);
        constexpr size_t MaxSessions = 4;

        sf::hipc::ServerManager<1, sf::hipc::DefaultServerManagerOptions, MaxSessions> g_server_manager;
        constinit sf::UnmanagedServiceObject<ICtl, CtlService> g_ctl_object;

        alignas(os::ThreadStackAlignment) constinit u8 g_thread_stack[0x2000];
        constinit os::ThreadType g_thread;

        void ServerThread(void *) { g_server_manager.LoopProcess(); }

    }

    bool Start() {
        Result rc = ResultSuccess();
        for (int i = 0; i < 30; i++) {
            rc = g_server_manager.RegisterObjectForServer(g_ctl_object.GetShared(), CtlServiceName, MaxSessions);
            if (!sm::ResultAlreadyRegistered::Includes(rc)) break;
            os::SleepThread(TimeSpan::FromMilliSeconds(100));
        }
        if (R_FAILED(rc)) {
            Log("ctl: registering %s failed: 0x%x", LANPROXY_CTL_SERVICE, rc.GetValue());
            return false;
        }
        stack_watch::Paint(g_thread_stack, sizeof g_thread_stack);
        if (R_FAILED(os::CreateThread(std::addressof(g_thread), ServerThread, nullptr, g_thread_stack, sizeof g_thread_stack,
                                      os::GetThreadCurrentPriority(os::GetCurrentThread())))) {
            Log("ctl: cannot create thread");
            return false;
        }
        os::SetThreadNamePointer(std::addressof(g_thread), "lanproxy.Ctl");
        stack_watch::Add("ctl", std::addressof(g_thread));
        os::StartThread(std::addressof(g_thread));
        return true;
    }

}
