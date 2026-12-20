// See bsd_mitm.hpp. Derived from tailscale-nx (GPL-2.0): interface layouts,
// homebrew/forwarder session scoping, cloned backend session and server
// scaffolding are theirs; only Socket/Connect/Close/GetPeerName are
// intercepted here, everything else forwards to the real bsd service.
#include <stratosphere.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <map>
#include <memory>
#include <new>

#include "bsd_mitm.hpp"
#include "dst.hpp"
#include "log.hpp"
#include "socks5.hpp"
#include "stack_watch.hpp"
#include "state.hpp"

#define LANPROXY_BSD_MITM_INTERFACE_INFO(C, H) \
    AMS_SF_METHOD_INFO(C, H,  2, Result, Socket,      (sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 domain, s32 type, s32 protocol), (out_ret, out_errno, domain, type, protocol)) \
    AMS_SF_METHOD_INFO(C, H, 14, Result, Connect,     (sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, const sf::InAutoSelectBuffer &addr), (out_ret, out_errno, fd, addr)) \
    AMS_SF_METHOD_INFO(C, H, 15, Result, GetPeerName, (sf::Out<s32> out_ret, sf::Out<s32> out_errno, sf::Out<u32> out_len, s32 fd, const sf::OutAutoSelectBuffer &addr), (out_ret, out_errno, out_len, fd, addr)) \
    AMS_SF_METHOD_INFO(C, H, 26, Result, Close,       (sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd), (out_ret, out_errno, fd))

AMS_SF_DEFINE_MITM_INTERFACE(ams::bsd_mitm, IBsdMitm, LANPROXY_BSD_MITM_INTERFACE_INFO, 0x6C70626D)

namespace ams::bsd_mitm {

    namespace {

        struct VResult { int64_t ret; int err; };
        constinit bool g_installed = false;
        constinit bool g_installed_s = false;
        constexpr sm::ServiceName BsdUName = sm::ServiceName::Encode("bsd:u");
        constexpr sm::ServiceName BsdSName = sm::ServiceName::Encode("bsd:s");
        constinit std::atomic<u32> g_local_ip = 0;
        constinit std::atomic<unsigned> g_local_len = 0;

        // ---- forwarders, without mitm_titles ---------------------------------
        //
        // A forwarder is an installed app that loads an NRO itself, so it
        // lacks the homebrew-loader mark; but its program ID is outside
        // Nintendo's 01... range. Homebrew sysmodules use such IDs too, so it
        // must also be the running application, which only pm knows. sm waits
        // on our answer and pm may be waiting on sm (it registers each process
        // it launches), so pm is asked from another thread, and an answer
        // later than AppCheckTimeout counts as "no" rather than a deadlock.
        constexpr TimeSpan AppCheckTimeout = TimeSpan::FromMilliSeconds(50);
        constexpr size_t AppCheckStackSize = 0x2000;  // Log needs about 2 KB
        alignas(os::ThreadStackAlignment) constinit u8 g_app_check_stack[AppCheckStackSize];
        constinit os::ThreadType g_app_check_thread;
        constinit os::EventType g_app_check_request;
        constinit os::EventType g_app_check_answer;
        constinit bool g_app_check = false;                     // pm:dmnt open and the thread running
        constinit std::atomic<bool> g_app_check_busy = false;   // a request is with pm
        constinit std::atomic<bool> g_app_check_waiting = false;
        constinit std::atomic<u64> g_app_check_program = 0;     // for the log, if pm answers late
        constinit std::atomic<u64> g_app_pid = 0;               // pm's last answer (pids aren't reused)

        bool IsNintendoId(u64 program_id) { return (program_id >> 56) == 0x01; }

        void AppCheckThread(void *) {
            while (true) {
                os::WaitEvent(std::addressof(g_app_check_request));
                u64 pid = 0;
                if (R_FAILED(pmdmntGetApplicationProcessId(std::addressof(pid)))) pid = 0;  // no application
                g_app_pid = pid;
                os::SignalEvent(std::addressof(g_app_check_answer));
                // Off sm's path, so logging is safe here.
                if (!g_app_check_waiting.exchange(false)) {
                    Log("bsd mitm: pm answered too late; program %016lx isn't served (start it again)", g_app_check_program.load());
                }
                g_app_check_busy = false;
            }
        }

        // Processes pm said weren't the application (homebrew sysmodules with
        // their own IDs, which open bsd:s often): not asked about again, as sm
        // waits on each answer. Only the query thread touches it.
        constexpr size_t MaxNotApps = 16;
        constinit u64 g_not_apps[MaxNotApps] = {};
        constinit size_t g_next_not_app = 0;

        // On libstratosphere's query thread, while sm waits: never block long.
        bool IsRunningApplication(const sm::MitmProcessInfo &c) {
            if (!g_app_check) return false;
            if (g_app_pid.load() == c.process_id.value) return true;
            if (std::find(g_not_apps, g_not_apps + MaxNotApps, c.process_id.value) != g_not_apps + MaxNotApps) return false;
            bool idle = false;
            if (!g_app_check_busy.compare_exchange_strong(idle, true)) return false;  // still waiting on pm
            g_app_check_program = c.program_id.value;
            g_app_check_waiting = true;
            os::ClearEvent(std::addressof(g_app_check_answer));
            os::SignalEvent(std::addressof(g_app_check_request));
            if (!os::TimedWaitEvent(std::addressof(g_app_check_answer), AppCheckTimeout)) {
                if (g_app_check_waiting.exchange(false)) return false;  // the thread logs the late answer
            }
            if (g_app_pid.load() == c.process_id.value) return true;
            g_not_apps[g_next_not_app++ % MaxNotApps] = c.process_id.value;  // pm's answer, so it holds for good
            return false;
        }

        // Homebrew, forwarders and mitm_titles, for bsd:u, bsd:s and ssl.
        // Never sys-ftpd, even if listed: mitm=homebrew,sys-ftpd alone serves
        // it (it must be restarted, and Stop counts it apart).
        bool IsServedHomebrew(const sm::MitmProcessInfo &c) {
            if (c.override_status.IsHbl()) return true;
            // Asking pm can take a moment, so only for possible forwarders.
            return !IsNintendoId(c.program_id.value) && IsRunningApplication(c);
        }

        void StartAppCheck(s32 priority) {
            if (R_FAILED(pmdmntInitialize())) {
                Log("bsd mitm: cannot open pm:dmnt; forwarders need mitm_titles");
                return;
            }
            os::InitializeEvent(std::addressof(g_app_check_request), false, os::EventClearMode_AutoClear);
            os::InitializeEvent(std::addressof(g_app_check_answer), false, os::EventClearMode_AutoClear);
            stack_watch::Paint(g_app_check_stack, AppCheckStackSize);
            if (R_FAILED(os::CreateThread(std::addressof(g_app_check_thread), AppCheckThread, nullptr, g_app_check_stack, AppCheckStackSize, priority))) {
                Log("bsd mitm: cannot create the forwarder check thread; forwarders need mitm_titles");
                pmdmntExit();
                return;
            }
            os::SetThreadNamePointer(std::addressof(g_app_check_thread), "lanproxy.AppCheck");
            stack_watch::Add("appcheck", std::addressof(g_app_check_thread));
            os::StartThread(std::addressof(g_app_check_thread));
            g_app_check = true;
        }

        constinit os::SdkMutex g_query_mutex;
        constinit std::atomic<u32> g_accepted = 0;
        constinit std::atomic<s32> g_live_sessions = 0;

        bool AnswerQuery(bool mitm) {
            std::scoped_lock lk(g_query_mutex);
            return mitm;
        }

        constexpr int WireEIO = 5;
        constexpr int WireENoBufs = 105;
        constexpr int WireEAgain = 11;
        constexpr int WireEInProgress = 115;
        constexpr int WireEConnRefused = 111;
        constexpr int WireETimedOut = 110;
        constexpr int WireENetUnreach = 101;

        class HorizonBackend {
            public:
                // The clone of the client's session is made on first use: every
                // real bsd session counts against the socket service's limit
                // (shared by all processes), and some sessions never need one.
                explicit HorizonBackend(std::shared_ptr<::Service> parent) : m_parent(std::move(parent)) {}
                ~HorizonBackend() {
                    if (m_cloned) serviceClose(std::addressof(m_srv));
                }

                VResult Socket(int domain, int type, int protocol) {
                    const struct { s32 domain, type, protocol; } in = {domain, type, protocol};
                    return Call(2, in, Params());
                }
                VResult Close(int fd) { return Call(26, static_cast<s32>(fd), Params()); }
                VResult Connect(int fd, const sockaddr *addr, socklen_t len) {
                    return Call(14, static_cast<s32>(fd), Params().In(addr, len));
                }
                VResult Bind(int fd, const sockaddr *addr, socklen_t len) {
                    return Call(13, static_cast<s32>(fd), Params().In(addr, len));
                }
                VResult Listen(int fd, int backlog) {
                    const struct { s32 fd, backlog; } in = {fd, backlog};
                    return Call(18, in, Params());
                }
                VResult Accept(int fd, sockaddr *addr, socklen_t *len) {
                    return CallLen(12, static_cast<s32>(fd), Params().Out(addr, len ? *len : 0), len);
                }
                VResult Send(int fd, const void *buf, size_t len, int flags) {
                    const struct { s32 fd, flags; } in = {fd, flags};
                    return Call(10, in, Params().In(buf, len));
                }
                VResult SendTo(int fd, const void *buf, size_t len, int flags, const sockaddr *to, socklen_t tolen) {
                    const struct { s32 fd, flags; } in = {fd, flags};
                    return Call(11, in, Params().In(buf, len).In(to, to ? tolen : 0));
                }
                VResult Recv(int fd, void *buf, size_t len, int flags) {
                    const struct { s32 fd, flags; } in = {fd, flags};
                    return Call(8, in, Params().Out(buf, len));
                }
                VResult RecvFrom(int fd, void *buf, size_t len, int flags, sockaddr *from, socklen_t *fromlen) {
                    const struct { s32 fd, flags; } in = {fd, flags};
                    return CallLen(9, in, Params().Out(buf, len).Out(from, fromlen ? *fromlen : 0), fromlen);
                }
                VResult Poll(pollfd *fds, nfds_t n, int timeout_ms) {
                    const struct { u32 nfds; s32 timeout; } in = {static_cast<u32>(n), timeout_ms};
                    return Call(6, in, Params().In(fds, n * sizeof(pollfd)).Out(fds, n * sizeof(pollfd)));
                }
                VResult Shutdown(int fd, int how) {
                    const struct { s32 fd, how; } in = {fd, how};
                    return Call(22, in, Params());
                }
                VResult GetSockName(int fd, sockaddr *addr, socklen_t *len) {
                    return CallLen(16, static_cast<s32>(fd), Params().Out(addr, len ? *len : 0), len);
                }
                VResult GetPeerName(int fd, sockaddr *addr, socklen_t *len) {
                    return CallLen(15, static_cast<s32>(fd), Params().Out(addr, len ? *len : 0), len);
                }
                VResult GetSockOpt(int fd, int level, int name, void *val, socklen_t *len) {
                    const struct { s32 fd, level, name; } in = {fd, level, name};
                    return CallLen(17, in, Params().Out(val, len ? *len : 0), len);
                }
                VResult SetSockOpt(int fd, int level, int name, const void *val, socklen_t len) {
                    const struct { s32 fd, level, name; } in = {fd, level, name};
                    return Call(21, in, Params().In(val, len));
                }
                VResult Fcntl(int fd, int cmd, int arg) {
                    const struct { s32 fd, cmd, flags; } in = {fd, cmd, arg};
                    return Call(20, in, Params());
                }

            private:
                // Up to two AutoSelect buffers, in request order.
                struct Params {
                    SfDispatchParams d = {};
                    int n = 0;
                    Params &In(const void *p, size_t size) { return Add(SfBufferAttr_HipcAutoSelect | SfBufferAttr_In, p, size); }
                    Params &Out(void *p, size_t size) { return Add(SfBufferAttr_HipcAutoSelect | SfBufferAttr_Out, p, size); }
                    Params &Add(u32 attr, const void *p, size_t size) {
                        (n == 0 ? d.buffer_attrs.attr0 : d.buffer_attrs.attr1) = attr;
                        d.buffers[n++] = SfBuffer{p, size};
                        return *this;
                    }
                };

                // Out of line: inlined into every call it costs ~7 KB each.
                [[gnu::noinline]] ::Service *Srv() {
                    std::scoped_lock lk(m_clone_mutex);
                    if (!m_cloned && R_SUCCEEDED(serviceClone(m_parent.get(), std::addressof(m_srv)))) m_cloned = true;
                    return m_cloned ? std::addressof(m_srv) : nullptr;
                }

                template<typename In>
                VResult Call(u32 id, const In &in, const Params &p) {
                    struct { s32 ret, err; } out = {};
                    ::Service *srv = Srv();
                    if (!srv) return {-1, WireENoBufs};
                    if (serviceDispatchImpl(srv, id, std::addressof(in), sizeof(in), std::addressof(out), sizeof(out), p.d) != 0) {
                        return {-1, WireEIO};
                    }
                    return {out.ret, out.ret < 0 ? out.err : 0};
                }

                // Calls that also return a length (addresses, option values).
                template<typename In>
                VResult CallLen(u32 id, const In &in, const Params &p, socklen_t *len) {
                    struct { s32 ret, err; u32 len; } out = {};
                    ::Service *srv = Srv();
                    if (!srv) return {-1, WireENoBufs};
                    if (serviceDispatchImpl(srv, id, std::addressof(in), sizeof(in), std::addressof(out), sizeof(out), p.d) != 0) {
                        return {-1, WireEIO};
                    }
                    if (out.ret >= 0 && len) *len = out.len;
                    return {out.ret, out.ret < 0 ? out.err : 0};
                }

                std::shared_ptr<::Service> m_parent;
                os::SdkMutex m_clone_mutex;
                ::Service m_srv = {};
                bool m_cloned = false;
        };

        // A socket address in a client buffer, if it is complete enough for
        // us to read.
        const sockaddr *AddrIn(const sf::InAutoSelectBuffer &buf) {
            const size_t size = buf.GetSize();
            if (size < 2) return nullptr;
            const auto *sa = reinterpret_cast<const sockaddr *>(buf.GetPointer());
            if (sa->sa_family == AF_INET && size >= sizeof(sockaddr_in)) return sa;
            if (sa->sa_family == AF_INET6 && size >= sizeof(sockaddr_in6)) return sa;
            return nullptr;
        }

        void FormatAddr(const sockaddr *sa, char *out, size_t cap) {
            char ip[INET6_ADDRSTRLEN] = "?";
            u16 port = 0;
            if (sa->sa_family == AF_INET) {
                const auto *in = reinterpret_cast<const sockaddr_in *>(sa);
                inet_ntop(AF_INET, std::addressof(in->sin_addr), ip, sizeof ip);
                port = ntohs(in->sin_port);
            } else if (sa->sa_family == AF_INET6) {
                const auto *in6 = reinterpret_cast<const sockaddr_in6 *>(sa);
                inet_ntop(AF_INET6, std::addressof(in6->sin6_addr), ip, sizeof ip);
                port = ntohs(in6->sin6_port);
            }
            util::SNPrintf(out, cap, "%s:%u", ip, port);
        }

        // ---- SOCKS5 redirect ------------------------------------------------

        struct FdInfo {
            int domain = AF_INET;
            int type = 0;
            bool redirected = false;
            bool tombstone = false;  // handshake failed: fd closed by us, app Close() is a no-op
            sockaddr_storage peer = {};  // original destination, for getpeername
            socklen_t peer_len = 0;
        };

        bool IsDirectDst(const sockaddr *sa) {
            if (sa->sa_family == AF_INET) {
                const auto *in = reinterpret_cast<const sockaddr_in *>(sa);
                const uint32_t ip = ntohl(in->sin_addr.s_addr);
                return ::lanproxy::IsDirectV4(ip, {g_local_ip.load(), g_local_len.load()});
            }
            if (sa->sa_family == AF_INET6) {
                const auto *in6 = reinterpret_cast<const sockaddr_in6 *>(sa);
                return ::lanproxy::IsDirectV6(in6->sin6_addr.s6_addr);
            }
            return true;
        }

        // SOCKS5 handshake over the backend socket (already connected to the
        // proxy). Poll-driven with a deadline, so a stalled proxy cannot hold
        // a MITM thread forever.
        struct SocksIo {
            HorizonBackend *backend;
            int fd;
        };

        int SocksPoll(void *ctx, bool want_read, bool want_write, int timeout_ms) {
            auto *io = static_cast<SocksIo *>(ctx);
            pollfd p = {};
            p.fd = io->fd;
            p.events = static_cast<short>((want_read ? POLLIN : 0) | (want_write ? POLLOUT : 0));
            const VResult r = io->backend->Poll(&p, 1, timeout_ms);
            if (r.ret < 0) return -1;
            if (r.ret == 0) return 0;
            if (p.revents & (POLLERR | POLLHUP | POLLNVAL)) return -1;
            return 1;
        }
        int SocksSend(void *ctx, const uint8_t *buf, size_t len) {
            auto *io = static_cast<SocksIo *>(ctx);
            const VResult r = io->backend->Send(io->fd, buf, len, 0x40 /* MSG_DONTWAIT, wire */);
            if (r.ret < 0) return r.err == WireEAgain ? ::lanproxy::socks5::kWouldBlock : -1;
            return static_cast<int>(r.ret);
        }
        int SocksRecv(void *ctx, uint8_t *buf, size_t len) {
            auto *io = static_cast<SocksIo *>(ctx);
            const VResult r = io->backend->Recv(io->fd, buf, len, 0x40 /* MSG_DONTWAIT, wire */);
            if (r.ret < 0) return r.err == WireEAgain ? ::lanproxy::socks5::kWouldBlock : -1;
            return static_cast<int>(r.ret);
        }

        int SocksErrno(::lanproxy::socks5::Error e) {
            using E = ::lanproxy::socks5::Error;
            switch (e) {
                case E::ConnectionRefused: return WireEConnRefused;
                case E::NetworkUnreachable:
                case E::HostUnreachable: return WireENetUnreach;
                case E::TtlExpired: return WireETimedOut;
                default: return WireEIO;
            }
        }

    }  // namespace

    class BsdMitmService : public sf::MitmServiceImplBase {
        private:
            std::unique_ptr<HorizonBackend> m_backend;
            const bool m_bsd_s;
            std::atomic<bool> m_log_pending;
            os::SdkMutex m_fds_mutex;
            std::map<s32, FdInfo> m_fds;

        public:
            BsdMitmService(std::shared_ptr<::Service> &&s, const sm::MitmProcessInfo &c, bool bsd_s)
                : MitmServiceImplBase(std::move(s), c), m_bsd_s(bsd_s), m_log_pending(bsd_s) {
                g_live_sessions++;
                m_backend = std::make_unique<HorizonBackend>(m_forward_service);
                if (!m_log_pending) LogSession();
            }

            ~BsdMitmService() { g_live_sessions--; }

            static bool ShouldMitm(const sm::MitmProcessInfo &c) {
                return AnswerQuery(IsServedHomebrew(c));
            }

        private:
            void LogSession() {
                Log("bsd mitm: session from program %016lx (pid %lu)%s", m_client_info.program_id.value,
                    m_client_info.process_id.value, m_bsd_s ? " on bsd:s" : "");
            }

            static Result Reply(sf::Out<s32> &ret, sf::Out<s32> &err, const VResult &r) {
                ret.SetValue(static_cast<s32>(r.ret));
                err.SetValue(r.ret < 0 ? r.err : 0);
                R_SUCCEED();
            }

            // After a failed redirect the fd is connected to the proxy and
            // cannot go back to unconnected: close it and leave a tombstone
            // so the app's Close() is a no-op instead of closing a reused fd.
            void FailFd(s32 fd) {
                m_backend->Close(fd);
                std::scoped_lock lk(m_fds_mutex);
                m_fds[fd].tombstone = true;
                m_fds[fd].redirected = false;
            }

            bool GetFd(s32 fd, FdInfo *out) {
                std::scoped_lock lk(m_fds_mutex);
                const auto it = m_fds.find(fd);
                if (it == m_fds.end()) return false;
                *out = it->second;
                return true;
            }

        public:
            Result Socket(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 domain, s32 type, s32 protocol) {
                if (m_log_pending.exchange(false)) LogSession();
                const VResult r = m_backend->Socket(domain, type, protocol);
                if (r.ret >= 0) {
                    std::scoped_lock lk(m_fds_mutex);
                    FdInfo info;
                    info.domain = domain;
                    info.type = type & 0xF;  // strip SOCK_NONBLOCK/CLOEXEC bits
                    m_fds[static_cast<s32>(r.ret)] = info;
                }
                R_RETURN(Reply(out_ret, out_errno, r));
            }

            Result Connect(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd, const sf::InAutoSelectBuffer &addr) {
                const sockaddr *sa = AddrIn(addr);
                FdInfo info;
                const state::Proxy proxy = state::GetProxy();
                const bool capture = sa && GetFd(fd, &info) && !info.tombstone && !info.redirected && info.type == SOCK_STREAM && state::Enabled() && proxy.configured;
                if (!capture || IsDirectDst(sa)) {
                    if (capture) state::NoteDirect();
                    R_RETURN(sm::mitm::ResultShouldForwardToSession());
                }

                char dst[64];
                FormatAddr(sa, dst, sizeof dst);

                // Connect the real socket to the proxy instead. Bounded:
                // a blocking socket to a dead proxy address would otherwise
                // sit in connect() for the full TCP timeout, and a dozen of
                // those exhaust the MITM thread pool and freeze every
                // homebrew socket call. Force non-blocking, poll with a
                // deadline, restore the app's flags afterwards.
                // Wire values (bsd service): F_GETFL=3, F_SETFL=4,
                // O_NONBLOCK=0x800 (libnx translates for its own callers).
                constexpr int WireFGetFl = 3, WireFSetFl = 4, WireNonBlock = 0x800;
                const VResult fl = m_backend->Fcntl(fd, WireFGetFl, 0);
                const bool restore_flags = fl.ret >= 0 && !(fl.ret & WireNonBlock) &&
                                           m_backend->Fcntl(fd, WireFSetFl, fl.ret | WireNonBlock).ret >= 0;
                sockaddr_in proxy_addr = {};
                proxy_addr.sin_family = AF_INET;
                std::memcpy(&proxy_addr.sin_addr, proxy.ipv4, 4);
                proxy_addr.sin_port = htons(proxy.port);
                VResult r = m_backend->Connect(fd, reinterpret_cast<sockaddr *>(&proxy_addr), sizeof proxy_addr);
                if (r.ret < 0 && r.err == WireEInProgress) {
                    pollfd p = {};
                    p.fd = fd;
                    p.events = POLLOUT;
                    const VResult pr = m_backend->Poll(&p, 1, 5000);
                    int so_error = 0;
                    socklen_t len = sizeof so_error;
                    if (pr.ret > 0 && m_backend->GetSockOpt(fd, 1 /* SOL_SOCKET */, 4 /* SO_ERROR */, &so_error, &len).ret >= 0 && so_error == 0) {
                        r = {0, 0};
                    } else {
                        r = {-1, so_error ? so_error : WireETimedOut};
                    }
                }
                if (r.ret < 0) {
                    state::NoteFailed();
                    Log("lanproxy: pid %lu fd %d connect to %s: proxy unreachable (errno %d)", m_client_info.process_id.value, fd, dst, r.err);
                    FailFd(fd);
                    R_RETURN(Reply(out_ret, out_errno, r));
                }

                ::lanproxy::socks5::Target target;
                if (sa->sa_family == AF_INET) {
                    const auto *in = reinterpret_cast<const sockaddr_in *>(sa);
                    target = ::lanproxy::socks5::Target::ipv4(
                        reinterpret_cast<const uint8_t *>(&in->sin_addr), ntohs(in->sin_port));
                } else {
                    const auto *in6 = reinterpret_cast<const sockaddr_in6 *>(sa);
                    target = ::lanproxy::socks5::Target::ipv6(in6->sin6_addr.s6_addr, ntohs(in6->sin6_port));
                }
                SocksIo io{m_backend.get(), fd};
                ::lanproxy::socks5::Io socks_io;
                socks_io.ctx = &io;
                socks_io.poll = &SocksPoll;
                socks_io.send = &SocksSend;
                socks_io.recv = &SocksRecv;
                const auto res = ::lanproxy::socks5::connect(socks_io, target, 10000);
                if (!res.ok()) {
                    state::NoteFailed();
                    Log("lanproxy: pid %lu fd %d connect to %s: SOCKS5 failed (error %d, reply %u)",
                        m_client_info.process_id.value, fd, dst, static_cast<int>(res.error), res.reply_code);
                    FailFd(fd);
                    R_RETURN(Reply(out_ret, out_errno, VResult{-1, SocksErrno(res.error)}));
                }

                {
                    std::scoped_lock lk(m_fds_mutex);
                    auto &stored = m_fds[fd];
                    stored.redirected = true;
                    std::memcpy(&stored.peer, sa, addr.GetSize() <= sizeof stored.peer ? addr.GetSize() : sizeof stored.peer);
                    stored.peer_len = static_cast<socklen_t>(addr.GetSize());
                }
                if (restore_flags) m_backend->Fcntl(fd, WireFSetFl, fl.ret);
                state::NoteProxied();
                Log("lanproxy: pid %lu fd %d connect to %s via proxy: ok", m_client_info.process_id.value, fd, dst);
                R_RETURN(Reply(out_ret, out_errno, VResult{0, 0}));
            }

            Result GetPeerName(sf::Out<s32> out_ret, sf::Out<s32> out_errno, sf::Out<u32> out_len, s32 fd,
                               const sf::OutAutoSelectBuffer &addr) {
                FdInfo info;
                R_UNLESS(GetFd(fd, &info) && info.redirected, sm::mitm::ResultShouldForwardToSession());
                const size_t n = std::min<size_t>(addr.GetSize(), info.peer_len);
                std::memcpy(addr.GetPointer(), &info.peer, n);
                out_len.SetValue(static_cast<u32>(info.peer_len));
                R_RETURN(Reply(out_ret, out_errno, VResult{0, 0}));
            }

            Result Close(sf::Out<s32> out_ret, sf::Out<s32> out_errno, s32 fd) {
                bool tombstone = false;
                {
                    std::scoped_lock lk(m_fds_mutex);
                    const auto it = m_fds.find(fd);
                    if (it != m_fds.end()) {
                        tombstone = it->second.tombstone;
                        m_fds.erase(it);
                    }
                }
                if (tombstone) R_RETURN(Reply(out_ret, out_errno, VResult{0, 0}));
                R_RETURN(Reply(out_ret, out_errno, m_backend->Close(fd)));
            }
    };

    namespace {

        enum PortIndex { PortIndex_BsdU, PortIndex_Count };

        constexpr size_t PointerBufferSize = 0x1000;
        constexpr size_t MaxSessions = 24;

        struct ServerOptions {
            static constexpr size_t PointerBufferSize   = bsd_mitm::PointerBufferSize;
            static constexpr size_t MaxDomains          = 0;
            static constexpr size_t MaxDomainObjects    = 0;
            static constexpr bool CanDeferInvokeRequest = false;
            static constexpr bool CanManageMitmServers  = true;
        };

        constinit std::atomic<u32> g_refusals_logged = 0;

        template<typename Server>
        Result AcceptBsdSession(Server *server, sf::hipc::ServerSessionManager *homebrew, bool bsd_s) {
            std::shared_ptr<::Service> fsrv;
            sm::MitmProcessInfo client_info;
            server->AcknowledgeMitmSession(std::addressof(fsrv), std::addressof(client_info));
            ON_SCOPE_EXIT { g_accepted++; };
            const u64 program = client_info.program_id.value;
            os::NativeHandle handle = os::InvalidNativeHandle;
            Result rc = server->AcceptMitmSessionHandle(std::addressof(handle));
            if (R_SUCCEEDED(rc)) {
                rc = sf::hipc::ResultOutOfSessionMemory();
                if (fsrv->pointer_buffer_size <= PointerBufferSize) {
                    auto obj = sf::CreateSharedObjectEmplaced<IBsdMitm, BsdMitmService>(decltype(fsrv)(fsrv), client_info, bsd_s);
                    rc = homebrew->RegisterMitmSession(handle, sf::cmif::ServiceObjectHolder(std::move(obj)), std::move(fsrv));
                }
                if (R_FAILED(rc)) os::CloseNativeHandle(handle);
            }
            if (R_FAILED(rc) && g_refusals_logged.fetch_add(1) < 8) {
                Log("bsd mitm: no room for a session from program %016lx on %s (0x%x); its sockets won't work", program,
                    bsd_s ? "bsd:s" : "bsd:u", rc.GetValue());
            }
            R_SUCCEED();
        }

        class ServerManager final : public sf::hipc::ServerManager<PortIndex_Count, ServerOptions, MaxSessions> {
            private:
                virtual Result OnNeedsToAccept(int port_index, Server *server) override {
                    AMS_UNUSED(port_index);
                    R_RETURN(AcceptBsdSession(server, this, false));
                }
        };

        ServerManager g_server_manager;

        // bsd:s: homebrew that asks for it (BsdServiceType_System/_Auto).
        // Every system service opens bsd:s too, so this server has its own
        // threads that only acknowledge and hand homebrew sessions to the
        // bsd:u server's threads.
        class BsdSystemMitmService : public BsdMitmService {
            public:
                using BsdMitmService::BsdMitmService;
                static bool ShouldMitm(const sm::MitmProcessInfo &c) {
                    return AnswerQuery(IsServedHomebrew(c));
                }
        };

        class SystemServerManager final : public sf::hipc::ServerManager<1, ServerOptions, 1> {
            private:
                using Base = sf::hipc::ServerManager<1, ServerOptions, 1>;
                virtual Result OnNeedsToAccept(int port_index, typename Base::Server *server) override {
                    AMS_UNUSED(port_index);
                    R_RETURN(AcceptBsdSession(server, std::addressof(g_server_manager), true));
                }
        };

        constinit SystemServerManager *g_system_server_manager = nullptr;

        constexpr size_t NumThreads = 12;  // a blocking SOCKS5 handshake holds its thread
        constexpr size_t ThreadStackSize = 0x5000;
        alignas(os::MemoryPageSize) constinit u8 g_thread_stacks[NumThreads][ThreadStackSize];
        constinit os::ThreadType g_threads[NumThreads];

        void LoopServerThread(void *) { g_server_manager.LoopProcess(); }
        void LoopSystemServerThread(void *) { g_system_server_manager->LoopProcess(); }

        size_t RealPointerBuffer(const char *name) {
            ::Service probe;
            if (R_FAILED(smGetService(std::addressof(probe), name))) return SIZE_MAX;
            const size_t size = probe.pointer_buffer_size;
            serviceClose(std::addressof(probe));
            return size;
        }

        // GCC speculatively devirtualizes to the bsd:u manager's type (24
        // sessions) and warns our smaller heap object can't hold one; that
        // path is never taken (same as tailscale-nx).
        #pragma GCC diagnostic push
        #pragma GCC diagnostic ignored "-Warray-bounds"
        bool StartSystemMitm(s32 priority) {
            if (const size_t real = RealPointerBuffer("bsd:s"); real > PointerBufferSize) {
                Log("bsd mitm: bsd:s unusable (pointer buffer 0x%zx); not serving it", real);
                return false;
            }
            static os::ThreadType thread;
            void *stack = ::aligned_alloc(os::ThreadStackAlignment, ThreadStackSize);
            if (stack) stack_watch::Paint(stack, ThreadStackSize);
            if (!stack || R_FAILED(os::CreateThread(&thread, LoopSystemServerThread, nullptr, stack, ThreadStackSize, priority))) {
                Log("bsd mitm: cannot create bsd:s thread; not serving it");
                std::free(stack);
                return false;
            }
            os::SetThreadNamePointer(&thread, "lanproxy.BsdSMitm");
            g_system_server_manager = new (std::nothrow) SystemServerManager();
            if (!g_system_server_manager) {
                Log("bsd mitm: no memory for the bsd:s server; not serving it");
                os::DestroyThread(&thread);
                return false;
            }
            if (const Result rc = g_system_server_manager->RegisterMitmServer<BsdSystemMitmService>(0, BsdSName); R_FAILED(rc)) {
                Log("bsd mitm: registering bsd:s failed: 0x%x", rc.GetValue());
                os::DestroyThread(&thread);
                return false;
            }
            g_installed_s = true;
            stack_watch::Add("mitm:s", &thread);
            os::StartThread(&thread);
            return true;
        }
        #pragma GCC diagnostic pop

    }  // namespace

    void SetLocalNet(u32 ip, unsigned len) {
        g_local_ip = ip;
        g_local_len = len;
    }

    bool Start() {
        ::Service probe;
        if (R_FAILED(smGetService(std::addressof(probe), "bsd:u"))) {
            Log("bsd mitm: cannot open bsd:u; not starting");
            return false;
        }
        const size_t real_pointer_buffer = probe.pointer_buffer_size;
        serviceClose(std::addressof(probe));
        if (real_pointer_buffer > PointerBufferSize) {
            Log("bsd mitm: bsd:u pointer buffer is 0x%zx (> 0x%zx); not starting", real_pointer_buffer, PointerBufferSize);
            return false;
        }

        const s32 priority = os::GetThreadCurrentPriority(os::GetCurrentThread());
        StartAppCheck(priority);
        if (const Result rc = g_server_manager.RegisterMitmServer<BsdMitmService>(PortIndex_BsdU, BsdUName); R_FAILED(rc)) {
            Log("bsd mitm: registering failed: 0x%x", rc.GetValue());
            return false;
        }
        g_installed = true;

        for (size_t i = 0; i < NumThreads; i++) {
            stack_watch::Paint(g_thread_stacks[i], ThreadStackSize);
            if (R_FAILED(os::CreateThread(g_threads + i, LoopServerThread, nullptr, g_thread_stacks[i], ThreadStackSize, priority))) {
                Log("bsd mitm: cannot create server thread %zu", i);
                if (i == 0) UninstallForExit();
                return i > 0;
            }
            os::SetThreadNamePointer(g_threads + i, "lanproxy.BsdMitm");
            stack_watch::Add("mitm", g_threads + i);
            os::StartThread(g_threads + i);
        }
        Log("bsd mitm: active for homebrew%s (real pointer buffer 0x%zx, %zu threads)", g_app_check ? " and forwarders" : "",
            real_pointer_buffer, NumThreads);
        if (StartSystemMitm(priority)) Log("bsd mitm: bsd:s active for homebrew");
        return true;
    }

    void UninstallForExit() {
        if (g_installed) {
            g_installed = false;
            static_cast<void>(sm::mitm::UninstallMitm(BsdUName));
        }
        if (g_installed_s) {
            g_installed_s = false;
            static_cast<void>(sm::mitm::UninstallMitm(BsdSName));
        }
    }

}
