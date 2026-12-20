// lanproxy-nx sysmodule: homebrew TCP traffic exits through a LAN SOCKS5
// proxy (e.g. Clash/mihomo on a PC/Mac), no Tailscale involved.
//
// It MITMs bsd:u and bsd:s for homebrew (bsd_mitm.cpp): connect() to a
// non-LAN destination is redirected to the proxy and the SOCKS5 handshake
// runs inline; everything else forwards untouched. UDP stays direct.
//
// Files (SD card):
//   config/lanproxy-nx/config.ini    proxy=192.168.1.10:7897, enabled=on|off
//   config/lanproxy-nx/disabled      kill switch: if present, exit at boot
//   config/lanproxy-nx/sysmodule.log (+ .1 from the previous boot)
//
// Derived from tailscale-nx (GPL-2.0, UnderwaterOverground).
#include <stratosphere.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <atomic>
#include <cstdarg>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <new>

#include "bsd_mitm.hpp"
#include "config_file.hpp"
#include "proxy_addr.hpp"
#include "ctl.hpp"
#include "log.hpp"
#include "stack_watch.hpp"
#include "state.hpp"

namespace ams {

    namespace {

        constexpr const char ConfigDir[] = "sdmc:/config/lanproxy-nx";
        constexpr const char ConfigPath[] = "sdmc:/config/lanproxy-nx/config.ini";
        constexpr const char DisabledPath[] = "sdmc:/config/lanproxy-nx/disabled";
        constexpr const char StartingPath[] = "sdmc:/config/lanproxy-nx/starting";
        constexpr const char LogPath[] = "sdmc:/config/lanproxy-nx/sysmodule.log";
        constexpr const char OldLogPath[] = "sdmc:/config/lanproxy-nx/sysmodule.log.1";
        constexpr s64 LogMaxSize = 512_KB;

        // Heap: MITM session objects and per-session fd maps only (no engine).
        constexpr size_t MallocBufferSize = 0x100000;
        static_assert(MallocBufferSize % os::MemoryPageSize == 0);
        alignas(os::MemoryPageSize) constinit u8 g_malloc_buffer[MallocBufferSize];

        bool WriteWholeFile(const char *path, const void *data, size_t len) {
            static_cast<void>(fs::DeleteFile(path));
            if (R_FAILED(fs::CreateFile(path, static_cast<s64>(len)))) return false;
            fs::FileHandle f;
            if (R_FAILED(fs::OpenFile(std::addressof(f), path, fs::OpenMode_Write))) return false;
            ON_SCOPE_EXIT { fs::CloseFile(f); };
            return R_SUCCEEDED(fs::WriteFile(f, 0, data, len, fs::WriteOption::Flush));
        }

        bool FileExists(const char *path) {
            fs::DirectoryEntryType type;
            return R_SUCCEEDED(fs::GetEntryType(std::addressof(type), path)) && type == fs::DirectoryEntryType_File;
        }

        s64 ReadWholeFile(const char *path, char *buf, size_t cap) {
            fs::FileHandle f;
            if (R_FAILED(fs::OpenFile(std::addressof(f), path, fs::OpenMode_Read))) return -1;
            ON_SCOPE_EXIT { fs::CloseFile(f); };
            s64 size = 0;
            if (R_FAILED(fs::GetFileSize(std::addressof(size), f)) || size < 0 || static_cast<size_t>(size) >= cap) return -1;
            size_t got = 0;
            if (R_FAILED(fs::ReadFile(std::addressof(got), f, 0, buf, static_cast<size_t>(size)))) return -1;
            buf[got] = 0;
            return static_cast<s64>(got);
        }

        // ---- logging -----------------------------------------------------

        constinit os::SdkMutex g_log_mutex;
        constinit fs::FileHandle g_log_file;
        constinit bool g_log_open = false;
        constinit s64 g_log_offset = 0;

        void OpenLog() {
            static_cast<void>(fs::DeleteFile(OldLogPath));
            static_cast<void>(fs::RenameFile(LogPath, OldLogPath));
            if (R_FAILED(fs::CreateFile(LogPath, 0))) return;
            g_log_open = R_SUCCEEDED(fs::OpenFile(std::addressof(g_log_file), LogPath, fs::OpenMode_Write | fs::OpenMode_AllowAppend));
        }

        // ---- config ------------------------------------------------------

        struct Config {
            char proxy[64] = {};     // "192.168.1.10:7897"
            char enabled[8] = "on";
        };

        void LoadConfig(Config &c) {
            static char buf[2_KB];
            if (ReadWholeFile(ConfigPath, buf, sizeof buf) < 0) return;
            char *save = nullptr;
            for (char *line = strtok_r(buf, "\r\n", &save); line; line = strtok_r(nullptr, "\r\n", &save)) {
                if (line[0] == '#') continue;
                char *eq = std::strchr(line, '=');
                if (!eq) continue;
                *eq = 0;
                const char *v = eq + 1;
                if (!std::strcmp(line, "proxy")) util::SNPrintf(c.proxy, sizeof c.proxy, "%s", v);
                if (!std::strcmp(line, "enabled")) util::SNPrintf(c.enabled, sizeof c.enabled, "%s", v);
            }
        }

        bool ParseProxy(const char *text, state::Proxy *out) {
            // Same strict parser the overlay and ctl SetProxy use.
            if (!lanproxy::ParseProxyAddr(text, out->ipv4, &out->port)) return false;
            out->configured = true;
            return true;
        }

        void UpdateLocalNet() {
            u32 ip = 0, mask = 0, gw = 0, dns1 = 0, dns2 = 0;
            unsigned len = 24;
            if (R_SUCCEEDED(nifmGetCurrentIpConfigInfo(&ip, &mask, &gw, &dns1, &dns2)) && ip) {
                len = static_cast<unsigned>(__builtin_popcount(mask));
                bsd_mitm::SetLocalNet(ntohl(ip), len);
            } else {
                bsd_mitm::SetLocalNet(0, 0);
            }
        }

    }  // namespace

    bool PersistProxyConfig(const char *proxy_text) {
        // Static buffers: ctl thread stack is 0x2000, keep 2 KB off it.
        static char in[2_KB];
        static char out[2_KB + 128];
        if (ReadWholeFile(ConfigPath, in, sizeof in) < 0) in[0] = 0;
        const int n = lanproxy::RewriteConfigProxy(in, proxy_text, out, sizeof out);
        if (n < 0) return false;
        return WriteWholeFile(ConfigPath, out, static_cast<size_t>(n));
    }

    void Log(const char *fmt, ...) {
        char line[600];
        const u64 ms = armTicksToNs(armGetSystemTick()) / 1'000'000;
        int n = util::SNPrintf(line, sizeof line, "[%5llu.%03llu] ", static_cast<unsigned long long>(ms / 1000),
                               static_cast<unsigned long long>(ms % 1000));
        va_list ap;
        va_start(ap, fmt);
        n += util::VSNPrintf(line + n, sizeof line - n - 1, fmt, ap);
        va_end(ap);
        if (n > static_cast<int>(sizeof line) - 2) n = sizeof line - 2;
        line[n++] = '\n';
        line[n] = 0;

        std::scoped_lock lk(g_log_mutex);
        if (g_log_open && g_log_offset + n <= LogMaxSize) {
            if (R_SUCCEEDED(fs::WriteFile(g_log_file, g_log_offset, line, n, fs::WriteOption::Flush))) g_log_offset += n;
        }
    }

    namespace init {

        void InitializeSystemModule() {
            R_ABORT_UNLESS(sm::Initialize());
            fs::InitializeForSystem();
            fs::SetEnabledAutoAbort(false);
        }

        void FinalizeSystemModule() {}

        void Startup() {
            init::InitializeAllocator(g_malloc_buffer, sizeof(g_malloc_buffer));
        }

    }

    void NORETURN Exit(int rc) {
        AMS_UNUSED(rc);
        bsd_mitm::UninstallForExit();
        ::svcExitProcess();
        __builtin_unreachable();
    }

    void Main() {
        stack_watch::AddCurrent("main");
        if (R_FAILED(fs::MountSdCard("sdmc"))) return;
        static_cast<void>(fs::CreateDirectory("sdmc:/config"));
        static_cast<void>(fs::CreateDirectory(ConfigDir));
        OpenLog();
        Log("lanproxy-nx sysmodule 0.1.2 starting");
        if (FileExists(DisabledPath)) {
            Log("%s exists: staying disabled", DisabledPath);
            return;
        }

        // Crash-loop guard: 3 boots in a row that died within 3 minutes
        // (starting file never cleared) -> stay off via the disabled file.
        {
            char buf[16] = {};
            const int count = ReadWholeFile(StartingPath, buf, sizeof buf) > 0 ? std::atoi(buf) : 0;
            if (count >= 3) {
                Log("crash guard: 3 early deaths in a row; disabling (delete %s and %s to retry)", DisabledPath, StartingPath);
                WriteWholeFile(DisabledPath, "crash guard\n", 12);
                static_cast<void>(fs::DeleteFile(StartingPath));
                return;
            }
            char out[16];
            WriteWholeFile(StartingPath, out, util::SNPrintf(out, sizeof out, "%d", count + 1));
        }

        Config cfg;
        LoadConfig(cfg);
        state::Proxy proxy;
        if (cfg.proxy[0] && ParseProxy(cfg.proxy, &proxy)) {
            state::SetProxy(proxy);
            Log("lanproxy: proxy %u.%u.%u.%u:%u", proxy.ipv4[0], proxy.ipv4[1], proxy.ipv4[2], proxy.ipv4[3], proxy.port);
        } else {
            Log("lanproxy: no valid proxy= in %s; capture off until configured", ConfigPath);
        }
        state::SetEnabled(std::strcmp(cfg.enabled, "off") != 0);
        Log("lanproxy: capture %s at boot", state::Enabled() ? "on" : "off");

        if (Result rc = nifmInitialize(NifmServiceType_Admin); R_FAILED(rc)) {
            Log("nifmInitialize failed: 0x%x (LAN exclusion uses private ranges only)", rc.GetValue());
        } else {
            UpdateLocalNet();
        }

        bool mitm_up = bsd_mitm::Start();
        if (!mitm_up) {
            Log("lanproxy: MITM not registered (another bsd MITM, e.g. tailscale-nx, may own it); retrying every 30 s");
        }
        if (!ctl::Start()) Log("lanproxy: ctl service failed; overlay won't work");

        Log("lanproxy: running");
        // Housekeeping: LAN exclusion current, MITM registration retry,
        // crash-guard clear once stable for 3 minutes.
        for (int round = 0;; round++) {
            os::SleepThread(TimeSpan::FromSeconds(10));
            UpdateLocalNet();
            if (round == 17) static_cast<void>(fs::DeleteFile(StartingPath));
            if (!mitm_up && round % 3 == 2) {
                mitm_up = bsd_mitm::Start();
                if (mitm_up) Log("lanproxy: MITM registered on retry");
            }
        }
    }

}

namespace ams {

    // A crash in this process: log where (offsets for addr2line), uninstall
    // the MITM so sm doesn't abort on the next bsd session, exit only us.
    void ExceptionHandler(FatalErrorContext *ctx) {
        static char line[640];
        const u64 base = ctx->module_base;
        auto off = [base](u64 a) { return a >= base ? a - base : a; };
        int n = util::SNPrintf(line, sizeof line, "CRASH desc 0x%x: pc +0x%lx lr +0x%lx far 0x%lx sp 0x%lx base 0x%lx x0 0x%lx x1 0x%lx; trace",
                               ctx->error_desc, off(ctx->pc), off(ctx->lr), ctx->far, ctx->sp, base, ctx->gprs[0], ctx->gprs[1]);
        for (u64 i = 0; i < ctx->stack_trace_size && i < 12 && n < static_cast<int>(sizeof line) - 24; i++) {
            n += util::SNPrintf(line + n, sizeof line - n, " +0x%lx", off(ctx->stack_trace[i]));
        }
        if (n > static_cast<int>(sizeof line) - 2) n = sizeof line - 2;
        line[n++] = '\n';
        if (g_log_open) {
            static_cast<void>(fs::WriteFile(g_log_file, g_log_offset, line, n, fs::WriteOption::Flush));
        }
        bsd_mitm::UninstallForExit();
        svcExitProcess();
        __builtin_unreachable();
    }

}

// libstratosphere routes operator new/delete through its allocator only when
// asked; send them to malloc (backed by g_malloc_buffer).
void *operator new(size_t size) { return std::malloc(size); }
void *operator new(size_t size, const std::nothrow_t &) { return std::malloc(size); }
void operator delete(void *p) { std::free(p); }
void operator delete(void *p, size_t) { std::free(p); }
void *operator new[](size_t size) { return std::malloc(size); }
void *operator new[](size_t size, const std::nothrow_t &) { return std::malloc(size); }
void operator delete[](void *p) { std::free(p); }
void operator delete[](void *p, size_t) { std::free(p); }
