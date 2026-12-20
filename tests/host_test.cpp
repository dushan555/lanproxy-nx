// Host test for the portable SOCKS5 client core.
// A fake SOCKS5 server runs in a std::thread on a loopback TCP socket and
// scripts exact reply bytes; the client side adapts a real (non-blocking)
// POSIX socket to the core's Io callbacks. POSIX is used ONLY in this test,
// never in socks5_client.{hpp,cpp}.
#include "socks5.hpp"
#include "dst.hpp"
#include "proxy_addr.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <string>
#include <cstdio>
#include <cstring>
#include <functional>
#include <thread>
#include <vector>

namespace socks5 = lanproxy::socks5;
using socks5::Error;

static int g_checks = 0;
static int g_failures = 0;

#define CHECK(cond)                                                     \
    do {                                                                \
        ++g_checks;                                                     \
        if (!(cond)) {                                                  \
            ++g_failures;                                               \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        }                                                               \
    } while (0)

#define CHECK_ERR(got, want)                                            \
    do {                                                                \
        ++g_checks;                                                     \
        Error g_ = (got), w_ = (want);                                  \
        if (g_ != w_) {                                                 \
            ++g_failures;                                               \
            std::printf("FAIL %s:%d: got %s, want %s\n", __FILE__,     \
                        __LINE__, socks5::to_string(g_),                \
                        socks5::to_string(w_));                         \
        }                                                               \
    } while (0)

static bool bytes_eq(const std::vector<uint8_t>& got,
                     std::vector<uint8_t> want) {
    if (got == want) return true;
    std::printf("  byte mismatch: got [");
    for (uint8_t b : got) std::printf("%02x ", b);
    std::printf("] want [");
    for (uint8_t b : want) std::printf("%02x ", b);
    std::printf("]\n");
    return false;
}

// ------------------------------------------------------- client adapter

struct ClientSock {
    int fd = -1;
    std::size_t send_chunk = SIZE_MAX;  // cap bytes per send() call
    std::size_t recv_chunk = SIZE_MAX;  // cap bytes per recv() call
    int fake_wouldblock_send = 0;       // spurious EAGAIN injection
    int fake_wouldblock_recv = 0;
};

static int cb_poll(void* ctx, bool want_read, bool want_write,
                   int timeout_ms) {
    auto* c = static_cast<ClientSock*>(ctx);
    pollfd pfd{};
    pfd.fd = c->fd;
    pfd.events = static_cast<short>((want_read ? POLLIN : 0) |
                                    (want_write ? POLLOUT : 0));
    int r;
    do {
        r = ::poll(&pfd, 1, timeout_ms);
    } while (r < 0 && errno == EINTR);
    if (r > 0 && (pfd.revents & (POLLERR | POLLNVAL))) return -1;
    return r;  // >0 ready (incl. POLLHUP: recv will report EOF), 0 timeout
}

static int cb_send(void* ctx, const uint8_t* buf, std::size_t len) {
    auto* c = static_cast<ClientSock*>(ctx);
    if (c->fake_wouldblock_send > 0) {
        --c->fake_wouldblock_send;
        return socks5::kWouldBlock;
    }
    if (len > c->send_chunk) len = c->send_chunk;
    ssize_t n = ::send(c->fd, buf, len, MSG_NOSIGNAL);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
        return socks5::kWouldBlock;
    return static_cast<int>(n);
}

static int cb_recv(void* ctx, uint8_t* buf, std::size_t len) {
    auto* c = static_cast<ClientSock*>(ctx);
    if (c->fake_wouldblock_recv > 0) {
        --c->fake_wouldblock_recv;
        return socks5::kWouldBlock;
    }
    if (len > c->recv_chunk) len = c->recv_chunk;
    ssize_t n = ::recv(c->fd, buf, len, 0);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
        return socks5::kWouldBlock;
    return static_cast<int>(n);  // 0 == EOF
}

// --------------------------------------------------------- fake server

struct Observed {
    std::vector<uint8_t> greeting;
    std::vector<uint8_t> request;
    bool server_ok = true;
};

static bool srv_read(int fd, std::size_t n, std::vector<uint8_t>& out) {
    out.clear();
    uint8_t buf[64];
    while (out.size() < n) {
        ssize_t r = ::recv(fd, buf, std::min(sizeof(buf), n - out.size()), 0);
        if (r <= 0) return false;
        out.insert(out.end(), buf, buf + r);
    }
    return true;
}

static bool srv_send(int fd, const std::vector<uint8_t>& data,
                     bool fragment = false) {
    std::size_t off = 0;
    while (off < data.size()) {
        std::size_t chunk = fragment ? 1 : data.size() - off;
        ssize_t n = ::send(fd, data.data() + off, chunk, MSG_NOSIGNAL);
        if (n <= 0) return false;
        off += static_cast<std::size_t>(n);
        if (fragment) ::usleep(1000);  // force short reads on the client
    }
    return true;
}

// Standard scripted handshake: record greeting, accept no-auth, record the
// CONNECT request (request_len bytes), then send `reply`.
static std::function<void(int, Observed&)> script_reply(
    std::size_t request_len, std::vector<uint8_t> reply,
    bool fragment = false) {
    return [=](int fd, Observed& obs) {
        obs.server_ok &= srv_read(fd, 3, obs.greeting);
        obs.server_ok &= srv_send(fd, {0x05, 0x00}, fragment);
        obs.server_ok &= srv_read(fd, request_len, obs.request);
        obs.server_ok &= srv_send(fd, reply, fragment);
    };
}

struct Outcome {
    socks5::Result result;
    Observed observed;
    long elapsed_ms = 0;
};

// Spin up the fake server on an ephemeral loopback port, connect a client
// socket to it, run socks5::connect, optionally poke the tunnel afterwards.
static Outcome run_case(const std::function<void(int, Observed&)>& script,
                        const socks5::Target& target, int timeout_ms = 3000,
                        const std::function<void(ClientSock&)>& tweak = {},
                        const std::function<void(int)>& after = {}) {
    int listen_fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    ::bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    ::listen(listen_fd, 1);
    socklen_t alen = sizeof(addr);
    ::getsockname(listen_fd, reinterpret_cast<sockaddr*>(&addr), &alen);

    Observed observed;
    std::thread server([&] {
        int fd = ::accept(listen_fd, nullptr, nullptr);
        if (fd < 0) {
            observed.server_ok = false;
            return;
        }
        timeval tv{3, 0};
        ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        script(fd, observed);
        ::close(fd);
    });

    ClientSock client;
    client.fd = ::socket(AF_INET, SOCK_STREAM, 0);
    ::connect(client.fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    int flags = ::fcntl(client.fd, F_GETFL, 0);
    ::fcntl(client.fd, F_SETFL, flags | O_NONBLOCK);
    if (tweak) tweak(client);

    socks5::Io io;
    io.ctx = &client;
    io.poll = cb_poll;
    io.send = cb_send;
    io.recv = cb_recv;

    auto t0 = std::chrono::steady_clock::now();
    Outcome out;
    out.result = socks5::connect(io, target, timeout_ms);
    out.elapsed_ms = static_cast<long>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0)
            .count());
    if (after && out.result.ok()) after(client.fd);
    ::close(client.fd);
    server.join();
    ::close(listen_fd);
    out.observed = observed;
    return out;
}

// ----------------------------------------------------------------- cases

static void test_ipv4_success_and_echo() {
    std::printf("[case] IPv4 success + handshake bytes + echo\n");
    auto script = [](int fd, Observed& obs) {
        obs.server_ok &= srv_read(fd, 3, obs.greeting);
        obs.server_ok &= srv_send(fd, {0x05, 0x00});
        obs.server_ok &= srv_read(fd, 10, obs.request);
        // bound 127.0.0.1:1080
        obs.server_ok &= srv_send(
            fd, {0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x04, 0x38});
        std::vector<uint8_t> payload;
        obs.server_ok &= srv_read(fd, 4, payload);  // echo tunnel payload
        obs.server_ok &= srv_send(fd, payload);
    };
    std::string echoed;
    Outcome o = run_case(
        script, socks5::Target::ipv4(93, 184, 216, 34, 443), 3000, {},
        [&](int fd) {
            // Tunnel must start exactly at the first payload byte.
            const char* msg = "ping";
            ::send(fd, msg, 4, MSG_NOSIGNAL);
            char buf[4] = {};
            std::size_t got = 0;
            while (got < 4) {
                pollfd pfd{fd, POLLIN, 0};
                if (::poll(&pfd, 1, 2000) <= 0) break;
                ssize_t n = ::recv(fd, buf + got, 4 - got, 0);
                if (n <= 0) break;
                got += static_cast<std::size_t>(n);
            }
            echoed.assign(buf, got);
        });
    CHECK_ERR(o.result.error, Error::Ok);
    CHECK(o.observed.server_ok);
    CHECK(bytes_eq(o.observed.greeting, {0x05, 0x01, 0x00}));
    CHECK(bytes_eq(o.observed.request,
                   {0x05, 0x01, 0x00, 0x01, 93, 184, 216, 34, 0x01, 0xBB}));
    CHECK(o.result.reply_code == 0);
    CHECK(std::strcmp(o.result.bound_host, "127.0.0.1") == 0);
    CHECK(o.result.bound_port == 1080);
    CHECK(echoed == "ping");
}

static void test_ipv6_success() {
    std::printf("[case] IPv6 success + handshake bytes\n");
    socks5::Target target;
    CHECK(socks5::Target::parse("2001:db8::1", 443, target));
    // reply: bound ::1 port 1080
    std::vector<uint8_t> reply = {0x05, 0x00, 0x00, 0x04};
    reply.insert(reply.end(), 15, 0x00);
    reply.push_back(0x01);
    reply.push_back(0x04);
    reply.push_back(0x38);
    Outcome o = run_case(script_reply(22, reply), target);
    CHECK_ERR(o.result.error, Error::Ok);
    CHECK(bytes_eq(o.observed.greeting, {0x05, 0x01, 0x00}));
    std::vector<uint8_t> want_req = {0x05, 0x01, 0x00, 0x04, 0x20, 0x01,
                                     0x0d, 0xb8};
    want_req.insert(want_req.end(), 11, 0x00);
    want_req.push_back(0x01);
    want_req.push_back(0x01);
    want_req.push_back(0xBB);  // 443
    CHECK(bytes_eq(o.observed.request, want_req));
    CHECK(std::strcmp(o.result.bound_host, "::1") == 0);
    CHECK(o.result.bound_port == 1080);
}

static void test_fragmented_and_partial_io() {
    std::printf("[case] fragmented replies + 1-byte send/recv + EAGAIN\n");
    Outcome o = run_case(
        script_reply(10,
                     {0x05, 0x00, 0x00, 0x01, 10, 0, 0, 9, 0x1F, 0x90},
                     /*fragment=*/true),
        socks5::Target::ipv4(10, 0, 0, 1, 80), 3000,
        [](ClientSock& c) {
            c.send_chunk = 1;
            c.recv_chunk = 1;
            c.fake_wouldblock_send = 3;
            c.fake_wouldblock_recv = 3;
        });
    CHECK_ERR(o.result.error, Error::Ok);
    CHECK(bytes_eq(o.observed.request,
                   {0x05, 0x01, 0x00, 0x01, 10, 0, 0, 1, 0x00, 0x50}));
    CHECK(std::strcmp(o.result.bound_host, "10.0.0.9") == 0);
    CHECK(o.result.bound_port == 8080);
}

static void test_domain_bound() {
    std::printf("[case] domain BND.ADDR in reply is consumed\n");
    std::vector<uint8_t> reply = {0x05, 0x00, 0x00, 0x03, 11};
    const char* host = "proxy.local";
    reply.insert(reply.end(), host, host + 11);
    reply.push_back(0x04);
    reply.push_back(0x38);
    Outcome o = run_case(script_reply(10, reply),
                         socks5::Target::ipv4(1, 2, 3, 4, 22));
    CHECK_ERR(o.result.error, Error::Ok);
    CHECK(o.result.bound_atyp == 0x03);
    CHECK(std::strcmp(o.result.bound_host, "proxy.local") == 0);
    CHECK(o.result.bound_port == 1080);
}

static void test_reject_codes() {
    std::printf("[case] REP reject codes 1..8 + unknown\n");
    const struct {
        uint8_t rep;
        Error want;
    } cases[] = {
        {0x01, Error::GeneralFailure},
        {0x02, Error::NotAllowed},
        {0x03, Error::NetworkUnreachable},
        {0x04, Error::HostUnreachable},
        {0x05, Error::ConnectionRefused},
        {0x06, Error::TtlExpired},
        {0x07, Error::CommandNotSupported},
        {0x08, Error::AddressTypeNotSupported},
        {0x63, Error::UnknownReply},
    };
    for (auto c : cases) {
        Outcome o = run_case(
            script_reply(10, {0x05, c.rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0}),
            socks5::Target::ipv4(1, 2, 3, 4, 80));
        CHECK_ERR(o.result.error, c.want);
        CHECK(o.result.reply_code == c.rep);
    }
    // Rejection with a truncated BND tail still reports the REP error.
    Outcome o = run_case(
        script_reply(10, {0x05, 0x05, 0x00, 0x01, 0x7F, 0x00}),
        socks5::Target::ipv4(1, 2, 3, 4, 80));
    CHECK_ERR(o.result.error, Error::ConnectionRefused);
    CHECK(o.result.reply_code == 0x05);
}

static void test_method_rejection() {
    std::printf("[case] method 0xFF / unsupported method\n");
    auto script = [](uint8_t method) {
        return [method](int fd, Observed& obs) {
            obs.server_ok &= srv_read(fd, 3, obs.greeting);
            obs.server_ok &= srv_send(fd, {0x05, method});
        };
    };
    Outcome o1 = run_case(script(0xFF), socks5::Target::ipv4(1, 2, 3, 4, 80));
    CHECK_ERR(o1.result.error, Error::NoAcceptableMethod);
    CHECK(bytes_eq(o1.observed.greeting, {0x05, 0x01, 0x00}));
    Outcome o2 = run_case(script(0x02), socks5::Target::ipv4(1, 2, 3, 4, 80));
    CHECK_ERR(o2.result.error, Error::UnsupportedMethod);
}

static void test_bad_version_and_atyp() {
    std::printf("[case] bad VER / bad ATYP\n");
    Outcome o1 = run_case(
        [](int fd, Observed& obs) {
            obs.server_ok &= srv_read(fd, 3, obs.greeting);
            obs.server_ok &= srv_send(fd, {0x04, 0x00});  // SOCKS4?!
        },
        socks5::Target::ipv4(1, 2, 3, 4, 80));
    CHECK_ERR(o1.result.error, Error::BadVersion);

    Outcome o2 = run_case(script_reply(10, {0x04, 0x00, 0x00, 0x01, 0, 0, 0,
                                            0, 0, 0}),
                          socks5::Target::ipv4(1, 2, 3, 4, 80));
    CHECK_ERR(o2.result.error, Error::BadVersion);

    Outcome o3 = run_case(
        script_reply(10, {0x05, 0x00, 0x00, 0x02, 0, 0}),  // ATYP 0x02: bogus
        socks5::Target::ipv4(1, 2, 3, 4, 80));
    CHECK_ERR(o3.result.error, Error::BadAddressType);
}

static void test_short_reads() {
    std::printf("[case] short reads (EOF mid-reply)\n");
    // 1 of 2 greeting-reply bytes, then close.
    Outcome o1 = run_case(
        [](int fd, Observed& obs) {
            obs.server_ok &= srv_read(fd, 3, obs.greeting);
            obs.server_ok &= srv_send(fd, {0x05});
        },
        socks5::Target::ipv4(1, 2, 3, 4, 80));
    CHECK_ERR(o1.result.error, Error::ConnectionClosed);

    // 3 of 4 connect-reply header bytes, then close.
    Outcome o2 = run_case(script_reply(10, {0x05, 0x00, 0x00}),
                          socks5::Target::ipv4(1, 2, 3, 4, 80));
    CHECK_ERR(o2.result.error, Error::ConnectionClosed);

    // Full header (REP=0) but only 2 of 6 BND bytes, then close.
    Outcome o3 = run_case(
        script_reply(10, {0x05, 0x00, 0x00, 0x01, 127, 0}),
        socks5::Target::ipv4(1, 2, 3, 4, 80));
    CHECK_ERR(o3.result.error, Error::ConnectionClosed);
    CHECK(o3.result.reply_code == 0);

    // Immediate close without any reply.
    Outcome o4 = run_case(
        [](int fd, Observed& obs) {
            obs.server_ok &= srv_read(fd, 3, obs.greeting);
        },
        socks5::Target::ipv4(1, 2, 3, 4, 80));
    CHECK_ERR(o4.result.error, Error::ConnectionClosed);
}

static void test_timeout() {
    std::printf("[case] timeout (server never replies)\n");
    Outcome o = run_case(
        [](int fd, Observed& obs) {
            obs.server_ok &= srv_read(fd, 3, obs.greeting);
            ::usleep(600 * 1000);
        },
        socks5::Target::ipv4(1, 2, 3, 4, 80), /*timeout_ms=*/150);
    CHECK_ERR(o.result.error, Error::Timeout);
    CHECK(o.elapsed_ms >= 100 && o.elapsed_ms < 500);
    std::printf("  elapsed %ld ms for 150 ms budget\n", o.elapsed_ms);
}

static void test_invalid_args_and_parse() {
    std::printf("[case] invalid args + IP literal parsing\n");
    socks5::Io empty_io;
    CHECK_ERR(socks5::connect(empty_io, socks5::Target::ipv4(1, 2, 3, 4, 80),
                              1000)
                  .error,
              Error::InvalidArgument);

    ClientSock dummy;
    socks5::Io io;
    io.ctx = &dummy;
    io.poll = cb_poll;
    io.send = cb_send;
    io.recv = cb_recv;
    CHECK_ERR(socks5::connect(io, socks5::Target::ipv4(1, 2, 3, 4, 0), 1000)
                  .error,
              Error::InvalidArgument);  // port 0
    CHECK_ERR(socks5::connect(io, socks5::Target::ipv4(1, 2, 3, 4, 80), -2)
                  .error,
              Error::InvalidArgument);  // bad timeout

    socks5::Target t;
    CHECK(socks5::Target::parse("192.168.1.1", 1080, t));
    CHECK(t.type == socks5::Target::Type::IPv4 && t.addr[0] == 192 &&
          t.addr[3] == 1 && t.port == 1080);
    CHECK(socks5::Target::parse("::", 80, t));
    CHECK(t.type == socks5::Target::Type::IPv6);
    CHECK(socks5::Target::parse("::ffff:192.0.2.1", 80, t));
    CHECK(t.addr[10] == 0xFF && t.addr[11] == 0xFF && t.addr[12] == 192 &&
          t.addr[15] == 1);
    CHECK(socks5::Target::parse("2001:db8:0:0:0:0:2:1", 80, t));
    CHECK(t.addr[0] == 0x20 && t.addr[1] == 0x01 && t.addr[13] == 0x02 &&
          t.addr[15] == 0x01);
    CHECK(socks5::Target::parse("fe80::a634:d9ff:fe07:c5a8", 80, t));

    const char* bad[] = {"",           "example.com",  "256.0.0.1",
                         "01.2.3.4",   "1.2.3",        "1.2.3.4.5",
                         "1::2::3",    "12345::",      "1:2:3:4:5:6:7",
                         "1:2:3:4:5:6:7:8::", "fe80::1%eth0",
                         "::ffff:999.0.2.1",  ":1:2:3:4:5:6:7:8",
                         "1:2:3:4:5:6:7:8:",  "gggg::1", "1.2.3.-4"};
    for (const char* s : bad) {
        socks5::Target before = socks5::Target::ipv4(9, 9, 9, 9, 9);
        t = before;
        CHECK(!socks5::Target::parse(s, 80, t));
        CHECK(t.addr[0] == 9 && t.port == 9);  // untouched on failure
    }
}

int main() {
    test_ipv4_success_and_echo();
    test_ipv6_success();
    test_fragmented_and_partial_io();
    test_domain_bound();
    test_reject_codes();
    test_method_rejection();
    test_bad_version_and_atyp();
    test_short_reads();
    test_timeout();
    test_invalid_args_and_parse();
    // Destination classification (dst.hpp).
    {
        using lanproxy::IsDirectV4;
        const lanproxy::LocalNet local{0xC0A80164u, 24};  // 192.168.1.100/24
        auto ip = [](unsigned a,unsigned b,unsigned c,unsigned d){return (a<<24)|(b<<16)|(c<<8)|d;};
        struct { uint32_t ip; bool direct; } cases[] = {
            {ip(8,8,8,8), false}, {ip(1,1,1,1), false}, {ip(203,0,113,9), false},
            {ip(127,0,0,1), true}, {ip(10,0,0,5), true}, {ip(172,16,0,5), true},
            {ip(172,32,0,5), false}, {ip(192,168,1,10), true}, {ip(100,92,73,109), true},
            {ip(169,254,1,1), true}, {ip(224,0,0,1), true}, {ip(255,255,255,255), true},
            {0, true},
        };
        for (auto &c : cases) { g_checks++; if (IsDirectV4(c.ip, local) != c.direct) g_failures++; }
        const uint8_t v6global[16] = {0x26,0x06,0x47,0x00};
        const uint8_t v6ula[16] = {0xFD,0x00};
        const uint8_t v6ll[16] = {0xFE,0x80};
        g_checks += 3;
        if (lanproxy::IsDirectV6(v6global)) g_failures++;
        if (!lanproxy::IsDirectV6(v6ula)) g_failures++;
        if (!lanproxy::IsDirectV6(v6ll)) g_failures++;
    }
    // Proxy address parsing + config rewrite (proxy_addr.hpp).
    {
        uint8_t ip[4]; uint16_t port;
        CHECK(lanproxy::ParseProxyAddr("192.168.1.15:7897", ip, &port));
        CHECK(ip[0]==192 && ip[1]==168 && ip[2]==1 && ip[3]==15 && port==7897);
        CHECK(lanproxy::ParseProxyAddr("0.0.0.0:1", ip, &port) && port==1);
        CHECK(lanproxy::ParseProxyAddr("255.255.255.255:65535", ip, &port) && port==65535);
        const char *bad[] = {"", "192.168.1.15", "192.168.1.15:", ":7897",
            "192.168.1.256:7897", "192.168.1:7897", "192.168.1.15.1:7897",
            "192.168.01.15:7897", "192.168.1.15:0", "192.168.1.15:65536",
            "192.168.1.15:07897", "192.168.1.15:7897x", " 192.168.1.15:7897",
            "192.168.1.15:7897 ", "a.b.c.d:7897", "192.168.1.-1:7897",
            "192.168.1.15:-1", "192..1.15:7897", nullptr};
        for (const char *b : bad) CHECK(!lanproxy::ParseProxyAddr(b, ip, &port));
        // untouched on failure
        ip[0]=9; port=9;
        CHECK(!lanproxy::ParseProxyAddr("999.1.1.1:1", ip, &port));
        CHECK(ip[0]==9 && port==9);

        char out[512];
        int n = lanproxy::RewriteConfigProxy(
            "# comment\nproxy=10.0.0.1:1\nenabled=off\n", "192.168.1.15:7897", out, sizeof out);
        CHECK(n > 0 && std::string(out) == "# comment\nproxy=192.168.1.15:7897\nenabled=off\n");
        n = lanproxy::RewriteConfigProxy("enabled=on\n", "1.2.3.4:5", out, sizeof out);
        CHECK(n > 0 && std::string(out) == "enabled=on\nproxy=1.2.3.4:5\n");
        n = lanproxy::RewriteConfigProxy("", "1.2.3.4:5", out, sizeof out);
        CHECK(n > 0 && std::string(out) == "proxy=1.2.3.4:5\n");
        n = lanproxy::RewriteConfigProxy(nullptr, "1.2.3.4:5", out, sizeof out);
        CHECK(n > 0 && std::string(out) == "proxy=1.2.3.4:5\n");
        // duplicate proxy= lines dropped, first replaced in place
        n = lanproxy::RewriteConfigProxy("proxy=1.1.1.1:1\nenabled=on\nproxy=2.2.2.2:2\n",
                                         "3.3.3.3:3", out, sizeof out);
        CHECK(n > 0 && std::string(out) == "proxy=3.3.3.3:3\nenabled=on\n");
        // no trailing newline in input
        n = lanproxy::RewriteConfigProxy("enabled=on", "1.2.3.4:5", out, sizeof out);
        CHECK(n > 0 && std::string(out) == "enabled=on\nproxy=1.2.3.4:5\n");
        // CRLF proxy line replaced cleanly, other CRLF lines preserved
        n = lanproxy::RewriteConfigProxy("proxy=1.1.1.1:1\r\nenabled=on\r\n", "3.3.3.3:3", out, sizeof out);
        CHECK(n > 0 && std::string(out) == "proxy=3.3.3.3:3\nenabled=on\r\n");
        // too small buffer
        char tiny[8];
        CHECK(lanproxy::RewriteConfigProxy("enabled=on\n", "192.168.1.15:7897", tiny, sizeof tiny) == -1);
    }
    std::printf("\n%d checks, %d failures -> %s\n", g_checks, g_failures,
                g_failures == 0 ? "PASS" : "FAIL");
    return g_failures == 0 ? 0 : 1;
}
