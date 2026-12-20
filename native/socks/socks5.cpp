// Portable SOCKS5 client core implementation. See socks5.hpp.
// Only <chrono>/<cstring> from the standard library; no platform headers.
#include "socks5.hpp"

#include <chrono>
#include <cstring>

namespace lanproxy {
namespace socks5 {
namespace {

// ------------------------------------------------------------- utilities

int64_t default_now_ms() noexcept {
    using namespace std::chrono;
    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch())
        .count();
}

struct Deadline {
    const Io& io;
    bool infinite;
    int64_t timeout_ms;  // original budget, for clamping
    int64_t end_ms;

    int64_t now() const noexcept {
        return io.now_ms ? io.now_ms(io.ctx) : default_now_ms();
    }
    // Milliseconds left to wait; -1 if infinite, otherwise >= 0.
    // Returning 0 still gives poll one non-blocking chance, so an
    // already-ready socket can make progress with timeout_ms == 0.
    int remaining() const noexcept {
        if (infinite) return -1;
        int64_t left = end_ms - now();
        if (left < 0) left = 0;
        if (left > timeout_ms) left = timeout_ms;  // clock stepped back
        return static_cast<int>(left);
    }
};

// Send/recv exactly len bytes, looping over partial transfers and
// kWouldBlock, gated by poll so the deadline is honoured.
Error send_exact(const Io& io, const Deadline& dl, const uint8_t* buf,
                 std::size_t len) noexcept {
    std::size_t off = 0;
    while (off < len) {
        int p = io.poll(io.ctx, /*want_read=*/false, /*want_write=*/true,
                        dl.remaining());
        if (p == 0) return Error::Timeout;
        if (p < 0) return Error::IoPoll;
        int n = io.send(io.ctx, buf + off, len - off);
        if (n == kWouldBlock) continue;
        if (n == 0) return Error::ConnectionClosed;
        if (n < 0 || static_cast<std::size_t>(n) > len - off)
            return Error::IoSend;
        off += static_cast<std::size_t>(n);
    }
    return Error::Ok;
}

Error recv_exact(const Io& io, const Deadline& dl, uint8_t* buf,
                 std::size_t len) noexcept {
    std::size_t off = 0;
    while (off < len) {
        int p = io.poll(io.ctx, /*want_read=*/true, /*want_write=*/false,
                        dl.remaining());
        if (p == 0) return Error::Timeout;
        if (p < 0) return Error::IoPoll;
        int n = io.recv(io.ctx, buf + off, len - off);
        if (n == kWouldBlock) continue;
        if (n == 0) return Error::ConnectionClosed;  // EOF, incl. short read
        if (n < 0 || static_cast<std::size_t>(n) > len - off)
            return Error::IoRecv;
        off += static_cast<std::size_t>(n);
    }
    return Error::Ok;
}

// ------------------------------------------------------------ IP parsing

bool parse_ipv4(const char* s, std::size_t len, uint8_t out[4]) noexcept {
    std::size_t i = 0;
    for (int part = 0; part < 4; ++part) {
        if (i >= len || s[i] < '0' || s[i] > '9') return false;
        std::size_t start = i;
        int value = 0;
        while (i < len && s[i] >= '0' && s[i] <= '9') {
            value = value * 10 + (s[i] - '0');
            if (value > 255) return false;
            ++i;
        }
        if (i - start > 1 && s[start] == '0') return false;  // leading zero
        if (i - start > 3) return false;
        out[part] = static_cast<uint8_t>(value);
        if (part < 3) {
            if (i >= len || s[i] != '.') return false;
            ++i;
        }
    }
    return i == len;
}

int hex_val(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// Parse one side of an IPv6 literal (no "::" inside) into 16-bit groups.
// An embedded IPv4 tail counts as two groups and is only accepted when
// allow_ipv4_tail. Empty side (adjacent to "::") yields zero groups.
bool parse_ipv6_side(const char* s, std::size_t len, bool allow_ipv4_tail,
                     uint16_t groups[8], int& count) noexcept {
    count = 0;
    if (len == 0) return true;
    std::size_t i = 0;
    while (i < len) {
        // Find end of this token.
        std::size_t j = i;
        while (j < len && s[j] != ':') ++j;
        std::size_t tok_len = j - i;
        if (tok_len == 0) return false;  // stray ':' (not part of "::")

        bool has_dot = false;
        for (std::size_t k = i; k < j; ++k)
            if (s[k] == '.') has_dot = true;

        if (has_dot) {
            if (!allow_ipv4_tail || j != len) return false;
            uint8_t v4[4];
            if (!parse_ipv4(s + i, tok_len, v4)) return false;
            if (count + 2 > 8) return false;
            groups[count++] =
                static_cast<uint16_t>((v4[0] << 8) | v4[1]);
            groups[count++] =
                static_cast<uint16_t>((v4[2] << 8) | v4[3]);
        } else {
            if (tok_len > 4) return false;
            int value = 0;
            for (std::size_t k = i; k < j; ++k) {
                int h = hex_val(s[k]);
                if (h < 0) return false;
                value = value * 16 + h;
            }
            if (count + 1 > 8) return false;
            groups[count++] = static_cast<uint16_t>(value);
        }
        i = j;
        if (i < len) {  // consume ':' separator; must not be trailing
            ++i;
            if (i >= len) return false;
        }
    }
    return true;
}

bool parse_ipv6(const char* s, std::size_t len, uint8_t out[16]) noexcept {
    if (len == 0) return false;
    for (std::size_t i = 0; i < len; ++i)
        if (s[i] == '%') return false;  // zone ids not supported

    // Locate "::" (at most one).
    std::size_t dc = len;  // position of "::", len == not found
    for (std::size_t i = 0; i + 1 < len; ++i) {
        if (s[i] == ':' && s[i + 1] == ':') {
            if (dc != len) return false;  // second "::"
            dc = i;
            ++i;
        }
    }

    uint16_t groups[8] = {};
    if (dc == len) {
        int count = 0;
        if (!parse_ipv6_side(s, len, /*allow_ipv4_tail=*/true, groups, count))
            return false;
        if (count != 8) return false;
    } else {
        uint16_t left[8] = {}, right[8] = {};
        int lc = 0, rc = 0;
        if (!parse_ipv6_side(s, dc, /*allow_ipv4_tail=*/false, left, lc))
            return false;
        if (!parse_ipv6_side(s + dc + 2, len - dc - 2,
                             /*allow_ipv4_tail=*/true, right, rc))
            return false;
        // "::" stands for at least one all-zero group.
        if (lc + rc > 7) return false;
        int idx = 0;
        for (int i = 0; i < lc; ++i) groups[idx++] = left[i];
        idx += 8 - lc - rc;  // zero groups (already zero-initialised)
        for (int i = 0; i < rc; ++i) groups[idx++] = right[i];
    }
    for (int i = 0; i < 8; ++i) {
        out[2 * i] = static_cast<uint8_t>(groups[i] >> 8);
        out[2 * i + 1] = static_cast<uint8_t>(groups[i] & 0xFF);
    }
    return true;
}

// ----------------------------------------------------------- IP printing

void format_ipv4(const uint8_t a[4], char* out, std::size_t cap) noexcept {
    // Hand-rolled: no snprintf dependency on locale etc.
    std::size_t pos = 0;
    for (int part = 0; part < 4; ++part) {
        if (part && pos + 1 < cap) out[pos++] = '.';
        char tmp[3];
        int n = 0;
        int v = a[part];
        if (v == 0) tmp[n++] = '0';
        while (v > 0) {
            tmp[n++] = static_cast<char>('0' + v % 10);
            v /= 10;
        }
        while (n > 0 && pos + 1 < cap) out[pos++] = tmp[--n];
    }
    if (cap) out[pos < cap ? pos : cap - 1] = '\0';
}

void format_ipv6(const uint8_t a[16], char* out, std::size_t cap) noexcept {
    uint16_t g[8];
    for (int i = 0; i < 8; ++i)
        g[i] = static_cast<uint16_t>((a[2 * i] << 8) | a[2 * i + 1]);
    // Longest run of >= 2 zero groups becomes "::".
    int best_start = -1, best_len = 0;
    for (int i = 0; i < 8;) {
        if (g[i] != 0) { ++i; continue; }
        int j = i;
        while (j < 8 && g[j] == 0) ++j;
        if (j - i > best_len) { best_len = j - i; best_start = i; }
        i = j;
    }
    if (best_len < 2) best_start = -1;

    std::size_t pos = 0;
    auto putc_ = [&](char c) {
        if (pos + 1 < cap) out[pos++] = c;
    };
    for (int i = 0; i < 8;) {
        if (i == best_start) {
            putc_(':');
            putc_(':');
            i += best_len;
            if (i >= 8) break;
            continue;  // next group follows "::" with no extra ':'
        }
        if (pos > 0 && out[pos - 1] != ':') putc_(':');
        // hex without leading zeros
        bool started = false;
        for (int shift = 12; shift >= 0; shift -= 4) {
            int d = (g[i] >> shift) & 0xF;
            if (d || started || shift == 0) {
                putc_(static_cast<char>(d < 10 ? '0' + d : 'a' + d - 10));
                started = true;
            }
        }
        ++i;
    }
    if (pos == 0) { putc_(':'); putc_(':'); }  // unreachable, defensive
    if (cap) out[pos < cap ? pos : cap - 1] = '\0';
}

}  // namespace

// ---------------------------------------------------------------- errors

const char* to_string(Error e) noexcept {
    switch (e) {
        case Error::Ok: return "ok";
        case Error::InvalidArgument: return "invalid argument";
        case Error::Timeout: return "timeout";
        case Error::IoPoll: return "poll error";
        case Error::IoSend: return "send error";
        case Error::IoRecv: return "recv error";
        case Error::ConnectionClosed: return "connection closed";
        case Error::BadVersion: return "bad SOCKS version in reply";
        case Error::NoAcceptableMethod: return "no acceptable auth method";
        case Error::UnsupportedMethod: return "unsupported auth method";
        case Error::GeneralFailure: return "general SOCKS server failure";
        case Error::NotAllowed: return "connection not allowed by ruleset";
        case Error::NetworkUnreachable: return "network unreachable";
        case Error::HostUnreachable: return "host unreachable";
        case Error::ConnectionRefused: return "connection refused";
        case Error::TtlExpired: return "TTL expired";
        case Error::CommandNotSupported: return "command not supported";
        case Error::AddressTypeNotSupported:
            return "address type not supported";
        case Error::UnknownReply: return "unknown SOCKS reply code";
        case Error::BadAddressType: return "bad address type in reply";
    }
    return "unknown error";
}

Error error_from_reply_code(uint8_t rep) noexcept {
    switch (rep) {
        case 0x00: return Error::Ok;
        case 0x01: return Error::GeneralFailure;
        case 0x02: return Error::NotAllowed;
        case 0x03: return Error::NetworkUnreachable;
        case 0x04: return Error::HostUnreachable;
        case 0x05: return Error::ConnectionRefused;
        case 0x06: return Error::TtlExpired;
        case 0x07: return Error::CommandNotSupported;
        case 0x08: return Error::AddressTypeNotSupported;
        default: return Error::UnknownReply;
    }
}

// ---------------------------------------------------------------- target

Target Target::ipv4(uint8_t a, uint8_t b, uint8_t c, uint8_t d,
                    uint16_t port) noexcept {
    Target t;
    t.type = Type::IPv4;
    t.addr[0] = a; t.addr[1] = b; t.addr[2] = c; t.addr[3] = d;
    t.port = port;
    return t;
}

Target Target::ipv4(const uint8_t addr4[4], uint16_t port) noexcept {
    return ipv4(addr4[0], addr4[1], addr4[2], addr4[3], port);
}

Target Target::ipv6(const uint8_t addr16[16], uint16_t port) noexcept {
    Target t;
    t.type = Type::IPv6;
    std::memcpy(t.addr, addr16, 16);
    t.port = port;
    return t;
}

bool Target::parse(const char* ip_literal, uint16_t port,
                   Target& out) noexcept {
    if (!ip_literal || !*ip_literal) return false;
    std::size_t len = std::strlen(ip_literal);
    bool has_colon = false;
    for (std::size_t i = 0; i < len; ++i)
        if (ip_literal[i] == ':') has_colon = true;

    Target t;
    t.port = port;
    if (has_colon) {
        if (!parse_ipv6(ip_literal, len, t.addr)) return false;
        t.type = Type::IPv6;
    } else {
        if (!parse_ipv4(ip_literal, len, t.addr)) return false;
        t.type = Type::IPv4;
    }
    out = t;
    return true;
}

// --------------------------------------------------------------- connect

Result connect(const Io& io, const Target& target, int timeout_ms) noexcept {
    Result result;
    auto fail = [&](Error e) {
        result.error = e;
        return result;
    };

    if (!io.poll || !io.send || !io.recv) return fail(Error::InvalidArgument);
    if (target.type != Target::Type::IPv4 &&
        target.type != Target::Type::IPv6)
        return fail(Error::InvalidArgument);
    if (target.port == 0) return fail(Error::InvalidArgument);
    if (timeout_ms < -1) return fail(Error::InvalidArgument);

    Deadline dl{io, timeout_ms == -1,
                timeout_ms < 0 ? 0 : timeout_ms, 0};
    if (!dl.infinite) dl.end_ms = dl.now() + dl.timeout_ms;

    // --- greeting: VER=5, NMETHODS=1, METHOD=0x00 (no auth) ---
    const uint8_t greeting[3] = {0x05, 0x01, 0x00};
    if (Error e = send_exact(io, dl, greeting, sizeof(greeting));
        e != Error::Ok)
        return fail(e);

    uint8_t method_reply[2] = {};
    if (Error e = recv_exact(io, dl, method_reply, sizeof(method_reply));
        e != Error::Ok)
        return fail(e);
    if (method_reply[0] != 0x05) return fail(Error::BadVersion);
    if (method_reply[1] == 0xFF) return fail(Error::NoAcceptableMethod);
    if (method_reply[1] != 0x00) return fail(Error::UnsupportedMethod);

    // --- request: VER CMD=CONNECT RSV ATYP DST.ADDR DST.PORT ---
    uint8_t request[4 + 16 + 2] = {};
    request[0] = 0x05;
    request[1] = 0x01;  // CONNECT
    request[2] = 0x00;  // RSV
    request[3] = static_cast<uint8_t>(target.type);
    std::size_t addr_len = target.type == Target::Type::IPv4 ? 4 : 16;
    std::memcpy(request + 4, target.addr, addr_len);
    request[4 + addr_len] = static_cast<uint8_t>(target.port >> 8);
    request[5 + addr_len] = static_cast<uint8_t>(target.port & 0xFF);
    if (Error e = send_exact(io, dl, request, 4 + addr_len + 2);
        e != Error::Ok)
        return fail(e);

    // --- reply: VER REP RSV ATYP BND.ADDR BND.PORT ---
    uint8_t head[4] = {};
    if (Error e = recv_exact(io, dl, head, sizeof(head)); e != Error::Ok)
        return fail(e);
    if (head[0] != 0x05) return fail(Error::BadVersion);
    result.reply_code = head[1];
    result.bound_atyp = head[3];
    Error rep_error = error_from_reply_code(head[1]);
    // RSV (head[2]) is ignored for interoperability.

    // Consume BND.ADDR + BND.PORT so a successful tunnel starts exactly at
    // the first payload byte. On a rejection, a truncated/odd tail must not
    // mask the REP error, so tail problems only surface when REP == 0.
    auto tail_fail = [&](Error e) {
        return fail(rep_error != Error::Ok ? rep_error : e);
    };

    uint8_t tail[256 + 2] = {};  // max: 1 len + 255 domain + 2 port
    std::size_t tail_len = 0;
    switch (head[3]) {
        case 0x01: tail_len = 4 + 2; break;
        case 0x04: tail_len = 16 + 2; break;
        case 0x03: {
            uint8_t dlen = 0;
            if (Error e = recv_exact(io, dl, &dlen, 1); e != Error::Ok)
                return tail_fail(e);
            tail[0] = dlen;
            tail_len = 1 + dlen + 2;
            if (Error e = recv_exact(io, dl, tail + 1, tail_len - 1);
                e != Error::Ok)
                return tail_fail(e);
            break;
        }
        default:
            return tail_fail(Error::BadAddressType);
    }
    if (head[3] != 0x03) {
        if (Error e = recv_exact(io, dl, tail, tail_len); e != Error::Ok)
            return tail_fail(e);
    }

    // Decode bound address (also filled in on rejection, for logging).
    if (head[3] == 0x01) {
        std::memcpy(result.bound_addr, tail, 4);
        format_ipv4(tail, result.bound_host, sizeof(result.bound_host));
        result.bound_port =
            static_cast<uint16_t>((tail[4] << 8) | tail[5]);
    } else if (head[3] == 0x04) {
        std::memcpy(result.bound_addr, tail, 16);
        format_ipv6(tail, result.bound_host, sizeof(result.bound_host));
        result.bound_port =
            static_cast<uint16_t>((tail[16] << 8) | tail[17]);
    } else {  // domain
        std::size_t dlen = tail[0];
        std::memcpy(result.bound_host, tail + 1, dlen);
        result.bound_host[dlen] = '\0';
        result.bound_port = static_cast<uint16_t>(
            (tail[1 + dlen] << 8) | tail[2 + dlen]);
    }

    return fail(rep_error);  // Ok when REP == 0
}

}  // namespace socks5
}  // namespace lanproxy
