// Portable SOCKS5 client core: no-auth CONNECT to IPv4 / IPv6 targets.
//
// No platform headers and no libnx dependency: all socket I/O goes through
// the caller-supplied Io callbacks below. The core performs no heap
// allocation (fixed-size buffers only) and does not throw.
//
// Typical use (caller owns the TCP connection to the SOCKS5 server):
//   1. connect() a TCP socket to the proxy (non-blocking preferred),
//   2. fill Io with send/recv/poll adapters for that socket,
//   3. call lanproxy::socks5::connect(io, target, timeout_ms),
//   4. on Error::Ok the socket is a tunnel to `target`; use it directly.
#pragma once

#include <cstddef>
#include <cstdint>

namespace lanproxy {
namespace socks5 {

// ---------------------------------------------------------------- errors

enum class Error : int {
    Ok = 0,
    InvalidArgument,       // null callback, bad target type, port 0, bad timeout
    Timeout,               // overall handshake deadline expired (poll reported 0)
    IoPoll,                // poll callback returned < 0
    IoSend,                // send callback returned < 0 (other than kWouldBlock)
    IoRecv,                // recv callback returned < 0 (other than kWouldBlock)
    ConnectionClosed,      // EOF from peer, incl. short/truncated reads
    BadVersion,            // VER byte != 0x05 in a server reply
    NoAcceptableMethod,    // server selected method 0xFF
    UnsupportedMethod,     // server selected a method other than no-auth (0x00)
    // SOCKS5 reply codes (REP) 0x01..0x08, RFC 1928 section 6:
    GeneralFailure,            // REP 0x01
    NotAllowed,                // REP 0x02 connection not allowed by ruleset
    NetworkUnreachable,        // REP 0x03
    HostUnreachable,           // REP 0x04
    ConnectionRefused,         // REP 0x05
    TtlExpired,                // REP 0x06
    CommandNotSupported,       // REP 0x07
    AddressTypeNotSupported,   // REP 0x08
    UnknownReply,              // REP outside 0x00..0x08
    BadAddressType,            // ATYP in server reply is not 0x01/0x03/0x04
};

const char* to_string(Error e) noexcept;

// Map a raw REP byte to an Error (0x00 -> Ok). Exposed for logging/tests.
Error error_from_reply_code(uint8_t rep) noexcept;

// ---------------------------------------------------------------- target

struct Target {
    enum class Type : uint8_t { IPv4 = 0x01, IPv6 = 0x04 };  // wire ATYP values

    Type type = Type::IPv4;
    uint8_t addr[16] = {};   // network byte order; IPv4 uses addr[0..3]
    uint16_t port = 0;       // host byte order

    static Target ipv4(uint8_t a, uint8_t b, uint8_t c, uint8_t d,
                       uint16_t port) noexcept;
    static Target ipv4(const uint8_t addr4[4], uint16_t port) noexcept;
    static Target ipv6(const uint8_t addr16[16], uint16_t port) noexcept;

    // Parse a literal "1.2.3.4" or an IPv6 literal ("::1",
    // "2001:db8::1", "::ffff:192.0.2.1"). Hostnames are NOT resolved
    // (no DNS in the core; resolve first, then pass the literal).
    // Returns false and leaves `out` untouched on malformed input.
    // IPv4 octets with leading zeros ("010.0.0.1") are rejected.
    static bool parse(const char* ip_literal, uint16_t port,
                      Target& out) noexcept;
};

// ------------------------------------------------------------------- I/O
//
// Callback contract. The socket should be non-blocking; callbacks must not
// block indefinitely (the poll callback is what enforces the deadline).
//
//   poll(ctx, want_read, want_write, timeout_ms)
//       Wait until readable (want_read) or writable (want_write).
//       Exactly one of want_read/want_write is true per call.
//       timeout_ms >= 0: wait at most that long. timeout_ms == -1: wait
//       forever (only when connect() was given an infinite timeout).
//       Return > 0 ready, 0 timed out, < 0 error.
//   send(ctx, buf, len) / recv(ctx, buf, len)
//       Return > 0: bytes transferred (may be less than len; the core
//       loops). recv returning 0 means EOF/peer closed. Return
//       kWouldBlock (-2) for EAGAIN/EWOULDBLOCK: the core re-polls within
//       the deadline. Any other negative value is a fatal I/O error.
//       Retry EINTR inside the callback (or return kWouldBlock).
//   now_ms(ctx)  [optional, may be null]
//       Monotonic milliseconds. If null, std::chrono::steady_clock is used.

inline constexpr int kWouldBlock = -2;

struct Io {
    void* ctx = nullptr;
    int (*poll)(void* ctx, bool want_read, bool want_write,
                int timeout_ms) = nullptr;
    int (*send)(void* ctx, const uint8_t* buf, std::size_t len) = nullptr;
    int (*recv)(void* ctx, uint8_t* buf, std::size_t len) = nullptr;
    int64_t (*now_ms)(void* ctx) = nullptr;  // optional
};

// ---------------------------------------------------------------- result

struct Result {
    Error error = Error::Ok;
    int reply_code = -1;        // raw REP byte, or -1 if no reply was read
    uint8_t bound_atyp = 0;     // ATYP of BND.ADDR (0x01/0x03/0x04), 0 if none
    uint8_t bound_addr[16] = {};  // BND.ADDR bytes (IPv4: first 4)
    char bound_host[256] = {};  // textual BND.ADDR (IP literal or domain)
    uint16_t bound_port = 0;    // BND.PORT, host byte order

    bool ok() const noexcept { return error == Error::Ok; }
};

// Run the SOCKS5 greeting + CONNECT handshake over an already-connected
// stream to the proxy.
//
// timeout_ms is a single overall deadline for the whole handshake
// (greeting + request + reply), not per operation:
//   timeout_ms > 0   deadline in milliseconds
//   timeout_ms == 0  never wait; only already-ready I/O proceeds
//   timeout_ms == -1 wait forever
//   timeout_ms < -1  InvalidArgument
//
// On Error::Ok the stream is positioned at the first tunnel byte.
// On any error the stream state is unspecified; close it. Note that a
// non-zero REP is reported (mapped) even if the trailing BND.ADDR part of
// the reply is truncated, since the rejection is the actionable fact.
Result connect(const Io& io, const Target& target, int timeout_ms) noexcept;

}  // namespace socks5
}  // namespace lanproxy
