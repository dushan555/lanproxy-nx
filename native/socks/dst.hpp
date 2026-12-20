// Destination classification for lanproxy-nx: which TCP destinations go
// through the LAN SOCKS5 proxy and which stay direct. Pure functions on
// host-byte-order addresses, shared by the sysmodule and the host tests.
//
// Direct (never proxied): loopback, link-local, multicast, broadcast, the
// unspecified address, private LAN ranges (RFC1918 + CGNAT 100.64/10, which
// also keeps a co-installed tailscale-nx's tailnet reachable), and our own
// LAN subnet when known. Everything else is proxied when enabled.
#pragma once

#include <cstdint>

namespace lanproxy {

struct LocalNet {
    uint32_t ip = 0;  // host byte order, 0 = unknown/offline
    unsigned len = 0;
};

inline bool InPrefix(uint32_t ip, uint32_t base, unsigned len) {
    if (len == 0) return true;
    const uint32_t mask = 0xFFFFFFFFu << (32 - len);
    return (ip & mask) == (base & mask);
}

inline bool IsDirectV4(uint32_t ip, LocalNet local) {
    if (ip == 0) return true;                              // 0.0.0.0
    if (InPrefix(ip, 0x7F000000u, 8)) return true;         // loopback
    if (InPrefix(ip, 0x0A000000u, 8)) return true;         // 10/8
    if (InPrefix(ip, 0xAC100000u, 12)) return true;        // 172.16/12
    if (InPrefix(ip, 0xC0A80000u, 16)) return true;        // 192.168/16
    if (InPrefix(ip, 0x64400000u, 10)) return true;        // 100.64/10 CGNAT/tailnet
    if (InPrefix(ip, 0xA9FE0000u, 16)) return true;        // link-local
    if (InPrefix(ip, 0xE0000000u, 4)) return true;         // multicast
    if (ip == 0xFFFFFFFFu) return true;                    // broadcast
    if (local.ip && local.len && InPrefix(ip, local.ip, local.len)) return true;
    return false;
}

// IPv6: only global unicast is proxied; loopback/link-local/ULA/multicast
// and IPv4-mapped (handled by the caller as v4) stay direct.
inline bool IsDirectV6(const uint8_t addr[16]) {
    bool all_zero = true;
    for (int i = 0; i < 16; i++) all_zero &= addr[i] == 0;
    if (all_zero) return true;                             // ::
    bool loopback = addr[15] == 1;
    for (int i = 0; i < 15; i++) loopback &= addr[i] == 0;
    if (loopback) return true;                             // ::1
    if (addr[0] == 0xFF) return true;                      // multicast
    if (addr[0] == 0xFE && (addr[1] & 0xC0) == 0x80) return true;  // link-local
    if ((addr[0] & 0xFE) == 0xFC) return true;             // ULA fc00::/7
    return false;
}

}  // namespace lanproxy
