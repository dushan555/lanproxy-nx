// Proxy address parsing + config.ini proxy= line rewriting, shared by the
// sysmodule (config load, ctl SetProxy), the overlay (input validation)
// and the host tests. Header-only, no platform dependencies.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace lanproxy {

    // Strict "a.b.c.d:port": each octet decimal 0-255 (no leading zeros
    // except "0" itself, so inet_pton-style octal surprises can't occur),
    // port 1-65535, nothing before/after. On failure outputs are untouched.
    inline bool ParseProxyAddr(const char *text, uint8_t ipv4[4], uint16_t *port) {
        if (!text || !ipv4 || !port) return false;
        uint8_t ip[4];
        const char *p = text;
        for (int i = 0; i < 4; i++) {
            if (*p < '0' || *p > '9') return false;
            const char *start = p;
            unsigned v = 0;
            while (*p >= '0' && *p <= '9') {
                v = v * 10 + static_cast<unsigned>(*p - '0');
                if (v > 255) return false;
                p++;
            }
            if (p - start > 1 && *start == '0') return false;  // leading zero
            ip[i] = static_cast<uint8_t>(v);
            if (i < 3) {
                if (*p != '.') return false;
                p++;
            }
        }
        if (*p != ':') return false;
        p++;
        if (*p < '1' || *p > '9') return false;  // port: no 0, no leading zero
        unsigned v = 0;
        while (*p >= '0' && *p <= '9') {
            v = v * 10 + static_cast<unsigned>(*p - '0');
            if (v > 65535) return false;
            p++;
        }
        if (*p != 0) return false;
        std::memcpy(ipv4, ip, 4);
        *port = static_cast<uint16_t>(v);
        return true;
    }

    // Rewrites config.ini content with proxy=<proxy_text>: replaces the
    // first proxy= line in place, drops later duplicate proxy= lines,
    // keeps every other line byte-for-byte (including comments and the
    // enabled= line); appends proxy= if absent. Output is NUL-terminated;
    // returns its length, or -1 if it doesn't fit in cap.
    inline int RewriteConfigProxy(const char *in, const char *proxy_text, char *out, size_t cap) {
        if (!proxy_text || !out || cap == 0) return -1;
        size_t used = 0;
        auto append = [&](const char *s, size_t n) {
            if (used + n >= cap) return false;
            std::memcpy(out + used, s, n);
            used += n;
            return true;
        };
        auto append_proxy_line = [&] {
            return append("proxy=", 6) && append(proxy_text, std::strlen(proxy_text)) && append("\n", 1);
        };
        bool written = false;
        const char *p = in ? in : "";
        while (*p) {
            const char *eol = std::strchr(p, '\n');
            const size_t line_len = eol ? static_cast<size_t>(eol - p) + 1 : std::strlen(p);
            // Match "proxy=" at line start (a trailing \r stays part of the
            // line and is dropped with it when replaced).
            if (line_len >= 6 && std::memcmp(p, "proxy=", 6) == 0) {
                if (!written) {
                    if (!append_proxy_line()) return -1;
                    written = true;
                }
                // duplicates dropped
            } else if (!append(p, line_len)) {
                return -1;
            }
            p += line_len;
        }
        if (!written) {
            if (used && out[used - 1] != '\n' && !append("\n", 1)) return -1;
            if (!append_proxy_line()) return -1;
        }
        out[used] = 0;
        return static_cast<int>(used);
    }

}  // namespace lanproxy
