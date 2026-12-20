// Control service between the lanproxy-nx overlay and sysmodule ("lanp:ctl").
// All parameters are fixed-size structs (no buffers): buffer-typed in
// parameters were silently rejected by the AMS sf layer in tailscale-nx.
#pragma once

#include <stdint.h>

#define LANPROXY_CTL_SERVICE "lanp:ctl"
#define LANPROXY_CTL_VERSION 2

enum {
    LANPROXY_STATE_OFF = 0,       // proxy disabled by the user (overlay/config)
    LANPROXY_STATE_ON = 1,        // capturing, proxy configured
    LANPROXY_STATE_NO_PROXY = 2,  // capturing off: no proxy= in config.ini
};

typedef struct {
    uint32_t version;      // LANPROXY_CTL_VERSION
    uint32_t state;        // LANPROXY_STATE_*
    uint8_t proxy_ipv4[4];
    uint16_t proxy_port;
    uint16_t reserved;
    uint32_t proxied;      // connections redirected since boot
    uint32_t failed;       // SOCKS5 handshakes that failed
    uint32_t direct;       // connections left direct (excluded destinations)
    uint32_t reserved2[4];
} LanproxyCtlStatus;

typedef struct {
    uint32_t enabled;  // 1 = capture on, 0 = off (direct)
} LanproxyCtlSetEnabled;

// cmd 2 (version 2+): set proxy address, effective immediately and
// persisted to config.ini. text is "a.b.c.d:port", NUL-terminated.
typedef struct {
    char text[64];
} LanproxyCtlSetProxy;

#ifdef __cplusplus
static_assert(sizeof(LanproxyCtlStatus) == 44, "LanproxyCtlStatus layout");
static_assert(sizeof(LanproxyCtlSetEnabled) == 4, "LanproxyCtlSetEnabled layout");
static_assert(sizeof(LanproxyCtlSetProxy) == 64, "LanproxyCtlSetProxy layout");
#endif
