// bsd:u and bsd:s MITM for lanproxy-nx: homebrew TCP connect() calls to
// non-LAN destinations are redirected to the configured LAN SOCKS5 proxy
// (the real socket connects to the proxy and the handshake runs inline, so
// the socket is a plain real socket afterwards). Everything else — UDP,
// LAN/loopback/multicast, listeners, send/recv/poll — is forwarded to the
// real service untouched.
//
// Derived from tailscale-nx's bsd_mitm (GPL-2.0, UnderwaterOverground):
// session scoping (homebrew/forwarders), server threads and the cloned
// backend session are theirs; the VSock/engine layer is replaced by the
// connect-time SOCKS5 redirect.
#pragma once

#include <stratosphere.hpp>

namespace ams::bsd_mitm {

    // Registers the MITM (bsd:u + bsd:s for homebrew) and starts its server
    // threads. Returns false, after logging why, if it cannot run safely.
    bool Start();

    // Our LAN (host byte order; 0 = offline) and prefix length, for the
    // direct-destination exclusion. Updated by main as the network changes.
    void SetLocalNet(u32 ip, unsigned len);

    // Removes the MITM registration from sm. Must run before this process
    // exits: sm asks the MITM owner about every new bsd session and aborts
    // if the owner is gone.
    void UninstallForExit();

}
