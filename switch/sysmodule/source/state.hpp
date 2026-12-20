// Shared state between main, the bsd MITM and the ctl service.
#pragma once

#include <stratosphere.hpp>

#include "lanproxy_ctl.h"

namespace ams::state {

    struct Proxy {
        bool configured = false;
        u8 ipv4[4] = {};
        u16 port = 0;
    };

    void SetProxy(const Proxy &p);
    Proxy GetProxy();
    void SetEnabled(bool on);
    bool Enabled();
    void NoteProxied();
    void NoteFailed();
    void NoteDirect();
    LanproxyCtlStatus Status();

}
