// config.ini persistence (implemented in main.cpp, which owns the paths).
#pragma once

namespace ams {

    // Rewrites the proxy= line of config/lanproxy-nx/config.ini (other
    // lines preserved), creating the file if absent. Delete-then-create
    // with checked results (Horizon rename cannot overwrite). Returns
    // false if the file could not be written; the in-memory proxy is
    // already updated either way.
    bool PersistProxyConfig(const char *proxy_text);

}
