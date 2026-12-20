// Sysmodule log: sdmc:/config/lanproxy-nx/sysmodule.log (+ .1 previous boot).
// Never fails, safe from any thread.
#pragma once

namespace ams {

    void Log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

}
