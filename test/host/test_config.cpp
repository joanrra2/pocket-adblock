// The settings of a board that has none yet, across restarts.
#include <cstdio>

#include "sinkhole/config.hpp"

using namespace sinkhole;

static int failures = 0;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); failures++; } } while (0)

static bool isDefault(const Settings& s)
{
    return s.version != 0 && strcmp(s.hostname, "adblock") == 0 && strcmp(s.adminPass, "test") == 0 &&
           strcmp(s.apPass, "ap-pass") == 0 && s.blocking && s.ledPin == -1;
}

int main()
{
    // Nothing stored: the defaults, from the first start on.
    {
        static Config c;
        c.load();
        CHECK(isDefault(c.get()));
        c.modify([](Settings& s) { strcpy(s.staSsid, "home"); });
    }
    // The Wi-Fi given at that first start is still there after a restart.
    {
        static Config c;
        c.load();
        CHECK(isDefault(c.get()));
        CHECK(strcmp(c.get().staSsid, "home") == 0);
    }
    // Stored by the versions with the bug (all zero): the defaults too.
    {
        fake::nvs["settings"].assign(sizeof(Settings), 0);
        static Config c;
        c.load();
        CHECK(isDefault(c.get()));
    }
    puts(failures ? "FAILED" : "settings: all passed");
    return failures != 0;
}
