#pragma once
// Scheduled wake ("wake the office PC on weekdays at 08:00"): when it is due.
// Header-only, so the host tests cover it.

#include <cstdint>
#include <cstring>

namespace sinkhole {

struct WakeTime {
    char name[32];  // the Wake-on-LAN host (WolHost::name)
    uint8_t days;   // bit 0 = Monday ... bit 6 = Sunday
    uint8_t reserved;
    uint16_t at;    // minute of the day, 0..1439
};
static_assert(sizeof(WakeTime) == 36, "stored as-is in NVS and backups");

namespace waketime {

inline constexpr uint16_t kMinutesPerDay = 1440;
inline constexpr uint8_t kAllDays = 0x7f;
// Minutes after `at` it may still fire: the WoL task looks every 10 s but a
// slow check of another host can hold it up.
inline constexpr int kWindow = 3;

inline bool valid(const WakeTime& w)
{
    return w.name[0] != '\0' && memchr(w.name, '\0', sizeof(w.name)) != nullptr && w.days != 0 &&
           (w.days & ~kAllDays) == 0 && w.at < kMinutesPerDay;
}

// wday: 0 = Monday; minute: of the day, local time. Never past midnight, so a
// wake at 23:59 fires only on its own day.
inline bool due(const WakeTime& w, int wday, int minute)
{
    return ((w.days >> wday) & 1) != 0 && minute >= w.at && minute < w.at + kWindow;
}

// Names one occurrence (a day and a time), so it fires once.
inline uint32_t stamp(int year, int yday, uint16_t at)
{
    return (static_cast<uint32_t>(year) * 366u + static_cast<uint32_t>(yday)) * kMinutesPerDay + at + 1u;
}

}  // namespace waketime
}  // namespace sinkhole
