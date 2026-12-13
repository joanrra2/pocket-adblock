#pragma once
// One device schedule: no Internet for a device (or every device) on some days
// between two times. Plain data and pure functions, so the host tests cover it.

#include <cstdint>

namespace sinkhole {

struct ScheduleRule {
    uint32_t ip;    // network order; 0 = every device
    uint16_t from;  // minutes after local midnight, 0..1439
    uint16_t to;    // same; to < from runs past midnight, to == from is the whole day
    uint8_t days;   // bit 0 = Monday .. bit 6 = Sunday: the days a span starts on
    uint8_t reserved[3];  // NOSONAR fixed layout stored in NVS
};
static_assert(sizeof(ScheduleRule) == 12, "stored as is in NVS and backups");

namespace sched {

inline constexpr uint16_t kMinutesPerDay = 24 * 60;
inline constexpr uint8_t kAllDays = 0x7f;

constexpr bool valid(const ScheduleRule& r)
{
    return r.days != 0 && r.days <= kAllDays && r.from < kMinutesPerDay && r.to < kMinutesPerDay;
}

// wday: 0 = Monday .. 6 = Sunday; minute: 0..1439, both local time.
// A span that runs past midnight belongs to the day it starts on, so
// "Friday 22:00-07:00" also covers Saturday until 07:00.
constexpr bool active(const ScheduleRule& r, int wday, int minute)
{
    const auto on = [&r](int d) { return ((r.days >> d) & 1) != 0; };
    if (r.from == r.to) return on(wday);
    if (r.from < r.to) return on(wday) && minute >= r.from && minute < r.to;
    return (on(wday) && minute >= r.from) || (on((wday + 6) % 7) && minute < r.to);
}

// struct tm's tm_wday (0 = Sunday) to the Monday-first index above.
constexpr int mondayFirst(int tmWday) { return (tmWday + 6) % 7; }

}  // namespace sched
}  // namespace sinkhole
