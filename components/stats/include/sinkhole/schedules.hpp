#pragma once
// Device schedules ("no Internet for the kids' tablets 22:00-07:00"): while a
// rule applies, every DNS query from that device is answered as blocked.
// Local time comes from NTP and the time zone in Settings; while the clock is
// unknown no rule applies, so a board that can't reach NTP never locks
// anybody out. Fixed table, kept in NVS ("schedules") and in backups.

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>

#include "esp_err.h"
#include "sinkhole/rtos.hpp"
#include "sinkhole/schedule_rule.hpp"

namespace sinkhole {

class Schedules {
public:
    static constexpr size_t kMax = 16;
    static constexpr const char* kKey = "schedules";
    static constexpr size_t kTzMax = 48;  // Settings::tz, terminator included

    esp_err_t load();
    // ESP_ERR_INVALID_ARG for a bad rule, ESP_ERR_NO_MEM when the table is full.
    esp_err_t add(const ScheduleRule& r);
    esp_err_t remove(size_t index);  // ESP_ERR_NOT_FOUND past the end
    size_t list(ScheduleRule* out, size_t cap);

    // Works out which rules apply right now. From a timer every 15 s, and
    // after any change (rules, time zone).
    void tick();
    // DNS task, every IPv4 query: is this client inside a schedule now?
    bool blocks(uint32_t ip) const;
    // Bit per rule (list order) that applied at the last tick.
    uint16_t activeMask() const { return activeMask_; }

    // POSIX TZ string ("CET-1CEST,M3.5.0,M10.5.0/3"); "" = UTC.
    static void applyTimeZone(const char* tz);
    static bool validTimeZone(const char* tz);

private:
    esp_err_t saveLocked();

    Mutex mu_;  // rules_, count_
    std::array<ScheduleRule, kMax> rules_{};
    size_t count_ = 0;

    // What blocks() reads, rebuilt by tick(): the addresses inside a rule now.
    mutable portMUX_TYPE lock_ = portMUX_INITIALIZER_UNLOCKED;
    std::array<uint32_t, kMax> activeIps_{};
    size_t activeCount_ = 0;
    bool everyone_ = false;             // an "every device" rule applies
    std::atomic<bool> any_{false};      // lock-free fast path: nothing applies
    std::atomic<uint16_t> activeMask_{0};
};

}  // namespace sinkhole
