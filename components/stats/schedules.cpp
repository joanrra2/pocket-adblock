#include "sinkhole/schedules.hpp"

#include <cctype>
#include <cstdlib>
#include <cstring>
#include <ctime>

#include "esp_log.h"
#include "nvs.h"
#include "sinkhole/boot_log.hpp"
#include "sinkhole/config.hpp"

namespace sinkhole {

namespace {
constexpr const char* TAG = "schedules";
}  // namespace

esp_err_t Schedules::load()
{
    {
        LockGuard g(mu_);
        std::array<ScheduleRule, kMax> stored{};
        size_t n = 0;
        count_ = 0;
        if (nvs::loadBlob(kKey, stored.data(), sizeof(stored), &n) == ESP_OK) {
            // A restored or hand-made blob may hold anything: keep the good rules.
            for (size_t i = 0; i < n / sizeof(ScheduleRule); i++)
                if (sched::valid(stored[i])) rules_[count_++] = stored[i];
        }
    }
    tick();
    return ESP_OK;
}

esp_err_t Schedules::saveLocked()
{
    if (count_ == 0) {
        const esp_err_t err = nvs::eraseKey(kKey);
        return err == ESP_ERR_NVS_NOT_FOUND ? ESP_OK : err;
    }
    return nvs::saveBlob(kKey, rules_.data(), count_ * sizeof(ScheduleRule));
}

esp_err_t Schedules::add(const ScheduleRule& r)
{
    if (!sched::valid(r)) return ESP_ERR_INVALID_ARG;
    esp_err_t err;
    {
        LockGuard g(mu_);
        if (count_ >= kMax) return ESP_ERR_NO_MEM;
        rules_[count_++] = r;
        err = saveLocked();
        if (err != ESP_OK) count_--;  // never run a rule a restart would drop
    }
    tick();
    return err;
}

esp_err_t Schedules::remove(size_t index)
{
    esp_err_t err;
    {
        LockGuard g(mu_);
        if (index >= count_) return ESP_ERR_NOT_FOUND;
        const ScheduleRule gone = rules_[index];
        for (size_t i = index; i + 1 < count_; i++) rules_[i] = rules_[i + 1];
        count_--;
        err = saveLocked();
        if (err != ESP_OK) {  // put it back where it was
            for (size_t i = count_; i > index; i--) rules_[i] = rules_[i - 1];
            rules_[index] = gone;
            count_++;
        }
    }
    tick();
    return err;
}

size_t Schedules::list(ScheduleRule* out, size_t cap)
{
    LockGuard g(mu_);
    const size_t n = count_ < cap ? count_ : cap;
    for (size_t i = 0; i < n; i++) out[i] = rules_[i];
    return n;
}

void Schedules::tick()
{
    std::array<uint32_t, kMax> ips{};
    size_t n = 0;
    bool everyone = false;
    uint16_t mask = 0;
    const time_t now = time(nullptr);
    tm local{};
    if (BootLog::timeKnown() && localtime_r(&now, &local) != nullptr) {
        const int wday = sched::mondayFirst(local.tm_wday);
        const int minute = local.tm_hour * 60 + local.tm_min;
        LockGuard g(mu_);
        for (size_t i = 0; i < count_; i++) {
            if (!sched::active(rules_[i], wday, minute)) continue;
            mask = static_cast<uint16_t>(mask | (1u << i));
            if (rules_[i].ip == 0) everyone = true;
            else ips[n++] = rules_[i].ip;
        }
    }
    taskENTER_CRITICAL(&lock_);
    activeIps_ = ips;
    activeCount_ = n;
    everyone_ = everyone;
    taskEXIT_CRITICAL(&lock_);
    if (mask != activeMask_) ESP_LOGI(TAG, "rules applying now: 0x%04x", static_cast<unsigned>(mask));
    activeMask_ = mask;
    any_ = everyone || n > 0;
}

// ip 0 is an IPv6 client: only "every device" rules reach it.
bool Schedules::blocks(uint32_t ip) const
{
    if (!any_) return false;
    taskENTER_CRITICAL(&lock_);
    bool hit = everyone_;
    for (size_t i = 0; i < activeCount_ && !hit && ip; i++) hit = activeIps_[i] == ip;
    taskEXIT_CRITICAL(&lock_);
    return hit;
}

bool Schedules::validTimeZone(const char* tz)
{
    const size_t n = strnlen(tz, kTzMax);
    if (n >= kTzMax) return false;
    for (size_t i = 0; i < n; i++) {
        const auto c = static_cast<unsigned char>(tz[i]);
        if (!isalnum(c) && !strchr("+-,.:/<>", c)) return false;
    }
    return true;
}

void Schedules::applyTimeZone(const char* tz)
{
    // newlib keeps TZ in the environment. The first setenv makes room for the
    // longest value; every later one is copied into that room, so a time zone
    // change never allocates after boot.
    static bool roomMade = false;
    if (!roomMade) {
        std::array<char, kTzMax> room{};
        memset(room.data(), 'X', kTzMax - 1);
        setenv("TZ", room.data(), 1);
        roomMade = true;
    }
    setenv("TZ", tz && tz[0] ? tz : "UTC0", 1);
    tzset();
}

}  // namespace sinkhole
