#include "sinkhole/wake_times.hpp"

#include <cstring>

#include "nvs.h"
#include "sinkhole/config.hpp"
#include "sinkhole/text.hpp"

namespace sinkhole {

esp_err_t WakeTimes::load()
{
    LockGuard g(mu_);
    std::array<WakeTime, kMax> stored{};
    size_t n = 0;
    count_ = 0;
    fired_ = {};
    if (nvs::loadBlob(kKey, stored.data(), sizeof(stored), &n) == ESP_OK) {
        for (size_t i = 0; i < n / sizeof(WakeTime); i++)
            if (waketime::valid(stored[i])) times_[count_++] = stored[i];
    }
    return ESP_OK;
}

esp_err_t WakeTimes::saveLocked()
{
    if (count_ == 0) {
        const esp_err_t err = nvs::eraseKey(kKey);
        return err == ESP_ERR_NVS_NOT_FOUND ? ESP_OK : err;
    }
    return nvs::saveBlob(kKey, times_.data(), count_ * sizeof(WakeTime));
}

esp_err_t WakeTimes::add(const WakeTime& w)
{
    if (!waketime::valid(w)) return ESP_ERR_INVALID_ARG;
    LockGuard g(mu_);
    if (count_ >= kMax) return ESP_ERR_NO_MEM;
    times_[count_] = w;
    fired_[count_] = 0;
    count_++;
    const esp_err_t err = saveLocked();
    if (err != ESP_OK) count_--;  // never run a wake a restart would drop
    return err;
}

esp_err_t WakeTimes::remove(size_t index)
{
    LockGuard g(mu_);
    if (index >= count_) return ESP_ERR_NOT_FOUND;
    const WakeTime gone = times_[index];
    const uint32_t goneFired = fired_[index];
    for (size_t i = index; i + 1 < count_; i++) {
        times_[i] = times_[i + 1];
        fired_[i] = fired_[i + 1];
    }
    count_--;
    const esp_err_t err = saveLocked();
    if (err != ESP_OK) {  // put it back where it was
        for (size_t i = count_; i > index; i--) {
            times_[i] = times_[i - 1];
            fired_[i] = fired_[i - 1];
        }
        times_[index] = gone;
        fired_[index] = goneFired;
        count_++;
    }
    return err;
}

size_t WakeTimes::list(WakeTime* out, size_t cap)
{
    LockGuard g(mu_);
    const size_t n = count_ < cap ? count_ : cap;
    for (size_t i = 0; i < n; i++) out[i] = times_[i];
    return n;
}

void WakeTimes::forget(const char* name)
{
    LockGuard g(mu_);
    size_t n = 0;
    for (size_t i = 0; i < count_; i++) {
        if (strncmp(times_[i].name, name, sizeof(times_[i].name)) == 0) continue;
        times_[n] = times_[i];
        fired_[n] = fired_[i];
        n++;
    }
    if (n == count_) return;
    count_ = n;
    saveLocked();  // a failed save only leaves wakes for a host that is gone: they find nothing
}

bool WakeTimes::takeDue(int year, int yday, int wday, int minute, Name& out)
{
    LockGuard g(mu_);
    for (size_t i = 0; i < count_; i++) {
        if (!waketime::due(times_[i], wday, minute)) continue;
        const uint32_t s = waketime::stamp(year, yday, times_[i].at);
        if (fired_[i] == s) continue;
        fired_[i] = s;
        copyStr(out.data(), out.size(), times_[i].name);
        return true;
    }
    return false;
}

}  // namespace sinkhole
