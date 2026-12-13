#include "sinkhole/service_rules.hpp"

#include "nvs.h"
#include "sinkhole/config.hpp"
#include "sinkhole/services.hpp"

namespace sinkhole {

esp_err_t ServiceRules::load()
{
    LockGuard g(mu_);
    std::array<ServiceRule, kMax> stored{};
    std::array<ServiceRule, kMax> kept{};
    size_t bytes = 0;
    size_t n = 0;
    if (nvs::loadBlob(kKey, stored.data(), sizeof(stored), &bytes) == ESP_OK) {
        // A restored blob may come from a newer build: keep the services this one knows.
        for (size_t i = 0; i < bytes / sizeof(ServiceRule); i++) {
            const uint32_t mask = stored[i].mask & services::kAll;
            if (mask) kept[n++] = {stored[i].ip, mask};
        }
    }
    taskENTER_CRITICAL(&lock_);
    rules_ = kept;
    count_ = n;
    taskEXIT_CRITICAL(&lock_);
    any_ = n > 0;
    return ESP_OK;
}

esp_err_t ServiceRules::save(const std::array<ServiceRule, kMax>& rules, size_t n)
{
    if (n == 0) {
        const esp_err_t err = nvs::eraseKey(kKey);
        return err == ESP_ERR_NVS_NOT_FOUND ? ESP_OK : err;
    }
    return nvs::saveBlob(kKey, rules.data(), n * sizeof(ServiceRule));
}

esp_err_t ServiceRules::set(uint32_t ip, uint32_t mask)
{
    mask &= services::kAll;
    LockGuard g(mu_);
    std::array<ServiceRule, kMax> next{};
    size_t n = 0;
    bool placed = false;
    // Copy, replacing (or dropping) this device's entry; every device stays first.
    taskENTER_CRITICAL(&lock_);
    for (size_t i = 0; i < count_; i++) {
        if (rules_[i].ip != ip) next[n++] = rules_[i];
        else if (mask) {
            next[n++] = {ip, mask};
            placed = true;
        }
    }
    taskEXIT_CRITICAL(&lock_);
    if (mask && !placed) {
        if (n >= kMax) return ESP_ERR_NO_MEM;
        if (ip == 0) {  // every device goes first
            for (size_t i = n; i > 0; i--) next[i] = next[i - 1];
            next[0] = {0, mask};
        } else {
            next[n] = {ip, mask};
        }
        n++;
    }
    const esp_err_t err = save(next, n);
    if (err != ESP_OK) return err;  // never run a rule a restart would drop
    taskENTER_CRITICAL(&lock_);
    rules_ = next;
    count_ = n;
    taskEXIT_CRITICAL(&lock_);
    any_ = n > 0;
    return ESP_OK;
}

size_t ServiceRules::list(ServiceRule* out, size_t cap) const
{
    taskENTER_CRITICAL(&lock_);
    const size_t n = count_ < cap ? count_ : cap;
    for (size_t i = 0; i < n; i++) out[i] = rules_[i];
    taskEXIT_CRITICAL(&lock_);
    return n;
}

uint32_t ServiceRules::maskFor(uint32_t ip, bool noFilter) const
{
    if (!any_) return 0;
    uint32_t mask = 0;
    taskENTER_CRITICAL(&lock_);
    for (size_t i = 0; i < count_; i++) {
        if (rules_[i].ip == 0) {
            if (!noFilter) mask |= rules_[i].mask;
        } else if (ip != 0 && rules_[i].ip == ip) {
            mask |= rules_[i].mask;
        }
    }
    taskEXIT_CRITICAL(&lock_);
    return mask;
}

}  // namespace sinkhole
