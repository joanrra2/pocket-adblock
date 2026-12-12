#pragma once
// Which services (services.hpp) are blocked, for every device and for single
// devices. Fixed table, kept in NVS ("services") and in backups.
//
// A device gets the services blocked for every device plus its own, except a
// device with the No blocking rule: it only gets its own. Service blocks stay
// on while blocking is paused, like SafeSearch.

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>

#include "esp_err.h"
#include "sinkhole/rtos.hpp"

namespace sinkhole {

struct ServiceRule {
    uint32_t ip;    // network byte order; 0 = every device
    uint32_t mask;  // bit i = services::kServices[i]
};
static_assert(sizeof(ServiceRule) == 8, "stored as-is in NVS and backups");

class ServiceRules {
public:
    static constexpr size_t kMax = 17;  // every device + 16 devices
    static constexpr const char* kKey = "services";

    esp_err_t load();
    // mask 0 takes the device off the list. ESP_ERR_NO_MEM when it is full.
    esp_err_t set(uint32_t ip, uint32_t mask);
    size_t list(ServiceRule* out, size_t cap) const;

    // DNS task, every query: the services blocked for this client.
    // ip 0 (an IPv6 client) gets the every-device services only.
    uint32_t maskFor(uint32_t ip, bool noFilter) const;

private:
    esp_err_t save(const std::array<ServiceRule, kMax>& rules, size_t n);

    Mutex mu_;  // writers: set() and load()
    mutable portMUX_TYPE lock_ = portMUX_INITIALIZER_UNLOCKED;  // rules_, count_
    std::array<ServiceRule, kMax> rules_{};
    size_t count_ = 0;
    std::atomic<bool> any_{false};  // lock-free fast path: nothing blocked
};

}  // namespace sinkhole
