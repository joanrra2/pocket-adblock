#pragma once
// New-device alert: remembers the MAC address of every device that has talked
// to this one (its ARP table) and reports the ones never seen before.
//
// The first 30 minutes after it starts (first boot, or "Start over") it only
// learns, so the devices already at home don't each raise an alert. Fixed
// table, kept in NVS ("known_macs"); when full, the oldest entry makes room.

#include <array>
#include <cstddef>
#include <cstdint>

#include "esp_err.h"
#include "sinkhole/mac_set.hpp"
#include "sinkhole/rtos.hpp"

namespace sinkhole {

struct NewDevice {
    uint32_t ip;  // network byte order
    uint8_t mac[6];
    uint32_t at;  // uptime seconds
};

class KnownDevices {
public:
    static constexpr size_t kMax = 128;     // MACs remembered
    static constexpr size_t kRecent = 8;    // new devices listed in the web UI (RAM only)
    static constexpr uint32_t kLearnSeconds = 30 * 60;
    static constexpr const char* kKey = "known_macs";

    // Told about each new device, on the task that called scan().
    using Listener = void (*)(void* ctx, const NewDevice& d);  // NOSONAR C-style callback, no heap
    void setListener(Listener fn, void* ctx) { listener_ = fn; listenerCtx_ = ctx; }  // NOSONAR context for the callback

    esp_err_t load();
    // From a timer: walks the ARP table, learns or reports the MACs not seen before.
    void scan();
    // Forgets every device and learns again for kLearnSeconds.
    esp_err_t startOver();

    struct Info {
        size_t known;
        bool learning;
        uint32_t learnLeft;  // seconds
    };
    Info info();
    size_t recent(NewDevice* out, size_t cap);  // newest first

private:
    using Stored = MacSet<kMax>;

    esp_err_t saveLocked();

    Mutex mu_;
    Stored s_{};
    uint32_t learnUntil_ = 0;  // uptime s
    std::array<NewDevice, kRecent> recent_{};
    size_t recentCount_ = 0;
    size_t recentNext_ = 0;
    Listener listener_ = nullptr;
    void* listenerCtx_ = nullptr;  // NOSONAR context for the C-style callback
};

}  // namespace sinkhole
