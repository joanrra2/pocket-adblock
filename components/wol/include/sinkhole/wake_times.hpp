#pragma once
// The scheduled wakes: fixed table, kept in NVS ("wol_times") and in backups.
// The WoL task asks for the due ones and wakes them as if Wake was pressed.

#include <array>
#include <cstddef>
#include <cstdint>

#include "esp_err.h"
#include "sinkhole/rtos.hpp"
#include "sinkhole/wake_time.hpp"

namespace sinkhole {

class WakeTimes {
public:
    static constexpr size_t kMax = 16;
    static constexpr const char* kKey = "wol_times";
    using Name = std::array<char, sizeof(WakeTime::name)>;

    esp_err_t load();
    // ESP_ERR_INVALID_ARG for a bad entry, ESP_ERR_NO_MEM when the table is full.
    esp_err_t add(const WakeTime& w);
    esp_err_t remove(size_t index);  // ESP_ERR_NOT_FOUND past the end
    size_t list(WakeTime* out, size_t cap);
    // A host was removed: its wakes go too.
    void forget(const char* name);

    // One wake due at this local time that hasn't fired yet, marked fired; false
    // when there is none left. One at a time: the WoL task has a small stack.
    bool takeDue(int year, int yday, int wday, int minute, Name& out);

private:
    esp_err_t saveLocked();

    Mutex mu_;
    std::array<WakeTime, kMax> times_{};
    std::array<uint32_t, kMax> fired_{};  // waketime::stamp of the last wake, RAM only
    size_t count_ = 0;
};

}  // namespace sinkhole
