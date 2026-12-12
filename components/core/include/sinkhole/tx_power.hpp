#pragma once
// Wi-Fi transmit power: which level each setting asks the driver for. No ESP-IDF
// here, so the host tests cover it. Levels are in the driver's 0.25 dBm units;
// esp_wifi_set_max_tx_power() takes 8 (2 dBm) to 84 (21 dBm) and rounds down to
// the steps the chip has (WifiManager::txPowerDbm() reads back what it applied).

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>

namespace sinkhole::tx {

// Settings::txPower (stored: the values never change).
enum Mode : uint8_t { Auto = 0, Full = 1, Reduced = 2, Custom = 3 };

constexpr int8_t kFullQdbm = 80;     // 20 dBm (the driver clamps to the chip maximum)
constexpr int8_t kReducedQdbm = 34;  // 8.5 dBm
constexpr int8_t kMinQdbm = 8;       // 2 dBm
constexpr int8_t kMaxQdbm = 84;      // 21 dBm

constexpr int8_t clampQdbm(int v) { return static_cast<int8_t>(std::clamp<int>(v, kMinQdbm, kMaxQdbm)); }

// The level to apply. `alt`: the link kept failing at the chosen level, so the
// other one is being tried (Auto: reduced; Custom: full power, see WifiManager).
constexpr int8_t target(uint8_t mode, int8_t customQdbm, bool alt)
{
    switch (mode) {
        case Full: return kFullQdbm;
        case Reduced: return kReducedQdbm;
        case Custom: return alt ? kFullQdbm : clampQdbm(customQdbm);
        default: return alt ? kReducedQdbm : kFullQdbm;  // Auto
    }
}

// Auto and Custom switch level after repeated failures; Full and Reduced never do.
constexpr bool fallsBack(uint8_t mode) { return mode == Auto || mode == Custom; }

constexpr const char* name(uint8_t mode)
{
    switch (mode) {
        case Full: return "full";
        case Reduced: return "reduced";
        case Custom: return "custom";
        default: return "auto";
    }
}

// The settings form: tx = auto | full | reduced | custom, dbm = the custom level
// ("2", "8.5", "13.25"). Returns false (and changes nothing) when it isn't valid.
inline bool parse(const char* tx, const char* dbm, uint8_t* mode, int8_t* qdbm)
{
    if (std::strcmp(tx, "auto") == 0) *mode = Auto;
    else if (std::strcmp(tx, "full") == 0) *mode = Full;
    else if (std::strcmp(tx, "reduced") == 0) *mode = Reduced;
    else if (std::strcmp(tx, "custom") == 0) {
        if (!dbm || !*dbm) return false;
        char* end = nullptr;
        const double v = std::strtod(dbm, &end);
        if (end == dbm || *end != '\0') return false;
        const double q = v * 4;
        if (q < kMinQdbm || q > kMaxQdbm) return false;
        *mode = Custom;
        *qdbm = static_cast<int8_t>(q + 0.5);
    } else {
        return false;
    }
    return true;
}

}  // namespace sinkhole::tx
