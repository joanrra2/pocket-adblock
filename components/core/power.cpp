#include "sinkhole/power.hpp"

#include <atomic>
#include <cstring>

#include "esp_log.h"
#include "esp_private/esp_clk.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "sdkconfig.h"

#if CONFIG_PM_ENABLE
#include "esp_pm.h"
#endif

namespace sinkhole::power {

namespace {
constexpr const char* TAG = "power";
constexpr int64_t kQuietUs = 1000 * 1000;       // full speed this long after the last query
constexpr int64_t kRadioHoldUs = 10 * 1000000;  // radio awake this long after the last query (Balanced, see power.hpp)

// Runtime state: const is not possible.
std::atomic<uint8_t> sMode{Balanced};   // NOSONAR set from the web task, read by the DNS task
std::atomic<bool> sRadioRecheck{true};  // NOSONAR the mode changed: set the radio again
std::atomic<bool> sNapping{false};      // NOSONAR the radio's state, for the status page
int64_t sLastQuery = 0;  // NOSONAR DNS task only
int8_t sRadio = -1;      // NOSONAR DNS task only: 1 napping, 0 awake, -1 not set (Wi-Fi not started yet)

#if CONFIG_PM_ENABLE
esp_pm_lock_handle_t sDnsLock = nullptr;   // DNS task only
esp_pm_lock_handle_t sWorkLock = nullptr;  // counted by esp_pm, any task
bool sBoosted = false;

void createLocks()
{
    if (!sDnsLock) esp_pm_lock_create(ESP_PM_CPU_FREQ_MAX, 0, "dns", &sDnsLock);
    if (!sWorkLock) esp_pm_lock_create(ESP_PM_CPU_FREQ_MAX, 0, "work", &sWorkLock);
}
#endif
}  // namespace

const char* name(uint8_t mode)
{
    if (mode == Full) return "full";
    if (mode == Saver) return "saver";
    return "balanced";
}

bool parse(const char* text, uint8_t* mode)
{
    if (strcmp(text, "balanced") == 0) *mode = Balanced;
    else if (strcmp(text, "full") == 0) *mode = Full;
    else if (strcmp(text, "saver") == 0) *mode = Saver;
    else return false;
    return true;
}

void apply(uint8_t mode)
{
    sMode = mode;
    sRadioRecheck = true;
#if CONFIG_PM_ENABLE
    createLocks();
    const int maxMhz = CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ;
    const int xtalMhz = static_cast<int>(esp_clk_xtal_freq() / 1000000);
    esp_pm_config_t cfg = {};
    cfg.max_freq_mhz = maxMhz;
    cfg.min_freq_mhz = mode == Full ? maxMhz : xtalMhz;
    cfg.light_sleep_enable = false;
    const esp_err_t err = esp_pm_configure(&cfg);
    if (err != ESP_OK)
        ESP_LOGW(TAG, "clock scaling not applied: %s", esp_err_to_name(err));
    else
        ESP_LOGI(TAG, "%s: CPU %d-%d MHz", name(mode), cfg.min_freq_mhz, cfg.max_freq_mhz);
#else
    (void)mode;
#endif
}

void busy()
{
    sLastQuery = esp_timer_get_time();
#if CONFIG_PM_ENABLE
    if (!sBoosted && sDnsLock && esp_pm_lock_acquire(sDnsLock) == ESP_OK) sBoosted = true;
#endif
}

void tick()
{
    const int64_t quietFor = esp_timer_get_time() - sLastQuery;
#if CONFIG_PM_ENABLE
    if (sBoosted && quietFor >= kQuietUs && esp_pm_lock_release(sDnsLock) == ESP_OK) sBoosted = false;
#endif
    const uint8_t mode = sMode;
    const bool nap = mode == Saver || (mode == Balanced && quietFor >= kRadioHoldUs);
    if (sRadioRecheck.exchange(false)) sRadio = -1;
    if (sRadio == (nap ? 1 : 0)) return;
    // Fails until Wi-Fi has started: tried again on the next tick.
    if (esp_wifi_set_ps(nap ? WIFI_PS_MIN_MODEM : WIFI_PS_NONE) == ESP_OK) {
        sRadio = nap ? 1 : 0;
        sNapping = nap;
    }
}

bool radioNapping()
{
    return sNapping;
}

void beginWork()
{
#if CONFIG_PM_ENABLE
    if (sWorkLock) esp_pm_lock_acquire(sWorkLock);
#endif
}

void endWork()
{
#if CONFIG_PM_ENABLE
    if (sWorkLock) esp_pm_lock_release(sWorkLock);
#endif
}

uint32_t cpuMhz()
{
    return static_cast<uint32_t>(esp_clk_cpu_freq() / 1000000);
}

}  // namespace sinkhole::power
