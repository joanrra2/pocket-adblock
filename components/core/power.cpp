#include "sinkhole/power.hpp"

#include <cstring>

#include "esp_log.h"
#include "esp_private/esp_clk.h"
#include "esp_timer.h"
#include "sdkconfig.h"

#if CONFIG_PM_ENABLE
#include "esp_pm.h"
#endif

namespace sinkhole::power {

namespace {
constexpr const char* TAG = "power";
constexpr int64_t kQuietUs = 1000 * 1000;  // full speed this long after the last query

#if CONFIG_PM_ENABLE
esp_pm_lock_handle_t sDnsLock = nullptr;   // DNS task only
esp_pm_lock_handle_t sWorkLock = nullptr;  // counted by esp_pm, any task
bool sBoosted = false;
int64_t sLastBusy = 0;

void createLocks()
{
    if (!sDnsLock) esp_pm_lock_create(ESP_PM_CPU_FREQ_MAX, 0, "dns", &sDnsLock);
    if (!sWorkLock) esp_pm_lock_create(ESP_PM_CPU_FREQ_MAX, 0, "work", &sWorkLock);
}
#endif
}  // namespace

const char* name(uint8_t mode)
{
    return mode == Full ? "full" : mode == Saver ? "saver" : "balanced";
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
#if CONFIG_PM_ENABLE
    sLastBusy = esp_timer_get_time();
    if (!sBoosted && sDnsLock && esp_pm_lock_acquire(sDnsLock) == ESP_OK) sBoosted = true;
#endif
}

void tick()
{
#if CONFIG_PM_ENABLE
    if (sBoosted && esp_timer_get_time() - sLastBusy >= kQuietUs && esp_pm_lock_release(sDnsLock) == ESP_OK)
        sBoosted = false;
#endif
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
