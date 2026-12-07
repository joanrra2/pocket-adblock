#include "sinkhole/chip_temp.hpp"

#include "soc/soc_caps.h"

#if SOC_TEMP_SENSOR_SUPPORTED
#include "driver/temperature_sensor.h"
#include "esp_log.h"

namespace sinkhole::chip_temp {

namespace {
constexpr const char* TAG = "chip_temp";
temperature_sensor_handle_t sensor = nullptr;  // read only from the web server task
}  // namespace

void start()
{
    if (sensor) return;
    // -10..80 °C: the range with the best accuracy that covers an indoor board.
    temperature_sensor_config_t cfg = TEMPERATURE_SENSOR_CONFIG_DEFAULT(-10, 80);
    temperature_sensor_handle_t h = nullptr;
    esp_err_t err = temperature_sensor_install(&cfg, &h);
    if (err == ESP_OK) err = temperature_sensor_enable(h);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "no temperature sensor: %s", esp_err_to_name(err));
        if (h) temperature_sensor_uninstall(h);
        return;
    }
    sensor = h;
}

bool read(float* celsius)
{
    if (!sensor) return false;
    return temperature_sensor_get_celsius(sensor, celsius) == ESP_OK;
}

}  // namespace sinkhole::chip_temp

#else

namespace sinkhole::chip_temp {
void start() {}  // no temperature sensor on this chip: nothing to start
bool read(float*) { return false; }
}  // namespace sinkhole::chip_temp

#endif
