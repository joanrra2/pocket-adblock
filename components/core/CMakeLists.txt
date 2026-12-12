idf_component_register(SRCS "config.cpp" "boot_log.cpp" "log_buffer.cpp" "events.cpp" "chip_temp.cpp" "power.cpp"
                       INCLUDE_DIRS "include"
                       REQUIRES freertos nvs_flash esp_common heap esp_timer
                       PRIV_REQUIRES log esp_pm lwip mbedtls esp_hw_support esp_netif esp_system esp_driver_tsens esp_wifi)

# boot_log.cpp notes each crash before the panic report (__wrap_esp_panic_handler).
target_link_options(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=esp_panic_handler")
