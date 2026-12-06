#pragma once
// The chip's own temperature sensor (ESP32-C3, C6, S2, S3...; the classic ESP32
// has none). It measures the die, which runs warmer than the room.

namespace sinkhole::chip_temp {

// Turns the sensor on; once at boot. Does nothing on chips without one.
void start();

// The temperature in °C. False when the chip has no sensor or it can't be read.
bool read(float* celsius);

}  // namespace sinkhole::chip_temp
