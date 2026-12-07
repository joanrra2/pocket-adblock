#pragma once
// CPU clock and Wi-Fi radio power (Settings::powerSave).
//
//   Balanced (default): the CPU runs at full speed while DNS queries arrive and
//     drops to a low clock after a quiet second (dynamic frequency scaling).
//     The radio stays on, so answers are as fast as ever. While Wi-Fi keeps the
//     radio on, the driver holds the bus clock, so the floor is 80 MHz.
//   Full: full speed all the time (the behaviour up to 0.7.1).
//   Saver: Balanced plus Wi-Fi modem sleep. The radio naps between beacons and
//     the CPU can go down to the crystal clock (40 MHz): cooler and less power,
//     but an answer can wait up to one beacon interval (about 0.1 s).
//
// No light sleep in any mode: a DNS server must hear every query.
#include <cstdint>

namespace sinkhole::power {

enum Mode : uint8_t { Balanced = 0, Full = 1, Saver = 2 };

const char* name(uint8_t mode);                // "balanced" | "full" | "saver"
bool parse(const char* text, uint8_t* mode);  // the reverse; false if unknown

// At boot and whenever the setting changes: the CPU clock range.
void apply(uint8_t mode);
// Whether Wi-Fi should use modem sleep in this mode (WifiManager applies it).
constexpr bool wifiSleep(uint8_t mode) { return mode == Saver; }

// DNS task only: traffic now, full speed for at least another second.
void busy();
// DNS task only, every pass of its loop (<= 100 ms): back to the low clock
// once a second has gone by without traffic.
void tick();

// Long jobs (TLS handshakes, flash writes) run at full speed meanwhile.
// Nesting from several tasks is fine.
void beginWork();
void endWork();

uint32_t cpuMhz();  // the clock right now

}  // namespace sinkhole::power
