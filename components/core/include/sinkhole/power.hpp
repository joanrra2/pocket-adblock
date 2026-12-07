#pragma once
// CPU clock and Wi-Fi radio power (Settings::powerSave).
//
//   Balanced (default): the CPU runs at full speed while DNS queries arrive and
//     drops to a low clock after a quiet second (dynamic frequency scaling).
//     The radio stays awake for 10 s after each query and naps between the
//     router's beacons (modem sleep) once the network has gone quiet: the
//     first query after a pause waits for the next beacon (measured: median
//     49 ms, at most ~0.12 s), the ones after it are answered as fast as ever.
//     The hold is short on purpose: phones and TVs look names up every
//     20-40 s in the background, and with a 60 s hold the radio never napped
//     (S3: 34.7 C, against 26.7-29.5 C with 10 s and 36.7 C with Full).
//   Full: full speed and radio awake all the time (the behaviour up to 0.7.1).
//   Saver: the radio naps all the time: the coolest, but any answer can wait
//     up to a beacon interval.
// The radio makes most of the heat. While it is awake the Wi-Fi driver holds
// the bus clock, so the CPU floor is 80 MHz; napping, 40 MHz (the crystal).
//
// No light sleep in any mode: a DNS server must hear every query.
#include <cstdint>

namespace sinkhole::power {

enum Mode : uint8_t { Balanced = 0, Full = 1, Saver = 2 };

const char* name(uint8_t mode);                // "balanced" | "full" | "saver"
bool parse(const char* text, uint8_t* mode);  // the reverse; false if unknown

// At boot and whenever the setting changes: the CPU clock range now, the
// radio at the DNS task's next tick.
void apply(uint8_t mode);

// DNS task only: traffic now, full speed for at least another second and the
// radio awake for another 10 s.
void busy();
// DNS task only, every pass of its loop (<= 100 ms): back to the low clock
// after a quiet second, the radio to modem sleep after 10 quiet seconds.
void tick();
bool radioNapping();  // modem sleep is on right now

// Long jobs (TLS handshakes, flash writes) run at full speed meanwhile.
// Nesting from several tasks is fine.
void beginWork();
void endWork();

uint32_t cpuMhz();  // the clock right now

}  // namespace sinkhole::power
