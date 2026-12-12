#pragma once
// Internet monitor: every 30 s, times a TCP connection to two public servers
// (Quad9 and Cloudflare, port 443; the second only when the first doesn't
// answer). Keeps a 24 h graph of the latency in 10-minute slots and the last
// outages, all in RAM. Nothing is probed while the uplink (Wi-Fi / Ethernet)
// is down: that is a different problem, reported elsewhere.

#include <array>
#include <cstddef>
#include <cstdint>

#include "sinkhole/inet_stats.hpp"
#include "sinkhole/rtos.hpp"

namespace sinkhole {

class InternetMonitor {
public:
    static constexpr size_t kSlots = 144;
    static constexpr uint32_t kSlotSeconds = 600;
    static constexpr uint32_t kProbeSeconds = 30;
    static constexpr size_t kOutages = 8;

    using LinkUp = bool (*)(void* ctx);                                   // NOSONAR C-style callback, no heap
    using OutageEnded = void (*)(void* ctx, uint32_t seconds);            // NOSONAR C-style callback, no heap
    void setHooks(LinkUp linkUp, OutageEnded ended, void* ctx)            // NOSONAR context for the callbacks
    {
        linkUp_ = linkUp;
        ended_ = ended;
        ctx_ = ctx;
    }
    bool start();

    struct State {
        bool known;       // at least one probe ran
        bool online;
        uint16_t lastMs;  // latency of the last answer
        uint32_t lastAgo; // seconds since the last probe
        uint32_t downFor; // seconds, while offline
    };
    State state();
    // Oldest first; `current` is the slot being filled.
    size_t slots(inet::Slot* out, size_t cap, inet::Slot& current);

    struct Outage {
        uint32_t start;    // uptime s
        uint32_t seconds;  // so far, when ongoing
        bool ongoing;
    };
    size_t outages(Outage* out, size_t cap);  // newest first

private:
    static void taskEntry(void* arg);  // NOSONAR FreeRTOS task signature
    void run();
    static bool probe(uint32_t ip, uint32_t& ms);
    void record(bool answered, uint32_t ms, uint32_t now);

    LinkUp linkUp_ = nullptr;
    OutageEnded ended_ = nullptr;
    void* ctx_ = nullptr;  // NOSONAR context for the C-style callbacks

    Mutex mu_;
    std::array<inet::Slot, kSlots> slots_{};
    size_t head_ = 0;  // next slot to write
    size_t filled_ = 0;
    inet::SlotAcc acc_;
    uint32_t slotStart_ = 0;
    inet::Outages tracker_;
    std::array<Outage, kOutages> log_{};
    size_t logNext_ = 0;
    size_t logCount_ = 0;
    bool known_ = false;
    bool online_ = false;
    uint16_t lastMs_ = 0;
    uint32_t lastAt_ = 0;
    StaticTask<3072> task_;
};

}  // namespace sinkhole
