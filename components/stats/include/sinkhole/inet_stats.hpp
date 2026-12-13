#pragma once
// Internet monitor arithmetic: 10-minute latency slots and outage detection.
// Header-only, so the host tests cover it.

#include <cstdint>

namespace sinkhole::inet {

// One 10-minute slot of the 24 h graph.
struct Slot {
    uint16_t avgMs;  // average latency of the probes that answered
    uint16_t maxMs;
    uint8_t probes;  // probes run (0: the uplink was down, nothing measured)
    uint8_t fails;   // probes with no answer
};
static_assert(sizeof(Slot) == 6, "144 of them stay in RAM");

struct SlotAcc {
    uint32_t sumMs = 0;
    uint16_t maxMs = 0;
    uint8_t ok = 0;
    uint8_t fails = 0;

    void add(bool answered, uint32_t ms)
    {
        if (!answered) {
            if (fails < 255) fails++;
            return;
        }
        const auto m = static_cast<uint16_t>(ms > 0xffff ? 0xffff : ms);
        if (ok == 255) return;
        ok++;
        sumMs += m;
        if (m > maxMs) maxMs = m;
    }
    Slot peek() const
    {
        const unsigned probes = static_cast<unsigned>(ok) + fails;
        return {static_cast<uint16_t>(ok ? sumMs / ok : 0), maxMs, static_cast<uint8_t>(probes > 255 ? 255 : probes),
                fails};
    }
    Slot take()
    {
        const Slot s = peek();
        *this = SlotAcc{};
        return s;
    }
};

// Down after kFailsForOutage failed probes in a row; the outage starts at the
// first of them and ends at the next answer.
class Outages {
public:
    static constexpr uint8_t kFailsForOutage = 3;

    struct Change {
        bool started = false;
        bool ended = false;
        uint32_t since = 0;    // uptime s the outage started
        uint32_t seconds = 0;  // how long it lasted (ended)
    };

    Change probe(bool answered, uint32_t now)
    {
        Change c;
        if (answered) {
            if (down_) {
                c.ended = true;
                c.since = firstFail_;
                c.seconds = now - firstFail_;
            }
            down_ = false;
            fails_ = 0;
            return c;
        }
        if (fails_ == 0) firstFail_ = now;
        if (fails_ < 255) fails_++;
        if (!down_ && fails_ >= kFailsForOutage) {
            down_ = true;
            c.started = true;
            c.since = firstFail_;
        }
        return c;
    }
    // The uplink went down: what follows is not an Internet outage.
    void reset()
    {
        fails_ = 0;
        down_ = false;
    }
    bool down() const { return down_; }
    uint32_t since() const { return firstFail_; }

private:
    uint8_t fails_ = 0;
    bool down_ = false;
    uint32_t firstFail_ = 0;
};

}  // namespace sinkhole::inet
