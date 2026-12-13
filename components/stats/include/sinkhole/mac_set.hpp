#pragma once
// A fixed set of MAC addresses that forgets the oldest when full: the devices
// the new-device alert already knows. Stored as-is in NVS. Header-only (host tests).

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace sinkhole {

template <size_t N>
struct MacSet {
    static_assert(N > 0 && N <= 0xffff, "count and next are 16-bit");
    static constexpr uint16_t kVersion = 1;

    uint16_t version = kVersion;
    uint8_t learning = 1;  // 1 until the learning time is over
    uint8_t reserved = 0;
    uint16_t count = 0;
    uint16_t next = 0;  // where the next MAC goes once count == N
    std::array<std::array<uint8_t, 6>, N> macs{};

    // A blob read back from NVS or a backup is only used when it makes sense.
    bool sane() const { return version == kVersion && count <= N && next < N && learning <= 1; }

    bool contains(const uint8_t* mac) const
    {
        for (size_t i = 0; i < count; i++)
            if (memcmp(macs[i].data(), mac, 6) == 0) return true;
        return false;
    }

    void add(const uint8_t* mac)
    {
        if (count < N) {
            memcpy(macs[count++].data(), mac, 6);
            return;
        }
        memcpy(macs[next].data(), mac, 6);  // full: the oldest makes room
        next = static_cast<uint16_t>((next + 1) % N);
    }

    // Unicast and not all zeros: a device, not a group or an empty entry.
    static bool deviceMac(const uint8_t* mac)
    {
        static constexpr std::array<uint8_t, 6> kZero{};
        return (mac[0] & 1) == 0 && memcmp(mac, kZero.data(), 6) != 0;
    }
};

}  // namespace sinkhole
