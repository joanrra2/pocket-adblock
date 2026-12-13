#include "sinkhole/known_devices.hpp"

#include <cstring>

#include "esp_log.h"
#include "esp_netif.h"
#include "lwip/etharp.h"
#include "nvs.h"
#include "sinkhole/config.hpp"

namespace sinkhole {

namespace {
constexpr const char* TAG = "newdev";
constexpr size_t kArpMax = 16;  // ARP_TABLE_SIZE is 10 in ESP-IDF

struct ArpCopy {
    std::array<NewDevice, kArpMax> e{};
    size_t n = 0;
};

// Runs in the lwIP thread (etharp_* is not thread-safe).
esp_err_t copyArp(void* ctx)
{
    auto* out = static_cast<ArpCopy*>(ctx);
    for (size_t i = 0; i < ARP_TABLE_SIZE && out->n < out->e.size(); i++) {
        ip4_addr_t* ip = nullptr;
        struct netif* nif = nullptr;
        struct eth_addr* eth = nullptr;
        if (etharp_get_entry(i, &ip, &nif, &eth) != 1 || !ip || !eth) continue;
        NewDevice& d = out->e[out->n++];
        d.ip = ip->addr;
        memcpy(d.mac, eth->addr, 6);
    }
    return ESP_OK;
}
}  // namespace

esp_err_t KnownDevices::load()
{
    LockGuard g(mu_);
    size_t n = 0;
    Stored s{};
    // A missing or odd blob (first boot, a backup from another build) starts learning.
    s_ = nvs::loadBlob(kKey, &s, sizeof(s), &n) == ESP_OK && n == sizeof(s) && s.sane() ? s : Stored{};
    if (s_.learning) learnUntil_ = uptimeSeconds() + kLearnSeconds;
    return ESP_OK;
}

esp_err_t KnownDevices::saveLocked()
{
    return nvs::saveBlob(kKey, &s_, sizeof(s_));
}

void KnownDevices::scan()
{
    ArpCopy arp;
    esp_netif_tcpip_exec(copyArp, &arp);
    const uint32_t now = uptimeSeconds();
    std::array<NewDevice, kArpMax> fresh{};
    size_t freshCount = 0;
    {
        LockGuard g(mu_);
        bool changed = false;
        if (s_.learning && static_cast<int32_t>(now - learnUntil_) >= 0) {
            s_.learning = 0;
            changed = true;
            ESP_LOGI(TAG, "learned %u devices; new ones are reported from now on", static_cast<unsigned>(s_.count));
        }
        for (size_t i = 0; i < arp.n; i++) {
            NewDevice& d = arp.e[i];
            if (!Stored::deviceMac(d.mac) || s_.contains(d.mac)) continue;
            s_.add(d.mac);
            changed = true;
            if (s_.learning) continue;
            d.at = now;
            fresh[freshCount++] = d;
            recent_[recentNext_] = d;
            recentNext_ = (recentNext_ + 1) % kRecent;
            if (recentCount_ < kRecent) recentCount_++;
        }
        if (changed && saveLocked() != ESP_OK) ESP_LOGW(TAG, "known devices not saved");
    }
    for (size_t i = 0; i < freshCount; i++) {
        const uint8_t* m = fresh[i].mac;
        const auto* ip = reinterpret_cast<const uint8_t*>(&fresh[i].ip);  // network order: first octet first
        ESP_LOGI(TAG, "new device %u.%u.%u.%u %02x:%02x:%02x:%02x:%02x:%02x", ip[0], ip[1], ip[2], ip[3], m[0], m[1], m[2],
                 m[3], m[4], m[5]);
        if (listener_) listener_(listenerCtx_, fresh[i]);
    }
}

esp_err_t KnownDevices::startOver()
{
    LockGuard g(mu_);
    s_ = Stored{};
    learnUntil_ = uptimeSeconds() + kLearnSeconds;
    recentCount_ = 0;
    recentNext_ = 0;
    return saveLocked();
}

KnownDevices::Info KnownDevices::info()
{
    LockGuard g(mu_);
    const uint32_t now = uptimeSeconds();
    const bool learning = s_.learning != 0;
    const uint32_t left = learning && static_cast<int32_t>(learnUntil_ - now) > 0 ? learnUntil_ - now : 0;
    return {s_.count, learning, left};
}

size_t KnownDevices::recent(NewDevice* out, size_t cap)
{
    LockGuard g(mu_);
    size_t n = 0;
    for (size_t k = 0; k < recentCount_ && n < cap; k++)
        out[n++] = recent_[(recentNext_ + kRecent - 1 - k) % kRecent];
    return n;
}

}  // namespace sinkhole
