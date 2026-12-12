#include "sinkhole/internet_monitor.hpp"

#include <cerrno>
#include <iterator>
#include <fcntl.h>

#include "esp_log.h"
#include "esp_timer.h"
#include "lwip/sockets.h"

namespace sinkhole {

namespace {
constexpr const char* TAG = "internet";
constexpr uint16_t kPort = 443;
constexpr uint32_t kTimeoutMs = 2000;

constexpr uint32_t ip4(uint8_t a, uint8_t b, uint8_t c, uint8_t d)  // network order on this little-endian chip
{
    return static_cast<uint32_t>(a) | static_cast<uint32_t>(b) << 8 | static_cast<uint32_t>(c) << 16 |
           static_cast<uint32_t>(d) << 24;
}
constexpr uint32_t kTargets[] = {ip4(9, 9, 9, 9), ip4(1, 1, 1, 1)};
}  // namespace

bool InternetMonitor::start()
{
    slotStart_ = uptimeSeconds();
    return task_.start("inet_mon", &InternetMonitor::taskEntry, this, 2);
}

void InternetMonitor::taskEntry(void* arg)
{
    static_cast<InternetMonitor*>(arg)->run();
}

// TCP handshake time to ip:443; false when it doesn't answer within kTimeoutMs.
bool InternetMonitor::probe(uint32_t ip, uint32_t& ms)
{
    const int s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s < 0) return false;
    fcntl(s, F_SETFL, fcntl(s, F_GETFL, 0) | O_NONBLOCK);
    sockaddr_in to{};
    to.sin_family = AF_INET;
    to.sin_port = htons(kPort);
    to.sin_addr.s_addr = ip;
    const int64_t t0 = esp_timer_get_time();
    bool open = connect(s, reinterpret_cast<sockaddr*>(&to), sizeof(to)) == 0;
    if (!open && errno == EINPROGRESS) {
        fd_set wr;
        FD_ZERO(&wr);
        FD_SET(s, &wr);
        timeval tv{0, static_cast<suseconds_t>(kTimeoutMs * 1000)};
        if (select(s + 1, nullptr, &wr, nullptr, &tv) > 0) {
            int err = 0;
            socklen_t len = sizeof(err);
            open = getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &len) == 0 && err == 0;
        }
    }
    ms = static_cast<uint32_t>((esp_timer_get_time() - t0) / 1000);
    close(s);
    return open;
}

void InternetMonitor::record(bool answered, uint32_t ms, uint32_t now)
{
    inet::Outages::Change c;
    {
        LockGuard g(mu_);
        acc_.add(answered, ms);
        c = tracker_.probe(answered, now);
        known_ = true;
        online_ = !tracker_.down();
        if (answered) lastMs_ = static_cast<uint16_t>(ms > 0xffff ? 0xffff : ms);
        lastAt_ = now;
        if (c.started) {
            log_[logNext_] = {c.since, now - c.since, true};
            logNext_ = (logNext_ + 1) % kOutages;
            if (logCount_ < kOutages) logCount_++;
        }
        if (c.ended && logCount_) log_[(logNext_ + kOutages - 1) % kOutages] = {c.since, c.seconds, false};
    }
    if (c.started) ESP_LOGW(TAG, "no Internet (the uplink is up)");
    if (c.ended) {
        ESP_LOGI(TAG, "Internet back after %u s", static_cast<unsigned>(c.seconds));
        if (ended_) ended_(ctx_, c.seconds);
    }
}

void InternetMonitor::run()
{
    for (;;) {
        const uint32_t now = uptimeSeconds();
        if (!linkUp_ || linkUp_(ctx_)) {
            uint32_t ms = 0;
            bool answered = false;
            for (size_t i = 0; i < std::size(kTargets) && !answered; i++) answered = probe(kTargets[i], ms);
            record(answered, ms, now);
        } else {
            LockGuard g(mu_);
            tracker_.reset();  // no uplink: not an Internet outage
            if (logCount_) {
                Outage& last = log_[(logNext_ + kOutages - 1) % kOutages];
                if (last.ongoing) last.ongoing = false;
            }
            known_ = false;
        }
        {
            LockGuard g(mu_);
            if (logCount_) {  // keep the open outage's length current
                Outage& last = log_[(logNext_ + kOutages - 1) % kOutages];
                if (last.ongoing) last.seconds = now - last.start;
            }
            if (now - slotStart_ >= kSlotSeconds) {
                slots_[head_] = acc_.take();
                head_ = (head_ + 1) % kSlots;
                if (filled_ < kSlots) filled_++;
                slotStart_ += kSlotSeconds;
                if (now - slotStart_ >= kSlotSeconds) slotStart_ = now;  // after a long stall
            }
        }
        vTaskDelay(pdMS_TO_TICKS(kProbeSeconds * 1000));
    }
}

InternetMonitor::State InternetMonitor::state()
{
    LockGuard g(mu_);
    const uint32_t now = uptimeSeconds();
    return {known_, online_, lastMs_, known_ ? now - lastAt_ : 0, tracker_.down() ? now - tracker_.since() : 0};
}

size_t InternetMonitor::slots(inet::Slot* out, size_t cap, inet::Slot& current)
{
    LockGuard g(mu_);
    const size_t n = filled_ < cap ? filled_ : cap;
    for (size_t i = 0; i < n; i++) out[i] = slots_[(head_ + kSlots - n + i) % kSlots];
    current = acc_.peek();
    return n;
}

size_t InternetMonitor::outages(Outage* out, size_t cap)
{
    LockGuard g(mu_);
    size_t n = 0;
    for (size_t k = 0; k < logCount_ && n < cap; k++) out[n++] = log_[(logNext_ + kOutages - 1 - k) % kOutages];
    return n;
}

}  // namespace sinkhole
