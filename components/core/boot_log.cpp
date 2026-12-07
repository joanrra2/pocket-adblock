#include "sinkhole/boot_log.hpp"

#include <array>
#include <cstring>
#include <ctime>
#include <sys/time.h>

#include "esp_attr.h"
#include "esp_log.h"
#include "esp_netif_sntp.h"
#include "esp_private/panic_internal.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "sdkconfig.h"
#if __riscv
#include "riscv/rvruntime-frames.h"
#elif __XTENSA__
#include "xtensa_context.h"
#endif
#include "sinkhole/config.hpp"
#include "sinkhole/rtos.hpp"
#include "sinkhole/text.hpp"

namespace sinkhole {

namespace {
constexpr const char* TAG = "boot";
constexpr const char* kKey = "boots2";
constexpr const char* kOldKey = "boots";  // up to 0.7.0: records without the crash details
constexpr uint32_t kMagic = 0x5b007109;
constexpr uint32_t kCrashMagic = 0xc4a5f00d;
// Anything earlier is a clock that was never set.
constexpr time_t kValidAfter = 1700000000;  // Nov 2023

// Survives software resets, panics and watchdog resets (not a power cut).
struct RtcState {
    uint32_t magic;
    uint32_t bootUnix;
    uint32_t uptime;
    uint8_t cause;
};
RTC_NOINIT_ATTR RtcState sRtc;

// Written by the panic handler wrapper, read and cleared by the next boot.
struct CrashState {
    uint32_t magic;  // set last: the rest is complete when it matches
    uint32_t uptime;
    uint32_t pc;
    uint32_t caller;
    uint32_t addr;
    char task[16];
    char what[64];
};
RTC_NOINIT_ATTR CrashState sCrash;

// The record layout up to 0.7.0, to carry the restart history over.
struct RecordV1 {
    uint32_t bootUnix;
    uint32_t ranFor;
    uint8_t reason;
    uint8_t cause;
    char version[18];
};

std::array<BootLog::Record, BootLog::kRecords> sRecords{};  // newest first
size_t sCount = 0;
bool sSyncStarted = false;

void onTimeSync(struct timeval* tv)
{
    if (tv->tv_sec < kValidAfter) return;
    const uint32_t boot = static_cast<uint32_t>(tv->tv_sec) - uptimeSeconds();
    if (!sRtc.bootUnix) ESP_LOGI(TAG, "clock set by NTP");
    sRtc.bootUnix = boot;
}

// Panic context: no locks, no heap, no logging. Copies at most cap - 1 bytes.
IRAM_ATTR void copyRaw(char* out, size_t cap, const char* in)
{
    size_t i = 0;
    if (in)
        for (; i + 1 < cap && in[i]; i++) out[i] = in[i];
    out[i] = '\0';
}

IRAM_ATTR void captureCrash(const panic_info_t* info)
{
    sCrash.magic = 0;
    sCrash.uptime = static_cast<uint32_t>(esp_timer_get_time() / 1000000);
    sCrash.pc = info->frame ? panic_get_address(info->frame) : reinterpret_cast<uint32_t>(info->addr);
    sCrash.caller = 0;
    sCrash.addr = 0;
    if (const void* f = info->frame) {
#if __riscv
        sCrash.caller = static_cast<const RvExcFrame*>(f)->ra;
        sCrash.addr = static_cast<const RvExcFrame*>(f)->mtval;
#elif __XTENSA__
        const uint32_t a0 = static_cast<const XtExcFrame*>(f)->a0;
        sCrash.caller = a0 ? (a0 & 0x3fffffff) | 0x40000000 : 0;  // windowed call: top bits hold the window size
        sCrash.addr = static_cast<const XtExcFrame*>(f)->excvaddr;
#endif
    }
    sCrash.task[0] = '\0';
    if (xTaskGetSchedulerState() != taskSCHEDULER_NOT_STARTED)
        if (TaskHandle_t t = xTaskGetCurrentTaskHandle()) copyRaw(sCrash.task, sizeof(sCrash.task), pcTaskGetName(t));
    // An abort (assert, stack overflow, abort()) gets its details only inside
    // the real handler; until then its reason is the breakpoint it used.
    copyRaw(sCrash.what, sizeof(sCrash.what), g_panic_abort ? g_panic_abort_details : info->reason);
    sCrash.magic = kCrashMagic;
}

// Restart history kept by older firmware (on the first boot of this one).
void loadOldRecords()
{
    std::array<RecordV1, BootLog::kRecords> old{};
    size_t len = 0;
    if (nvs::loadBlob(kOldKey, old.data(), sizeof(old), &len) != ESP_OK) return;
    sCount = len / sizeof(RecordV1);
    for (size_t i = 0; i < sCount; i++) {
        sRecords[i] = BootLog::Record{};
        sRecords[i].bootUnix = old[i].bootUnix;
        sRecords[i].ranFor = old[i].ranFor;
        sRecords[i].reason = old[i].reason;
        sRecords[i].cause = old[i].cause;
        memcpy(sRecords[i].version, old[i].version, sizeof(old[i].version));
    }
}

// Uptime into RTC memory every minute, so a reset the panic handler never sees
// (brownout, RTC watchdog) still knows roughly how long the boot ran.
void startTicker()
{
    esp_timer_create_args_t args{};
    args.name = "boot_tick";
    args.callback = [](void*) { BootLog::tick(); };
    esp_timer_handle_t t = nullptr;
    if (esp_timer_create(&args, &t) == ESP_OK) esp_timer_start_periodic(t, 60ULL * 1000 * 1000);
}
}  // namespace

// Linked in place of esp_panic_handler (-Wl,--wrap, see CMakeLists.txt): notes
// the crash, then the usual report and restart. Once only, so a fault in here
// goes straight on to the real handler.
extern "C" void __real_esp_panic_handler(panic_info_t* info);
extern "C" IRAM_ATTR void __wrap_esp_panic_handler(panic_info_t* info)
{
    static DRAM_ATTR bool inside = false;
    if (!inside) {
        inside = true;
        captureCrash(info);
    }
    __real_esp_panic_handler(info);
}

void BootLog::begin(const char* version)
{
    const bool rtcValid = sRtc.magic == kMagic;
    const bool crashed = rtcValid && sCrash.magic == kCrashMagic;
    sCrash.magic = 0;
    if (nvs::blobSize(kKey) == 0) {
        loadOldRecords();
    } else {
        size_t len = 0;
        if (nvs::loadBlob(kKey, sRecords.data(), sizeof(sRecords), &len) != ESP_OK) len = 0;
        sCount = len / sizeof(Record);
    }

    // The previous boot (newest stored record): fill in what RTC memory knows.
    if (sCount && rtcValid) {
        if (!sRecords[0].bootUnix) sRecords[0].bootUnix = sRtc.bootUnix;
        sRecords[0].ranFor = crashed && sCrash.uptime ? sCrash.uptime : sRtc.uptime;
    }
    const esp_reset_reason_t reason = esp_reset_reason();
    Record r{};
    r.reason = static_cast<uint8_t>(reason);
    r.cause = rtcValid && reason == ESP_RST_SW ? sRtc.cause : 0;
    copyStr(r.version, version);
    if (crashed && unexpected(r)) {
        r.pc = sCrash.pc;
        r.caller = sCrash.caller;
        r.addr = sCrash.addr;
        copyStr(r.task, sCrash.task);
        copyStr(r.what, sCrash.what);
    }
    if (sCount == kRecords) sCount--;
    memmove(&sRecords[1], &sRecords[0], sCount * sizeof(Record));
    sRecords[0] = r;
    sCount++;
    if (nvs::saveBlob(kKey, sRecords.data(), sCount * sizeof(Record)) == ESP_OK && nvs::blobSize(kOldKey))
        nvs::eraseKey(kOldKey);

    sRtc = RtcState{kMagic, 0, 0, 0};
    ESP_LOGI(TAG, "restart reason: %s", why(r));
    char detail[160];
    if (crashDetail(r, detail, sizeof(detail))) ESP_LOGW(TAG, "crash: %s", detail);
    startTicker();
}

void BootLog::noteRestart(Cause cause)
{
    sRtc.cause = static_cast<uint8_t>(cause);
    tick();
}

void BootLog::tick()
{
    sRtc.magic = kMagic;
    sRtc.uptime = uptimeSeconds();
}

void BootLog::startTimeSync()
{
    if (sSyncStarted || !CONFIG_SINKHOLE_NTP_SERVER[0]) return;
    esp_sntp_config_t cfg = ESP_NETIF_SNTP_DEFAULT_CONFIG(CONFIG_SINKHOLE_NTP_SERVER);
    cfg.sync_cb = &onTimeSync;
    if (esp_netif_sntp_init(&cfg) == ESP_OK) sSyncStarted = true;
}

bool BootLog::timeKnown()
{
    return time(nullptr) >= kValidAfter;
}

uint32_t BootLog::now()
{
    const time_t t = time(nullptr);
    return t >= kValidAfter ? static_cast<uint32_t>(t) : 0;
}

uint32_t BootLog::bootUnix()
{
    return timeKnown() ? now() - uptimeSeconds() : 0;
}

size_t BootLog::list(Record* out, size_t cap)
{
    const size_t n = sCount < cap ? sCount : cap;
    memcpy(out, sRecords.data(), n * sizeof(Record));
    if (n) {
        out[0].bootUnix = bootUnix();
        out[0].ranFor = uptimeSeconds();
    }
    return n;
}

const char* BootLog::why(const Record& r)
{
    if (r.reason == ESP_RST_SW) {
        switch (static_cast<Cause>(r.cause)) {
            case Cause::FirmwareUpload: return "firmware uploaded";
            case Cause::FirmwareInstall: return "firmware update";
            case Cause::Restore: return "settings restored";
            case Cause::WebRestart: return "restarted from the web UI";
            case Cause::FactoryReset: return "factory reset";
            case Cause::Remote: return "remote restart";
            default: return "software restart";
        }
    }
    switch (static_cast<esp_reset_reason_t>(r.reason)) {
        case ESP_RST_POWERON: return "power on";
        case ESP_RST_EXT: return "reset pin";
        case ESP_RST_PANIC: return "crash";
        case ESP_RST_INT_WDT:
        case ESP_RST_TASK_WDT:
        case ESP_RST_WDT: return "watchdog";
        case ESP_RST_BROWNOUT: return "power dip (brownout)";
        case ESP_RST_DEEPSLEEP: return "wake from sleep";
        case ESP_RST_USB: return "USB reset";
        case ESP_RST_JTAG: return "debugger reset";
        default: return "unknown";
    }
}

bool BootLog::unexpected(const Record& r)
{
    switch (static_cast<esp_reset_reason_t>(r.reason)) {
        case ESP_RST_PANIC:
        case ESP_RST_INT_WDT:
        case ESP_RST_TASK_WDT:
        case ESP_RST_WDT:
        case ESP_RST_BROWNOUT: return true;
        default: return false;
    }
}

size_t BootLog::crashDetail(const Record& r, char* out, size_t cap)
{
    if (!cap) return 0;
    out[0] = '\0';
    if (!r.pc && !r.what[0]) return 0;
    char what[sizeof(r.what) + 1];
    copyStr(what, r.what);
    for (char* p = what; *p; p++)
        if (*p == '\r' || *p == '\n') *p = ' ';  // abort details can end in a line break
    const int n = snprintf(out, cap, "%s%s%s \u00b7 pc 0x%08lx ra 0x%08lx addr 0x%08lx", what[0] ? what : "crash",
                           r.task[0] ? " \u00b7 task " : "", r.task,
                           static_cast<unsigned long>(r.pc), static_cast<unsigned long>(r.caller),
                           static_cast<unsigned long>(r.addr));
    if (n <= 0) return 0;
    return static_cast<size_t>(n) < cap ? static_cast<size_t>(n) : cap - 1;
}

}  // namespace sinkhole
