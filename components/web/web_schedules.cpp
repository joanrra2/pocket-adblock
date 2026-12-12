// Device schedules and the time zone they run on (Devices tab).
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>

#include "sinkhole/boot_log.hpp"
#include "sinkhole/json_writer.hpp"
#include "sinkhole/text.hpp"
#include "sinkhole/web_server.hpp"

namespace sinkhole {

namespace {
constexpr size_t kScheduleForm = 256;

// "1320" -> 1320; false unless the whole text is a number up to max.
bool parseNumber(const char* s, unsigned long max, unsigned long& out)
{
    char* end = nullptr;
    out = strtoul(s, &end, 10);
    return s[0] && end && *end == '\0' && out <= max;
}
}  // namespace

esp_err_t WebServer::getSchedules(httpd_req_t* req)
{
    std::array<ScheduleRule, Schedules::kMax> rules{};
    const size_t n = d_.schedules.list(rules.data(), rules.size());
    const uint16_t on = d_.schedules.activeMask();
    std::array<char, Schedules::kTzMax> tz{};
    d_.cfg.read([&tz](const Settings& s) { copyStr(tz.data(), tz.size(), s.tz); });

    // The board's own clock, so the page can show which day and time it uses.
    const time_t now = time(nullptr);
    tm local{};
    const bool known = BootLog::timeKnown() && localtime_r(&now, &local) != nullptr;
    std::array<char, 8> hhmm{};
    if (known) snprintf(hhmm.data(), hhmm.size(), "%02d:%02d", local.tm_hour, local.tm_min);

    JsonWriter j(req);
    j.beginObject()
        .boolean("known", known)
        .str("time", hhmm.data())
        .num("wday", known ? sched::mondayFirst(local.tm_wday) : -1)
        .str("tz", tz.data())
        .num("max", Schedules::kMax)
        .beginArray("rules");
    for (size_t i = 0; i < n; i++) {
        j.beginObject()
            .ip("ip", rules[i].ip)
            .num("days", rules[i].days)
            .num("from", rules[i].from)
            .num("to", rules[i].to)
            .boolean("on", ((on >> i) & 1) != 0)
            .endObject();
    }
    j.endArray().endObject();
    return j.finish();
}

// action=add (ip, days, from, to) | remove (i) | tz (tz).
esp_err_t WebServer::postSchedules(httpd_req_t* req)
{
    std::array<char, kScheduleForm> form{};
    std::array<char, 12> action{};
    if (readForm(req, form.data(), form.size()) < 0 || !field(form.data(), "action", action.data(), action.size()))
        return sendError(req, "400 Bad Request", "action is required");
    if (strcmp(action.data(), "add") == 0) return addSchedule(req, form.data());
    if (strcmp(action.data(), "remove") == 0) {
        std::array<char, 8> index{};
        unsigned long i = 0;
        if (!field(form.data(), "i", index.data(), index.size()) || !parseNumber(index.data(), Schedules::kMax, i))
            return sendError(req, "400 Bad Request", "i is required");
        const esp_err_t err = d_.schedules.remove(i);
        if (err == ESP_ERR_NOT_FOUND) return sendError(req, "404 Not Found", "not in the list");
        return err == ESP_OK ? sendOk(req) : sendNotSaved(req);
    }
    if (strcmp(action.data(), "tz") == 0) {
        std::array<char, Schedules::kTzMax + 1> tz{};
        field(form.data(), "tz", tz.data(), tz.size());
        if (!Schedules::validTimeZone(tz.data())) return sendError(req, "400 Bad Request", "not a valid time zone");
        if (d_.cfg.modify([&tz](Settings& s) { copyStr(s.tz, tz.data()); }) != ESP_OK) return sendNotSaved(req);
        Schedules::applyTimeZone(tz.data());
        d_.schedules.tick();
        return sendOk(req, "Saved");
    }
    return sendError(req, "400 Bad Request", "unknown action");
}

esp_err_t WebServer::addSchedule(httpd_req_t* req, const char* form)
{
    std::array<char, 20> ip{};
    std::array<char, 8> days{};
    std::array<char, 8> from{};
    std::array<char, 8> to{};
    ScheduleRule r{};
    unsigned long v = 0;
    // ip=all: every device.
    if (!field(form, "ip", ip.data(), ip.size()) || (strcmp(ip.data(), "all") != 0 && !parseIp4(ip.data(), r.ip)))
        return sendError(req, "400 Bad Request", "valid ip is required");
    if (!field(form, "days", days.data(), days.size()) || !parseNumber(days.data(), sched::kAllDays, v) || !v)
        return sendError(req, "400 Bad Request", "pick at least one day");
    r.days = static_cast<uint8_t>(v);
    if (!field(form, "from", from.data(), from.size()) || !parseNumber(from.data(), sched::kMinutesPerDay - 1, v))
        return sendError(req, "400 Bad Request", "from is required");
    r.from = static_cast<uint16_t>(v);
    if (!field(form, "to", to.data(), to.size()) || !parseNumber(to.data(), sched::kMinutesPerDay - 1, v))
        return sendError(req, "400 Bad Request", "to is required");
    r.to = static_cast<uint16_t>(v);
    const esp_err_t err = d_.schedules.add(r);
    if (err == ESP_ERR_NO_MEM) return sendError(req, "409 Conflict", "the list is full");
    return err == ESP_OK ? sendOk(req) : sendNotSaved(req);
}

}  // namespace sinkhole
