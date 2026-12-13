// New-device alert (Devices tab): what is known, what is new since boot.
#include <array>
#include <cstring>

#include "sinkhole/json_writer.hpp"
#include "sinkhole/rtos.hpp"
#include "sinkhole/web_server.hpp"

namespace sinkhole {

esp_err_t WebServer::getNewDevices(httpd_req_t* req)
{
    const KnownDevices::Info info = d_.known.info();
    std::array<NewDevice, KnownDevices::kRecent> recent{};
    const size_t n = d_.known.recent(recent.data(), recent.size());
    const uint32_t now = uptimeSeconds();
    JsonWriter j(req);
    j.beginObject()
        .num("known", info.known)
        .num("max", KnownDevices::kMax)
        .boolean("learning", info.learning)
        .num("learnLeft", info.learnLeft)
        .beginArray("recent");
    for (size_t i = 0; i < n; i++)
        j.beginObject().ip("ip", recent[i].ip).mac("mac", recent[i].mac).num("ago", now - recent[i].at).endObject();
    j.endArray().endObject();
    return j.finish();
}

// action=startover: forget every device and learn again.
esp_err_t WebServer::postNewDevices(httpd_req_t* req)
{
    std::array<char, 48> form{};
    std::array<char, 16> action{};
    if (readForm(req, form.data(), form.size()) < 0 || !field(form.data(), "action", action.data(), action.size()) ||
        strcmp(action.data(), "startover") != 0)
        return sendError(req, "400 Bad Request", "unknown action");
    return d_.known.startOver() == ESP_OK ? sendOk(req, "Saved") : sendNotSaved(req);
}

}  // namespace sinkhole
