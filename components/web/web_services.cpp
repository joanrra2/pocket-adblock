// Block services with one click (Filters tab).
#include <array>
#include <cstdlib>
#include <cstring>

#include "sinkhole/json_writer.hpp"
#include "sinkhole/services.hpp"
#include "sinkhole/text.hpp"
#include "sinkhole/web_server.hpp"

namespace sinkhole {

esp_err_t WebServer::getServices(httpd_req_t* req)
{
    std::array<ServiceRule, ServiceRules::kMax> rules{};
    const size_t n = d_.services.list(rules.data(), rules.size());
    JsonWriter j(req);
    j.beginObject().num("max", ServiceRules::kMax).beginArray("services");
    for (const auto& s : services::kServices) j.beginObject().str("id", s.id).str("name", s.name).endObject();
    j.endArray().beginArray("rules");
    for (size_t i = 0; i < n; i++) {
        j.beginObject();
        if (rules[i].ip) j.ip("ip", rules[i].ip);
        else j.str("ip", "all");  // the every-device rule: same word the POST takes
        j.num("mask", rules[i].mask).endObject();
    }
    j.endArray().endObject();
    return j.finish();
}

// ip=all|a.b.c.d, mask=bits (0 takes the device off the list).
esp_err_t WebServer::postServices(httpd_req_t* req)
{
    std::array<char, 96> form{};
    std::array<char, 20> ip{};
    std::array<char, 12> mask{};
    uint32_t addr = 0;
    if (readForm(req, form.data(), form.size()) < 0 || !field(form.data(), "ip", ip.data(), ip.size()) ||
        (strcmp(ip.data(), "all") != 0 && (!parseIp4(ip.data(), addr) || addr == 0)))
        return sendError(req, "400 Bad Request", "valid ip is required");
    char* end = nullptr;
    if (!field(form.data(), "mask", mask.data(), mask.size()) || !mask[0])
        return sendError(req, "400 Bad Request", "mask is required");
    const unsigned long bits = strtoul(mask.data(), &end, 10);
    if (!end || *end != '\0' || bits > services::kAll) return sendError(req, "400 Bad Request", "mask is required");
    const esp_err_t err = d_.services.set(addr, static_cast<uint32_t>(bits));
    if (err == ESP_ERR_NO_MEM) return sendError(req, "409 Conflict", "the list is full");
    return err == ESP_OK ? sendOk(req, "Saved") : sendNotSaved(req);
}

}  // namespace sinkhole
