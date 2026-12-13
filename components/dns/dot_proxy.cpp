#include "sinkhole/dot_proxy.hpp"

#include <array>
#include <cstring>

#include "esp_log.h"
#include "sinkhole/memory.hpp"
#include "sinkhole/text.hpp"

#ifdef CONFIG_SINKHOLE_DNS_OVER_TLS
#include "esp_crt_bundle.h"
#include "esp_random.h"
#include "esp_tls.h"
#include "lwip/sockets.h"
#include "sinkhole/dns_packet.hpp"
#include "sinkhole/doh.hpp"
#endif

namespace sinkhole {

namespace {
constexpr const char* TAG = "dot";
}

void DotProxy::setHost(const char* host, uint32_t bootstrap)
{
    LockGuard g(mu_);
    bootstrap_ = bootstrap;
    if (strcmp(host_, host) == 0) return;
    copyStr(host_, host);
    hostChanged_ = true;
}

#ifndef CONFIG_SINKHOLE_DNS_OVER_TLS

esp_err_t DotProxy::start() { return ESP_OK; }
void DotProxy::taskEntry(void*) {}
void DotProxy::run() {}

#else

esp_err_t DotProxy::start()
{
    return task_.start("dot", &DotProxy::taskEntry, this, 5) ? ESP_OK : ESP_ERR_NO_MEM;
}

void DotProxy::taskEntry(void* arg)
{
    static_cast<DotProxy*>(arg)->run();
}

namespace {

// Reads exactly n bytes from the TLS stream (blocking, bounded by the socket timeout).
bool readExact(esp_tls_t* tls, uint8_t* out, size_t n)
{
    while (n) {
        const ssize_t r = esp_tls_conn_read(tls, out, n);
        if (r <= 0) return false;
        out += r;
        n -= static_cast<size_t>(r);
    }
    return true;
}

// Looks up the provider's address with one plain A query straight to the
// plain upstream (port 53), not through the device's own resolver: that is
// often this device, whose DNS server forwards to this same task (stuck in
// connect) and whose bypass guard answers NXDOMAIN for DoT names.
bool resolveA(const char* host, size_t hostCap, uint32_t server, uint32_t& out)
{
    static std::array<uint8_t, 512> pkt;  // dot task only
    const auto id = static_cast<uint16_t>(esp_random());
    size_t n = dns::kHeaderLen;
    pkt.fill(0);
    dns::wr16(pkt.data(), id);
    pkt[2] = 0x01;  // RD
    dns::wr16(pkt.data() + 4, 1);
    // The name as labels: "dns.quad9.net" -> 3 dns 5 quad9 3 net 0.
    const size_t hostLen = strnlen(host, hostCap);
    size_t start = 0;
    while (start < hostLen) {
        const auto* dot = static_cast<const char*>(memchr(host + start, '.', hostLen - start));
        const size_t end = dot ? static_cast<size_t>(dot - host) : hostLen;
        const size_t l = end - start;
        if (l == 0 || l > 63 || n + l + 6 > pkt.size()) return false;
        pkt[n++] = static_cast<uint8_t>(l);
        memcpy(pkt.data() + n, host + start, l);
        n += l;
        start = end + 1;
    }
    pkt[n++] = 0;
    dns::wr16(pkt.data() + n, dns::kTypeA);
    dns::wr16(pkt.data() + n + 2, 1);  // IN
    n += 4;

    const int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s < 0) return false;
    timeval tv{2, 0};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    sockaddr_in to{};
    to.sin_family = AF_INET;
    to.sin_port = htons(53);
    to.sin_addr.s_addr = server;
    int len = -1;
    if (sendto(s, pkt.data(), n, 0, reinterpret_cast<sockaddr*>(&to), sizeof(to)) == static_cast<int>(n))
        len = recv(s, pkt.data(), pkt.size(), 0);
    close(s);
    const bool answer = len >= static_cast<int>(dns::kHeaderLen) && dns::rd16(pkt.data()) == id;
    if (!answer || !(pkt[2] & 0x80) || (pkt[3] & 0x0F)) return false;  // NOSONAR QR bit and RCODE of the DNS header
    const auto size = static_cast<size_t>(len);
    size_t i = dns::questionEnd(pkt.data(), size);
    unsigned answers = dns::rd16(pkt.data() + 6);
    while (i && answers > 0) {
        answers--;
        i = dns::skipName(pkt.data(), size, i);
        if (!i || i + 10 > size) return false;
        const uint16_t type = dns::rd16(pkt.data() + i);
        const uint16_t rdlen = dns::rd16(pkt.data() + i + 8);
        if (i + 10 + rdlen > size) return false;
        if (type == dns::kTypeA && rdlen == 4) {
            memcpy(&out, pkt.data() + i + 10, 4);  // network order
            return true;
        }
        i += 10 + rdlen;  // a CNAME first: keep looking
    }
    return false;
}

bool writeAll(esp_tls_t* tls, const uint8_t* data, size_t n)
{
    while (n) {
        const ssize_t w = esp_tls_conn_write(tls, data, n);
        if (w <= 0) return false;
        data += w;
        n -= static_cast<size_t>(w);
    }
    return true;
}

}  // namespace

void DotProxy::run()
{
    const int udp = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_port = htons(kPort);
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (udp < 0 || bind(udp, reinterpret_cast<sockaddr*>(&local), sizeof(local)) < 0) {
        ESP_LOGE(TAG, "loopback socket failed");
        vTaskDelete(nullptr);
        return;
    }

    esp_tls_t* tls = nullptr;
    int tlsFd = -1;
    sockaddr_in replyTo{};  // the DNS server's upstream socket
    static uint8_t buf[2 + 1536];
    char host[64];
    // DoH (host_ is an https:// address): the TLS name, the path, the request
    // being sent and the answer parser. Static: this task only.
    bool https = false;
    static char tlsHost[64];
    static char path[64];
    static uint8_t request[1536 + 320];
    static doh::Parser parser;
    uint32_t statusLogged = 0;
    uint32_t bootstrap = 0;
    uint32_t lastActivity = 0;
    uint32_t lowMemoryLogged = 0;
    // The provider's TLS session ticket: a reconnect resumes the session
    // instead of a full handshake (no certificate check, ~2 s less on an S3).
    // Providers close idle connections within seconds (Cloudflare ~10 s).
    esp_tls_client_session_t* session = nullptr;
    char sessionHost[64] = "";

    auto disconnect = [&]() {
        if (tls) esp_tls_conn_destroy(tls);
        tls = nullptr;
        tlsFd = -1;
        connected_ = false;
    };
    auto connect = [&]() {
        {
            LockGuard g(mu_);
            copyStr(host, host_);
            bootstrap = bootstrap_;
        }
        if (!host[0]) return false;
        https = doh::isUrl(host);
        if (https) {
            if (!doh::parseUrl(host, tlsHost, sizeof(tlsHost), path, sizeof(path))) return false;
        } else {
            copyStr(tlsHost, host);
        }
        const int port = https ? 443 : 853;
        // Low on internal RAM: no TLS answer for this query (a backup server,
        // when set, still answers it; the client retries otherwise).
        if (!tlsRoom()) {
            if (const uint32_t now = uptimeSeconds(); lowMemoryLogged == 0 || now - lowMemoryLogged >= 60) {
                lowMemoryLogged = now ? now : 1;
                ESP_LOGW(TAG, "not enough free memory for a TLS session, not connecting");
            }
            return false;
        }
        tls = esp_tls_init();
        if (!tls) return false;
        // Connect to the address, check the certificate (and send SNI) for the name.
        std::array<char, 16> addr{};
        uint32_t ip = 0;
        if (parseIp4(tlsHost, ip)) {
            copyStr(addr.data(), addr.size(), tlsHost);
        } else if (bootstrap && resolveA(tlsHost, sizeof(tlsHost), bootstrap, ip)) {
            formatIp4(ip, addr.data());
        } else {
            ESP_LOGW(TAG, "could not look up %s", tlsHost);
            esp_tls_conn_destroy(tls);
            tls = nullptr;
            return false;
        }
        esp_tls_cfg_t cfg = {};
        cfg.crt_bundle_attach = esp_crt_bundle_attach;
        cfg.timeout_ms = 4000;
        cfg.non_block = false;
        cfg.common_name = tlsHost;
        static const char* kAlpn[] = {"http/1.1", nullptr};  // DoH: never HTTP/2
        if (https) cfg.alpn_protos = kAlpn;
        if (session && strcmp(sessionHost, host) != 0) {  // a ticket is only good for its own server
            esp_tls_free_client_session(session);
            session = nullptr;
        }
        cfg.client_session = session;
        if (esp_tls_conn_new_sync(addr.data(), static_cast<int>(strnlen(addr.data(), addr.size())), port, &cfg, tls) != 1) {
            ESP_LOGW(TAG, "connect to %s:%d failed", tlsHost, port);
            esp_tls_conn_destroy(tls);
            tls = nullptr;
            return false;
        }
        esp_tls_get_conn_sockfd(tls, &tlsFd);
        timeval tv{2, 0};  // bound blocking reads of a started answer
        setsockopt(tlsFd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        // The ticket this connection got: kept for the next reconnect.
        if (esp_tls_client_session_t* fresh = esp_tls_get_client_session(tls)) {
            if (session) esp_tls_free_client_session(session);
            session = fresh;
            copyStr(sessionHost, host);
        }
        connected_ = true;
        connects_++;
        parser.reset();
        ESP_LOGI(TAG, "connected to %s:%d%s", tlsHost, port, https ? " (DNS over HTTPS)" : "");
        return true;
    };

    for (;;) {
        // Answers already decrypted and buffered in mbedTLS don't wake select().
        const bool pending = tls && esp_tls_get_bytes_avail(tls) > 0;
        fd_set rd;
        FD_ZERO(&rd);
        FD_SET(udp, &rd);
        int maxFd = udp;
        if (tlsFd >= 0) {
            FD_SET(tlsFd, &rd);
            if (tlsFd > maxFd) maxFd = tlsFd;
        }
        timeval tv{pending ? 0 : 1, 0};
        const int n = select(maxFd + 1, &rd, nullptr, nullptr, &tv);
        // Checked after select(), before a query is sent: a query that arrived
        // with a new server already set would otherwise go out on the old
        // connection, whose answer is dropped when it closes on the next pass.
        if (hostChanged_.exchange(false)) {
            disconnect();
            continue;  // the select() result was for the old connection's socket
        }

        // Close quietly when idle for a while; reopened on the next query.
        if (tls && uptimeSeconds() - lastActivity > 120) disconnect();
        if (n < 0) continue;

        if (FD_ISSET(udp, &rd)) {
            socklen_t fromLen = sizeof(replyTo);
            const int len = recvfrom(udp, buf + 2, sizeof(buf) - 2, 0, reinterpret_cast<sockaddr*>(&replyTo), &fromLen);
            if (len > 0) {
                buf[0] = static_cast<uint8_t>(len >> 8);
                buf[1] = static_cast<uint8_t>(len);
                // One retry on a fresh connection: providers close idle ones.
                for (int attempt = 0; attempt < 2; attempt++) {
                    if (!tls && !connect()) break;
                    // DoT: length-prefixed; DoH: an HTTP request around the query.
                    const uint8_t* out = buf;
                    size_t outLen = static_cast<size_t>(len) + 2;
                    if (https) {
                        out = request;
                        outLen = doh::buildRequest(request, sizeof(request), tlsHost, path, buf + 2, static_cast<size_t>(len));
                        if (!outLen) break;
                    }
                    if (writeAll(tls, out, outLen)) {
                        queries_++;
                        lastActivity = uptimeSeconds();
                        break;
                    }
                    disconnect();
                }
            }
        }

        if (tls && https && (pending || (tlsFd >= 0 && FD_ISSET(tlsFd, &rd)))) {
            // DoH: whatever arrived goes through the parser; answers come in order.
            static uint8_t chunk[512];
            const ssize_t r = esp_tls_conn_read(tls, chunk, sizeof(chunk));
            if (r <= 0) {
                disconnect();  // closed by the server (or error): reopen on demand
                continue;
            }
            lastActivity = uptimeSeconds();
            bool drop = false;
            for (size_t off = 0; off < static_cast<size_t>(r) && !drop;) {
                size_t used = 0;
                const doh::Parser::Event e = parser.feed(chunk + off, static_cast<size_t>(r) - off, used);
                off += used;
                if (e == doh::Parser::Event::Answer) {
                    httpError_ = 0;
                    sendto(udp, parser.body(), parser.bodyLen(), 0, reinterpret_cast<sockaddr*>(&replyTo), sizeof(replyTo));
                } else if (e == doh::Parser::Event::Status) {
                    httpError_ = static_cast<uint16_t>(parser.status());
                    if (const uint32_t now = uptimeSeconds(); statusLogged == 0 || now - statusLogged >= 60) {
                        statusLogged = now ? now : 1;
                        ESP_LOGW(TAG, "%s answered HTTP %d%s", tlsHost, parser.status(),
                                 parser.status() == 505 ? ": it only speaks HTTP/2, use DNS over TLS with it" : "");
                    }
                } else if (e == doh::Parser::Event::Broken) {
                    ESP_LOGW(TAG, "%s: answer not understood, reconnecting", tlsHost);
                    drop = true;
                }
                if (e != doh::Parser::Event::None && e != doh::Parser::Event::Broken && parser.closeAfter()) drop = true;
                if (used == 0 && e == doh::Parser::Event::None) break;
            }
            if (drop) disconnect();
            continue;
        }

        if (tls && (pending || (tlsFd >= 0 && FD_ISSET(tlsFd, &rd)))) {
            uint8_t hdr[2];
            if (!readExact(tls, hdr, 2)) {
                disconnect();  // closed by the server (or error): reopen on demand
                continue;
            }
            const size_t len = static_cast<size_t>(hdr[0]) << 8 | hdr[1];
            if (len > sizeof(buf) || !readExact(tls, buf, len)) {
                disconnect();
                continue;
            }
            lastActivity = uptimeSeconds();
            sendto(udp, buf, len, 0, reinterpret_cast<sockaddr*>(&replyTo), sizeof(replyTo));
        }
    }
}

#endif

}  // namespace sinkhole
