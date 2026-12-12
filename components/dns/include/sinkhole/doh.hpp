#pragma once
// DNS over HTTPS (RFC 8484) over HTTP/1.1: the URL check, the request, and a
// streaming parser for the answers. HTTP/1.1 with keep-alive and pipelining
// (answers come back in order) suits a small chip; providers that only speak
// HTTP/2 (Quad9, Mullvad) answer 505, which the parser reports. Header-only,
// so the host tests cover it.

#include <array>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>

namespace sinkhole::doh {

inline constexpr const char* kScheme = "https://";
inline constexpr size_t kSchemeLen = 8;
inline constexpr size_t kMaxAnswer = 1536;

inline bool isUrl(const char* s) { return strncmp(s, kScheme, kSchemeLen) == 0; }

// "https://host/path" -> host, path ("/dns-query" when there is none). Only
// plain host names and paths: they go into an HTTP header as they are.
inline bool parseUrl(const char* url, char* host, size_t hostCap, char* path, size_t pathCap)
{
    if (!isUrl(url)) return false;
    const char* h = url + kSchemeLen;
    const char* slash = strchr(h, '/');
    const size_t hostLen = slash ? static_cast<size_t>(slash - h) : strlen(h);
    if (hostLen == 0 || hostLen >= hostCap) return false;
    bool dot = false;
    for (size_t i = 0; i < hostLen; i++) {
        const auto c = static_cast<unsigned char>(h[i]);
        if (!isalnum(c) && c != '.' && c != '-') return false;
        dot = dot || c == '.';
    }
    if (!dot || h[0] == '.' || h[0] == '-' || h[hostLen - 1] == '.') return false;
    const char* p = slash && slash[1] ? slash : "/dns-query";
    const size_t pathLen = strlen(p);
    if (pathLen >= pathCap) return false;
    for (size_t i = 0; i < pathLen; i++) {
        const auto c = static_cast<unsigned char>(p[i]);
        if (!isalnum(c) && c != '/' && c != '-' && c != '_' && c != '.' && c != '~') return false;
    }
    memcpy(host, h, hostLen);
    host[hostLen] = '\0';
    memcpy(path, p, pathLen + 1);
    return true;
}

// The POST for one query: headers, then the DNS message. Returns the length,
// 0 when it doesn't fit.
inline size_t buildRequest(uint8_t* out, size_t cap, const char* host, const char* path, const uint8_t* msg,
                           size_t len)
{
    const int h = snprintf(reinterpret_cast<char*>(out), cap,
                           "POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/dns-message\r\n"
                           "Accept: application/dns-message\r\nContent-Length: %u\r\n\r\n",
                           path, host, static_cast<unsigned>(len));
    if (h <= 0 || static_cast<size_t>(h) + len > cap) return 0;
    memcpy(out + h, msg, len);
    return static_cast<size_t>(h) + len;
}

// Answers as bytes arrive; feed() whatever the connection delivered.
class Parser {
public:
    enum class Event : uint8_t {
        None,    // all bytes used, the answer isn't complete yet
        Answer,  // body() holds a DNS answer (status 200)
        Status,  // a complete answer with another status (e.g. 505: HTTP/2 only); body dropped
        Broken,  // can't follow the stream (no Content-Length, chunked, too big): reconnect
    };

    // Uses bytes from data until an answer is complete or the bytes run out;
    // `used` says how many. Call again with the rest.
    Event feed(const uint8_t* data, size_t n, size_t& used)
    {
        used = 0;
        while (used < n) {
            if (state_ == State::Body) {
                const size_t want = contentLength_ - got_;
                const size_t take = n - used < want ? n - used : want;
                if (keep_) memcpy(body_.data() + got_, data + used, take);
                got_ += take;
                used += take;
                if (got_ == contentLength_) return finish();
                continue;
            }
            const char c = static_cast<char>(data[used++]);
            if (c == '\r') continue;
            if (c != '\n') {
                if (lineLen_ + 1 >= line_.size()) return broken();  // a header line this long isn't DoH
                line_[lineLen_++] = c;
                continue;
            }
            line_[lineLen_] = '\0';
            const Event e = line();
            lineLen_ = 0;
            if (e != Event::None) return e;
        }
        return Event::None;
    }

    const uint8_t* body() const { return body_.data(); }
    size_t bodyLen() const { return got_; }
    int status() const { return status_; }
    bool closeAfter() const { return close_; }  // "Connection: close"
    void reset()
    {
        state_ = State::StatusLine;
        lineLen_ = 0;
        startAnswer();
    }

private:
    enum class State : uint8_t { StatusLine, Headers, Body };

    void startAnswer()
    {
        status_ = 0;
        contentLength_ = 0;
        haveLength_ = false;
        chunked_ = false;
        close_ = false;
        got_ = 0;
        keep_ = false;
    }
    Event broken()
    {
        reset();
        return Event::Broken;
    }
    Event finish()
    {
        state_ = State::StatusLine;
        const bool answer = status_ == 200 && got_ > 0;
        return answer ? Event::Answer : Event::Status;
    }
    static bool startsWithNoCase(const char* s, const char* prefix)
    {
        for (; *prefix; s++, prefix++)
            if (tolower(static_cast<unsigned char>(*s)) != *prefix) return false;
        return true;
    }
    static const char* value(const char* s)
    {
        while (*s == ' ' || *s == '\t') s++;
        return s;
    }
    Event line()
    {
        if (state_ == State::StatusLine) {
            if (lineLen_ == 0) return Event::None;  // stray empty line between answers
            startAnswer();
            int major = 0;
            int minor = 0;
            int code = 0;
            if (sscanf(line_.data(), "HTTP/%d.%d %d", &major, &minor, &code) != 3 || major != 1) return broken();
            status_ = code;
            state_ = State::Headers;
            return Event::None;
        }
        // Headers
        if (lineLen_ > 0) {
            const char* l = line_.data();
            if (startsWithNoCase(l, "content-length:")) {
                unsigned long v = 0;
                if (sscanf(value(l + 15), "%lu", &v) != 1) return broken();
                contentLength_ = v;
                haveLength_ = true;
            } else if (startsWithNoCase(l, "transfer-encoding:")) {
                chunked_ = true;  // only chunked exists in practice; not supported here
            } else if (startsWithNoCase(l, "connection:")) {
                close_ = startsWithNoCase(value(l + 11), "close");
            }
            return Event::None;
        }
        // End of headers.
        if (chunked_ || !haveLength_) {
            // Without a length the answer can't be told from the next one. A
            // body-less error ("Connection: close", no length) still reports its status.
            if (status_ != 200 && close_ && !chunked_) {
                state_ = State::StatusLine;
                return Event::Status;
            }
            return broken();
        }
        if (contentLength_ > (status_ == 200 ? kMaxAnswer : 65536)) return broken();
        keep_ = status_ == 200;
        if (contentLength_ == 0) return finish();
        state_ = State::Body;
        return Event::None;
    }

    State state_ = State::StatusLine;
    std::array<char, 256> line_{};
    size_t lineLen_ = 0;
    int status_ = 0;
    size_t contentLength_ = 0;
    bool haveLength_ = false;
    bool chunked_ = false;
    bool close_ = false;
    bool keep_ = false;  // store the body (200) or just skip it
    size_t got_ = 0;
    std::array<uint8_t, kMaxAnswer> body_{};
};

}  // namespace sinkhole::doh
