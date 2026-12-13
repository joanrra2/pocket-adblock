// Host unit tests for the platform-independent parts (hash table, DNS packet
// handling). No ESP-IDF needed, run from the repo root:
//   g++ -std=c++20 -Icomponents/blocklist/include -Icomponents/dns/include -Icomponents/notify/include
//       -Icomponents/web/include -Icomponents/core/include -Icomponents/stats/include -Icomponents/wol/include
//       test/host/test_logic.cpp -o test_logic
//   ./test_logic [LIST.bin DOMAINS.txt]
// With a list built by tools/build_blocklist.py and its source domains, it also
// checks that every domain is blocked (directly or through a listed parent) and
// that random names are not.
#include <array>
#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string>
#include <string_view>
#include <vector>

#include "sinkhole/backup_reader.hpp"
#include "sinkhole/bypass_guard.hpp"
#include "sinkhole/dns_packet.hpp"
#include "sinkhole/doh.hpp"
#include "sinkhole/hash_table.hpp"
#include "sinkhole/mac_set.hpp"
#include "sinkhole/inet_stats.hpp"
#include "sinkhole/notify_parse.hpp"
#include "sinkhole/safe_search.hpp"
#include "sinkhole/schedule_rule.hpp"
#include "sinkhole/services.hpp"
#include "sinkhole/top_n.hpp"
#include "sinkhole/wake_time.hpp"
#include "sinkhole/tx_power.hpp"

using namespace sinkhole;

static int failures = 0;
#define CHECK(c)                                                       \
    do {                                                               \
        if (!(c)) {                                                    \
            std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #c);   \
            failures++;                                                \
        }                                                              \
    } while (0)

static uint64_t h(const char* s) { return fnv1a40(s, std::strlen(s)); }

static void testHashTable()
{
    // Same values as tools/build_blocklist.py's fnv() for these strings.
    CHECK(h("") == (0xcbf29ce484222325ULL & kHashMask));

    std::vector v = {h("doubleclick.net"), h("ads.example.com"), h("tracker.io")};
    std::ranges::sort(v);
    std::vector<uint8_t> blob;
    for (uint64_t x : v)
        for (int k = 0; k < kHashBytes; k++) blob.push_back(static_cast<uint8_t>(x >> (8 * k)));

    HashTable t(blob.data(), static_cast<uint32_t>(v.size()));
    CHECK(t.isValid());
    CHECK(t.contains(h("doubleclick.net")));
    CHECK(t.contains(h("tracker.io")));
    CHECK(!t.contains(h("github.com")));

    std::vector<std::string> seen;
    const char* d = "a.b.ads.example.com";
    forEachSuffix(d, std::strlen(d), [&seen](const char* s, size_t n) {
        seen.emplace_back(s, n);
        return false;
    });
    CHECK(seen.size() == 4);
    CHECK(seen.back() == "example.com");  // never the bare TLD

    // More suffixes than fit: the registrable domain must still be checked.
    std::string deep;
    for (int i = 0; i < 20; i++) {
        deep += 'l';
        deep += std::to_string(i);
        deep += '.';
    }
    deep += "tracker.com";
    std::array<uint64_t, kMaxSuffixes> hs{};
    CHECK(suffixHashes(deep.c_str(), deep.size(), hs) == kMaxSuffixes);
    bool sawTracker = false;
    for (uint64_t x : hs) sawTracker = sawTracker || x == h("tracker.com");
    CHECK(sawTracker);
    CHECK(suffixHashes(d, std::strlen(d), hs) == 4);
}

// Same layout as tools/build_blocklist.py payload_v2().
static std::vector<uint8_t> buildV2(const std::vector<uint64_t>& sorted)
{
    std::vector<std::vector<uint32_t>> buckets(kV2Buckets);
    for (uint64_t h : sorted) buckets[h >> 24].push_back(static_cast<uint32_t>(h) & 0xFFFFFF);
    std::vector<uint8_t> out(kV2IndexBytes);
    uint32_t total = 0;
    for (size_t b = 0; b < kV2Buckets; b++) {
        if (b % 256 == 0)
            for (int k = 0; k < 4; k++) out[(b / 256) * 4 + k] = static_cast<uint8_t>(total >> (8 * k));
        out[kV2CoarseBytes + b] = static_cast<uint8_t>(buckets[b].size());
        total += static_cast<uint32_t>(buckets[b].size());
    }
    for (const auto& b : buckets)
        for (uint32_t s : b) {
            out.push_back(static_cast<uint8_t>(s));
            out.push_back(static_cast<uint8_t>(s >> 8));
            out.push_back(static_cast<uint8_t>(s >> 16));
        }
    return out;
}

static void testCompactFormat()
{
    // 300k pseudo-random 40-bit hashes, sorted and unique.
    uint64_t x = 0x9E3779B97F4A7C15ULL;
    std::vector<uint64_t> v;
    for (int i = 0; i < 300000; i++) {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        v.push_back(x & kHashMask);
    }
    std::ranges::sort(v);
    v.erase(std::ranges::unique(v).begin(), v.end());
    const auto n = static_cast<uint32_t>(v.size());

    std::vector<uint8_t> v1;
    for (uint64_t h : v)
        for (int k = 0; k < kHashBytes; k++) v1.push_back(static_cast<uint8_t>(h >> (8 * k)));
    std::vector<uint8_t> v2 = buildV2(v);
    CHECK(v2.size() == payloadSize(kBlocklistV2, n));
    CHECK(v2.size() < v1.size());

    HashTable a(v1.data(), n, kBlocklistV1);
    HashTable b(v2.data(), n, kBlocklistV2);
    CHECK(a.isValid());
    CHECK(b.isValid());
    int mismatches = 0;
    int misses = 0;
    for (size_t i = 0; i < v.size(); i += 7)
        if (!b.contains(v[i])) misses++;
    for (int i = 0; i < 200000; i++) {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        const uint64_t probe = x & kHashMask;
        if (a.contains(probe) != b.contains(probe)) mismatches++;
    }
    CHECK(misses == 0);
    CHECK(mismatches == 0);

    // Corruptions are caught before activation.
    std::vector<uint8_t> bad = v2;
    bad[kV2CoarseBytes + 1234] ^= 1;  // a bucket count
    CHECK(!HashTable(bad.data(), n, kBlocklistV2).isValid());
    // Suffix order: swap the first two (whole, 3-byte) suffixes of a bucket
    // holding at least two; they are distinct and sorted, so this must fail.
    bad = v2;
    size_t first = 0;
    size_t bucket = 0;
    while (bucket < kV2Buckets && v2[kV2CoarseBytes + bucket] < 2) first += v2[kV2CoarseBytes + bucket++];
    CHECK(bucket < kV2Buckets);
    uint8_t* s0 = bad.data() + kV2IndexBytes + first * 3;
    std::swap_ranges(s0, s0 + 3, s0 + 3);
    CHECK(!HashTable(bad.data(), n, kBlocklistV2).isValid());

    CHECK(capacityFor(kBlocklistV1, 0xD0000) == 170380);
    CHECK(capacityFor(kBlocklistV2, 0xD0000) == 261781);

    // Bloom filter over the same table: never a false negative, ~1% false
    // positives at 10 bits per entry, and forEach() yields every hash.
    std::vector<uint8_t> bits(n * 10 / 8 + 1);
    BloomBits bloom;
    bloom.attach(bits.data(), bits.size(), 7);
    size_t seen = 0;
    b.forEach([&bloom, &seen](uint64_t h) { bloom.add(h); seen++; });
    CHECK(seen == n);
    int falseNeg = 0;
    int falsePos = 0;
    int probes = 0;
    for (uint64_t h : v)
        if (!bloom.mayContain(h)) falseNeg++;
    for (int i = 0; i < 200000; i++) {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        const uint64_t probe = x & kHashMask;
        if (std::ranges::binary_search(v, probe)) continue;
        probes++;
        if (bloom.mayContain(probe)) falsePos++;
    }
    CHECK(falseNeg == 0);
    CHECK(falsePos * 100 < probes * 2);  // < 2%
    std::printf("bloom: %d false positives in %d probes (%.2f%%)\n", falsePos, probes, 100.0 * falsePos / probes);
}

// ---- v4 (binary fuse filter): same construction as payload_v4() in tools/build_blocklist.py
static uint64_t fuseMix(uint64_t h)
{
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    h *= 0xc4ceb9fe1a85ec53ULL;
    return h ^ (h >> 33);
}

static uint32_t mulHi32(uint64_t h, uint32_t m)  // (h * m) >> 64, portable
{
    const uint64_t lo = (h & 0xFFFFFFFFu) * m;
    const uint64_t hi = (h >> 32) * m;
    return static_cast<uint32_t>((hi + (lo >> 32)) >> 32);
}

static void fuseSlots(uint64_t h, uint32_t segLen, uint32_t scl, uint32_t out[3])
{
    const uint32_t h0 = mulHi32(h, scl);
    out[0] = h0;
    out[1] = (h0 + segLen) ^ (static_cast<uint32_t>(h >> 18) & (segLen - 1));
    out[2] = (h0 + 2 * segLen) ^ (static_cast<uint32_t>(h) & (segLen - 1));
}

static std::vector<uint8_t> buildV4(const std::vector<uint64_t>& keys, uint64_t seed)
{
    const auto n = static_cast<uint32_t>(keys.size());
    const uint8_t f = v4FingerprintBits(n);
    const double dn = n < 2 ? 2.0 : n;
    const uint32_t segLen =
        std::min(1u << 18, 1u << static_cast<int>(std::floor(std::log(dn) / std::log(3.33) + 2.25)));
    const double factor = std::max(1.125, 0.875 + 0.25 * std::log(1e6) / std::log(dn));
    const auto cap = static_cast<uint64_t>(std::llround(n * factor));
    const uint64_t segs = (cap + segLen - 1) / segLen;
    const uint32_t segCount = segs <= 2 ? 1 : static_cast<uint32_t>(segs - 2);
    const uint32_t scl = segCount * segLen;
    const uint32_t len = (segCount + 2) * segLen;

    std::vector<uint32_t> count(len);
    std::vector<uint64_t> xorh(len);
    std::vector<uint64_t> hs;
    for (uint64_t k : keys) hs.push_back(fuseMix(k + seed));
    uint32_t sl[3];
    for (uint64_t h : hs) {
        fuseSlots(h, segLen, scl, sl);
        for (uint32_t i : sl) count[i]++, xorh[i] ^= h;
    }
    std::vector<uint32_t> queue;
    for (uint32_t i = 0; i < len; i++)
        if (count[i] == 1) queue.push_back(i);
    std::vector<std::pair<uint64_t, uint32_t>> stack;
    while (!queue.empty()) {
        const uint32_t i = queue.back();
        queue.pop_back();
        if (count[i] != 1) continue;
        const uint64_t h = xorh[i];
        stack.emplace_back(h, i);
        fuseSlots(h, segLen, scl, sl);
        for (uint32_t j : sl) {
            count[j]--;
            xorh[j] ^= h;
            if (count[j] == 1) queue.push_back(j);
        }
    }
    if (stack.size() != n) return {};  // the caller retries with another seed
    std::vector<uint32_t> fps(len);
    const uint32_t fmask = (1u << f) - 1;
    for (auto it = stack.rbegin(); it != stack.rend(); ++it) {
        fuseSlots(it->first, segLen, scl, sl);
        fps[it->second] =
            (static_cast<uint32_t>(it->first ^ (it->first >> 32)) & fmask) ^ fps[sl[0]] ^ fps[sl[1]] ^ fps[sl[2]];
    }
    std::vector<uint8_t> out(kV4HeadBytes);
    for (int k = 0; k < 8; k++) out[k] = static_cast<uint8_t>(seed >> (8 * k));
    for (int k = 0; k < 4; k++) {
        out[8 + k] = static_cast<uint8_t>(segLen >> (8 * k));
        out[12 + k] = static_cast<uint8_t>(scl >> (8 * k));
        out[16 + k] = static_cast<uint8_t>(len >> (8 * k));
    }
    out[20] = f;
    uint64_t acc = 0;
    int nacc = 0;
    for (uint32_t v : fps) {
        acc |= static_cast<uint64_t>(v) << nacc;
        for (nacc += f; nacc >= 8; nacc -= 8, acc >>= 8) out.push_back(static_cast<uint8_t>(acc));
    }
    if (nacc) out.push_back(static_cast<uint8_t>(acc));
    out.resize(out.size() + kV4Pad);
    return out;
}

static void testFuseFormat()
{
    uint64_t x = 0x2545F4914F6CDD1DULL;
    auto next = [&] {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        return x & kHashMask;
    };
    for (uint32_t n : {1u, 2u, 1000u, 150000u, 300000u}) {
        std::vector<uint64_t> v;
        while (v.size() < n) {
            v.push_back(next());
            if (v.size() == n) {
                std::ranges::sort(v);
                v.erase(std::ranges::unique(v).begin(), v.end());
            }
        }
        std::vector<uint8_t> p;
        for (uint64_t seed = 1; p.empty() && seed < 50; seed++) p = buildV4(v, seed * 0x9E3779B97F4A7C15ULL);
        CHECK(!p.empty());
        if (p.empty()) continue;
        CHECK(p.size() == v4PayloadBytes(n));
        HashTable t(p.data(), n, kBlocklistV4, p.size());
        CHECK(t.isValid());
        CHECK(!t.canList());
        size_t listed = 0;
        t.forEach([&listed](uint64_t) { listed++; });
        CHECK(listed == 0);
        int misses = 0;
        int falsePos = 0;
        for (uint64_t k : v)
            if (!t.contains(k)) misses++;
        const int probes = 400000;
        for (int i = 0; i < probes; i++)
            if (t.contains(next())) falsePos++;
        CHECK(misses == 0);
        // f = ceil(40 - log2 n) keeps false matches at or below n / 2^40 per lookup.
        const double expected = probes * std::ldexp(1.0, -v4FingerprintBits(n));
        CHECK(falsePos <= 3 + 4 * expected);
        if (n == 300000)
            std::printf("fuse: %u domains, %u-bit fingerprints, %.2f bits/domain, %d false matches in %d probes\n", n,
                        v4FingerprintBits(n), 8.0 * p.size() / n, falsePos, probes);

        // Structure errors are caught (the content itself is covered by the SHA-256).
        std::vector<uint8_t> bad = p;
        bad[20] = 25;  // fingerprint width
        CHECK(!HashTable(bad.data(), n, kBlocklistV4, bad.size()).isValid());
        bad = p;
        bad[8] ^= 1;  // segment length no longer a power of two
        CHECK(!HashTable(bad.data(), n, kBlocklistV4, bad.size()).isValid());
        CHECK(!HashTable(p.data(), n, kBlocklistV4, p.size() - 1).isValid());  // truncated
        CHECK(!HashTable(p.data(), 0, kBlocklistV4, p.size()).isValid());
    }

    // Slot capacity: the reported count fits, and 2% more does not.
    for (size_t slot : {size_t{0xB0000}, size_t{0x270000}, size_t{0x670000}}) {
        const uint32_t cap = capacityFor(kBlocklistV4, slot);
        CHECK(64 + v4PayloadBytes(cap) + kSignatureBytes <= slot);
        CHECK(64 + v4PayloadBytes(cap + cap / 50) + kSignatureBytes > slot);
        std::printf("v4 capacity: slot 0x%zX holds %u domains (v2: %u)\n", slot, cap,
                    capacityFor(kBlocklistV2, slot));
    }

    // Header: v4 carries its payload size in reserved[4..7].
    BlocklistHeader hd{};
    std::memcpy(hd.magic, kBlocklistMagic, 4);
    hd.version = kBlocklistV4;
    hd.hashBytes = kHashBytes;
    hd.headerSize = sizeof(BlocklistHeader);
    hd.count = 5;
    hd.reserved[4] = 0x34;
    hd.reserved[5] = 0x12;
    CHECK(headerLooksValid(hd));
    CHECK(payloadSize(hd) == 0x1234);
    hd.version = 3;
    CHECK(!headerLooksValid(hd));
    // A count no board could hold is refused before any size is worked out
    // from it (0x33333334 * 5 wraps a 32-bit size_t to 4 bytes).
    hd.version = kBlocklistV1;
    hd.count = 0x33333334u;
    CHECK(!headerLooksValid(hd));
    hd.count = kMaxListDomains;
    CHECK(headerLooksValid(hd));

    // v2: bucket counts that add up to more than the header's count are
    // refused without walking past the payload.
    {
        std::vector<uint8_t> p(kV2IndexBytes + 3, 0);
        p[kV2CoarseBytes] = 200;  // bucket 0 claims 200 entries, the list has 1
        CHECK(!HashTable(p.data(), 1, kBlocklistV2, p.size()).isValid());
    }
}

// A list made by tools/build_blocklist.py (any format) against its source domains.
static void testBuiltList(const char* listPath, const char* domainsPath)
{
    std::ifstream lf(listPath, std::ios::binary);
    std::ifstream df(domainsPath);
    CHECK(lf.good() && df.good());
    const std::vector<uint8_t> file((std::istreambuf_iterator<char>(lf)), std::istreambuf_iterator<char>());
    CHECK(file.size() > sizeof(BlocklistHeader));
    if (file.size() <= sizeof(BlocklistHeader)) return;
    BlocklistHeader hd;
    std::memcpy(&hd, file.data(), sizeof(hd));
    CHECK(headerLooksValid(hd));
    const size_t bytes = payloadSize(hd);
    CHECK(sizeof(hd) + bytes + (isSigned(hd) ? kSignatureBytes : 0) == file.size());
    if (sizeof(hd) + bytes > file.size()) return;
    HashTable t(file.data() + sizeof(hd), hd.count, hd.version, bytes);
    CHECK(t.isValid());
    std::string line;
    size_t domains = 0;
    size_t missed = 0;
    while (std::getline(df, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        domains++;
        bool hit = false;
        forEachSuffix(line.c_str(), line.size(), [&hit, &t](const char* s, size_t n) {
            hit = t.contains(fnv1a40(s, n));
            return hit;
        });
        if (hit) continue;
        if (missed < 5) std::printf("not blocked: %s\n", line.c_str());
        missed++;
    }
    size_t falsePos = 0;
    for (int i = 0; i < 100000; i++) {
        const std::string name = "unlisted-" + std::to_string(i) + ".example-test.invalid";
        if (t.contains(fnv1a40(name.data(), name.size()))) falsePos++;
    }
    CHECK(domains > 0);
    CHECK(missed == 0);
    CHECK(falsePos <= 2);
    std::printf("%s: format v%u, %u entries, %zu source domains all blocked, %zu false matches in 100000\n", listPath,
                hd.version, hd.count, domains, falsePos);
}

static std::vector<uint8_t> makeQuery(const char* name, uint16_t qtype, bool edns)
{
    std::vector<uint8_t> p = {0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, static_cast<uint8_t>(edns)};
    const char* s = name;
    while (*s) {
        const char* dot = std::strchr(s, '.');
        size_t n = dot ? static_cast<size_t>(dot - s) : std::strlen(s);
        p.push_back(static_cast<uint8_t>(n));
        p.insert(p.end(), s, s + n);
        s += n + (dot ? 1 : 0);
    }
    p.push_back(0);
    p.push_back(static_cast<uint8_t>(qtype >> 8));
    p.push_back(static_cast<uint8_t>(qtype));
    p.push_back(0);
    p.push_back(1);
    if (edns) {  // OPT record
        const uint8_t opt[] = {0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0};
        p.insert(p.end(), opt, opt + sizeof(opt));
    }
    return p;
}

static void testDnsPacket()
{
    auto q = makeQuery("WWW.Ads.Example.com", dns::kTypeA, true);
    dns::Question qq;
    CHECK(dns::parseQuery(q.data(), q.size(), qq));
    CHECK(std::strcmp(qq.name, "ads.example.com") == 0);
    CHECK(qq.qtype == dns::kTypeA);
    CHECK(dns::questionEnd(q.data(), q.size()) == qq.end);

    uint8_t buf[512];
    std::memcpy(buf, q.data(), q.size());
    size_t n = dns::buildBlocked(buf, sizeof(buf), qq);
    CHECK(n == qq.end + 16);
    CHECK(buf[0] == 0x12 && buf[1] == 0x34);        // txid kept
    CHECK(buf[2] & 0x80);                           // response
    CHECK(dns::rd16(buf + 6) == 1);                 // one answer
    CHECK(dns::rd16(buf + 10) == 0);                // OPT dropped
    int records = 0;
    CHECK(dns::forEachRecord(buf, n, qq.end, [&](uint8_t* ttl, uint16_t type) {
        records++;
        CHECK(type == dns::kTypeA);
        CHECK(dns::rd32(ttl) == dns::kBlockedTtl);
    }));
    CHECK(records == 1);

    auto aaaa = makeQuery("ads.example.com", dns::kTypeAAAA, false);
    std::memcpy(buf, aaaa.data(), aaaa.size());
    dns::parseQuery(buf, aaaa.size(), qq);
    CHECK(dns::buildBlocked(buf, sizeof(buf), qq) == qq.end + 28);

    auto mx = makeQuery("ads.example.com", 15, false);
    std::memcpy(buf, mx.data(), mx.size());
    dns::parseQuery(buf, mx.size(), qq);
    CHECK(dns::buildBlocked(buf, sizeof(buf), qq) == qq.end);  // NODATA
    CHECK(dns::rd16(buf + 6) == 0);

    // Responses and garbage are rejected as queries.
    buf[2] |= 0x80;
    CHECK(!dns::parseQuery(buf, mx.size(), qq));
    const uint8_t junk[] = {1, 2, 3};
    CHECK(!dns::parseQuery(junk, sizeof(junk), qq));

    // Case-insensitive question key (0x20 randomisation must still match).
    auto a1 = makeQuery("example.com", 1, false);
    auto a2 = makeQuery("ExAmPlE.CoM", 1, false);
    CHECK(dns::questionKey(a1.data(), a1.size()) == dns::questionKey(a2.data(), a2.size()));
}

static void testBypassGuard()
{
    using guard::Hit;
    auto chk = [](const char* n, uint8_t f) { return guard::check(n, std::strlen(n), f); };
    const uint8_t all = guard::kCanary | guard::kEncryptedDns;
    CHECK(chk("use-application-dns.net", guard::kCanary) == Hit::Canary);
    CHECK(chk("mask.icloud.com", all) == Hit::Canary);
    CHECK(chk("mask-h2.icloud.com", all) == Hit::Canary);
    CHECK(chk("icloud.com", all) == Hit::None);               // parent is not a canary
    CHECK(chk("notmask.icloud.com", all) == Hit::None);       // label boundary
    CHECK(chk("dns.google", guard::kCanary) == Hit::None);    // list off
    CHECK(chk("dns.google", all) == Hit::EncryptedDns);
    CHECK(chk("mozilla.cloudflare-dns.com", all) == Hit::EncryptedDns);  // subdomain
    CHECK(chk("xcloudflare-dns.com", all) == Hit::None);
    CHECK(chk("google.com", all) == Hit::None);
    CHECK(chk("use-application-dns.net", 0) == Hit::None);

    auto q = makeQuery("use-application-dns.net", dns::kTypeA, true);
    dns::Question qq;
    CHECK(dns::parseQuery(q.data(), q.size(), qq));
    const size_t n = dns::buildNxdomain(q.data(), qq);
    CHECK(n == qq.end);
    CHECK((q[3] & 0x0F) == 3);                           // NXDOMAIN
    CHECK(q[2] & 0x80);                                  // response
    CHECK(dns::rd16(q.data() + 6) == 0 && dns::rd16(q.data() + 10) == 0);  // no answers, OPT dropped
}

static void testCnameTargets()
{
    // Response: metrics.shop.com CNAME shop.eulerian.net (compressed against
    // the question: "shop" + pointer to "eulerian.net" in a second CNAME), A.
    auto p = makeQuery("metrics.shop.com", dns::kTypeA, false);
    const size_t qend = p.size();
    p[2] |= 0x80;
    p[7] = 3;  // ANCOUNT
    auto rr = [&](uint16_t type, const std::vector<uint8_t>& rdata) {
        const uint8_t h[] = {0xC0, 0x0C, static_cast<uint8_t>(type >> 8), static_cast<uint8_t>(type), 0, 1,
                             0, 0, 0, 60, 0, static_cast<uint8_t>(rdata.size())};
        p.insert(p.end(), h, h + sizeof(h));
        p.insert(p.end(), rdata.begin(), rdata.end());
    };
    const size_t firstRdata = p.size() + 12;
    rr(dns::kTypeCname, {8, 'e', 'u', 'l', 'e', 'r', 'i', 'a', 'n', 3, 'n', 'e', 't', 0});
    rr(dns::kTypeCname, {4, 'S', 'H', 'O', 'P', 0xC0, static_cast<uint8_t>(firstRdata)});  // -> eulerian.net
    rr(dns::kTypeA, {1, 2, 3, 4});

    std::vector<std::string> seen;
    bool hit = dns::anyCnameTarget(p.data(), p.size(), qend, [&seen](const char* n, size_t l) {
        seen.emplace_back(n, l);
        return std::string(n, l) == "shop.eulerian.net";
    });
    CHECK(hit);
    CHECK(seen.size() == 2 && seen[0] == "eulerian.net" && seen[1] == "shop.eulerian.net");
    CHECK(!dns::anyCnameTarget(p.data(), p.size(), qend, [](const char*, size_t) { return false; }));

    char name[254];
    CHECK(dns::readName(p.data(), p.size(), dns::kHeaderLen, name, sizeof(name)));
    CHECK(std::string(name) == "metrics.shop.com");
    // A pointer loop and a truncated packet are rejected, not followed forever.
    std::vector<uint8_t> loop = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xC0, 12};
    CHECK(!dns::readName(loop.data(), loop.size(), 12, name, sizeof(name)));
    CHECK(!dns::anyCnameTarget(p.data(), firstRdata + 3, qend, [](const char*, size_t) { return true; }));
}

static void testSafeSearch()
{
    auto chk = [](const char* n, uint8_t f) { return safe::check(n, std::strlen(n), f); };
    const uint8_t gb = safe::kGoogle | safe::kBing;
    CHECK(chk("google.com", gb) == safe::Google);
    CHECK(chk("google.es", gb) == safe::Google);
    CHECK(chk("google.co.uk", gb) == safe::Google);
    CHECK(chk("google.com.br", gb) == safe::Google);
    CHECK(chk("mail.google.com", gb) == safe::None);    // other Google services pass
    CHECK(chk("google.blog", gb) == safe::None);        // not a country domain
    CHECK(chk("google.com.evil.io", gb) == safe::None);
    CHECK(chk("google.com", safe::kBing) == safe::None);  // flag off
    CHECK(chk("bing.com", gb) == safe::Bing);
    CHECK(chk("youtube.com", gb) == safe::None);
    CHECK(chk("youtube.com", safe::kYoutubeModerate) == safe::YoutubeModerate);
    CHECK(chk("m.youtube.com", safe::kYoutubeStrict) == safe::YoutubeStrict);
    CHECK(chk("youtubei.googleapis.com", safe::kYoutubeStrict) == safe::YoutubeStrict);
    CHECK(chk("i.ytimg.com", safe::kYoutubeStrict) == safe::None);
    CHECK(safe::kDefaultIps[safe::Google] == safe::ip4(216, 239, 38, 120));
}

// ntfy / Telegram answers, as the notifier reads them (notify_parse.hpp).
static void testNotifyParse()
{
    using namespace sinkhole::notify;
    // ntfy: one object per line; ids and messages, escapes decoded.
    std::string ntfy = R"({"id":"KWjLikMx0VpA","time":1795045386,"event":"message","topic":"t-cmd","message":"wake office-pc"}
{"id":"b2","time":1795045387,"event":"message","topic":"t-cmd","message":"say \"hi\"\nnow"}
{"id":"b3","time":1795045388,"event":"keepalive","topic":"t-cmd"}
)";
    std::vector<std::string> ids;
    std::vector<std::string> events;
    std::vector<std::string> texts;
    ntfyLines(ntfy.data(), [&ids, &events, &texts](const char* id, const char* ev, const char* text) {
        ids.emplace_back(id);
        events.emplace_back(ev);
        texts.emplace_back(text);
    });
    CHECK(ids.size() == 3);
    CHECK(ids[0] == "KWjLikMx0VpA" && texts[0] == "wake office-pc");
    CHECK(texts[1] == "say \"hi\"\nnow");
    CHECK(events[2] == "keepalive" && texts[2].empty());

    // Telegram getUpdates: a private chat, then a group; "from" ids must not be
    // taken for the chat id; \u escapes outside ASCII become '?'.
    const char* tg =
        R"({"ok":true,"result":[)"
        R"({"update_id":512345001,"message":{"message_id":5,"from":{"id":777,"is_bot":false,"first_name":"Ana"},)"
        R"("chat":{"id":111222333,"first_name":"Ana","type":"private"},"date":1700000000,"text":"/wake@pocket_bot office-pc",)"
        R"("entities":[{"offset":0,"length":16,"type":"bot_command"}]}},)"
        R"({"update_id":512345002,"message":{"message_id":6,"from":{"id":888,"is_bot":false,"first_name":"Bo"},)"
        R"("chat":{"id":-1001234567890,"title":"Home","type":"supergroup"},"date":1700000001,"text":"caf\u00e9 \u0041"}},)"
        R"({"update_id":512345003,"edited_message":{"message_id":6,"chat":{"id":5,"type":"private"},"date":1}})"
        R"(]})";
    std::vector<int64_t> chats;
    std::vector<std::string> said;
    const int64_t last = telegramUpdates(tg, [&chats, &said](int64_t, int64_t chat, const char* text) {
        chats.push_back(chat);
        said.emplace_back(text);
    });
    CHECK(last == 512345003);
    CHECK(chats.size() == 2);
    CHECK(chats[0] == 111222333 && said[0] == "/wake@pocket_bot office-pc");
    CHECK(chats[1] == -1001234567890LL && said[1] == "caf? A");
    int64_t chat = 0;
    std::array<char, 32> name{};
    CHECK(telegramLastChat(tg, chat, name.data(), name.size()) && chat == 5 && name[0] == '\0');
    const char* one = R"({"ok":true,"result":[{"update_id":1,"message":{"chat":{"id":42,"first_name":"Joan","type":"private"},"text":"/start"}}]})";
    CHECK(telegramLastChat(one, chat, name.data(), name.size()) && chat == 42 && std::string(name.data()) == "Joan");
    CHECK(telegramUpdates(R"({"ok":true,"result":[]})", [](int64_t, int64_t, const char*) {}) == 0);
}

// Feeds a restore file in pieces of `step` bytes; returns finish().
static const char* readBackup(BackupReader& r, std::string_view file, size_t step)
{
    for (size_t i = 0; i < file.size(); i += step) r.feed(file.data() + i, std::min(step, file.size() - i));
    return r.finish();
}

static void testBackupReader()
{
    std::array<uint8_t, 256> buf{};
    // CRLF line ends, a comment with '=', unknown keys, no line end at the end.
    const std::string good = "# Pocket AdBlock backup = test\r\nformat=1\r\nfirmware=0.6.0\r\nsettings=aGVsbG8=\r\n"
                             "edition=pro\r\nbanned = AAECAw==";
    for (size_t step : {size_t{1}, size_t{3}, size_t{7}, good.size()}) {
        BackupReader r(buf.data(), buf.size());
        CHECK(readBackup(r, good, step) == nullptr);
        CHECK(r.count() == 2);
        if (r.count() != 2) continue;
        CHECK(std::string(r.item(0).key) == "settings" && r.item(0).len == 5);
        CHECK(std::memcmp(r.item(0).data, "hello", 5) == 0);
        CHECK(std::string(r.item(1).key) == "banned" && r.item(1).len == 4);
        CHECK(r.item(1).data[0] == 0 && r.item(1).data[3] == 3);
    }
    // The decoded data always fits the buffer decodedCap() gives.
    CHECK(BackupReader::decodedCap(good.size()) >= 9);

    auto why = [&buf](const std::string& file) {
        BackupReader r(buf.data(), buf.size());
        const char* w = readBackup(r, file, 5);
        return std::string(w ? w : "");
    };
    const std::string damaged = "a section of the file is damaged";
    CHECK(why("settings=aGVsbG8=\n") == "not a Pocket AdBlock backup (format=1 missing)");
    CHECK(why("format=10\nsettings=aGVsbG8=\n") == "not a Pocket AdBlock backup (format=1 missing)");
    CHECK(why("format=1\n# only a comment\n") == "the file contains nothing to restore");
    CHECK(why("format=1\nbanned=AAECAw==\nbanned=AAECAw==\n") == "a section appears twice");
    CHECK(why("format=1\nsettings=aGVsbG8\n") == damaged);       // length not a multiple of 4
    CHECK(why("format=1\nsettings=aGV*bG8=\n") == damaged);      // not base64
    CHECK(why("format=1\nsettings=aGVsbG8=QQ==\n") == damaged);  // data after the padding
    CHECK(why("format=1\nsettings=a===\n") == damaged);          // too much padding
    CHECK(why("format=1\nsettings=\n") == damaged);              // empty section

    // A buffer too small for the data is refused, never overrun.
    std::array<uint8_t, 4> small{};
    BackupReader r(small.data(), small.size());
    CHECK(readBackup(r, "format=1\nsettings=aGVsbG8=\n", 4) == damaged);
}

// Wi-Fi transmit power: the settings form, and the level each mode applies.
static void testTxPower()
{
    uint8_t mode = 99;
    int8_t q = 0;
    CHECK(tx::parse("auto", "", &mode, &q) && mode == tx::Auto);
    CHECK(tx::parse("full", nullptr, &mode, &q) && mode == tx::Full);
    CHECK(tx::parse("reduced", "", &mode, &q) && mode == tx::Reduced);
    CHECK(tx::parse("custom", "2", &mode, &q) && mode == tx::Custom && q == 8);
    CHECK(tx::parse("custom", "8.5", &mode, &q) && q == 34);
    CHECK(tx::parse("custom", "13.25", &mode, &q) && q == 53);
    CHECK(tx::parse("custom", "21", &mode, &q) && q == 84);
    // Invalid input changes nothing.
    mode = tx::Full;
    q = 40;
    CHECK(!tx::parse("custom", "1.5", &mode, &q));   // below 2 dBm
    CHECK(!tx::parse("custom", "22", &mode, &q));    // above 21 dBm
    CHECK(!tx::parse("custom", "", &mode, &q));      // custom needs a level
    CHECK(!tx::parse("custom", "8,5", &mode, &q));   // not a number
    CHECK(!tx::parse("custom", "8.5dBm", &mode, &q));
    CHECK(!tx::parse("max", "", &mode, &q));
    CHECK(mode == tx::Full && q == 40);

    // Levels: Full and Reduced never move; Auto falls back to 8.5 dBm, Custom to full.
    CHECK(tx::target(tx::Full, 8, false) == tx::kFullQdbm && tx::target(tx::Full, 8, true) == tx::kFullQdbm);
    CHECK(tx::target(tx::Reduced, 8, true) == tx::kReducedQdbm);
    CHECK(tx::target(tx::Auto, 8, false) == tx::kFullQdbm && tx::target(tx::Auto, 8, true) == tx::kReducedQdbm);
    CHECK(tx::target(tx::Custom, 8, false) == 8 && tx::target(tx::Custom, 8, true) == tx::kFullQdbm);
    // A stored level out of range (old or edited backup) is clamped, never passed on.
    CHECK(tx::target(tx::Custom, 0, false) == tx::kMinQdbm && tx::target(tx::Custom, 120, false) == tx::kMaxQdbm);
    CHECK(tx::target(7, 8, false) == tx::kFullQdbm);  // unknown mode (newer firmware wrote it): full, like Auto
    CHECK(tx::fallsBack(tx::Auto) && tx::fallsBack(tx::Custom) && !tx::fallsBack(tx::Full) && !tx::fallsBack(tx::Reduced));
    CHECK(std::strcmp(tx::name(tx::Custom), "custom") == 0 && std::strcmp(tx::name(9), "auto") == 0);
}

// topN against a stable sort, for every list length around the cut and with
// ties; out is pre-filled with indices out of range, so reading an entry it
// has not written yet (the 0.7.2 crash) shows up as a wrong answer.
static void testTopN()
{
    uint32_t seed = 12345;
    auto rnd = [&seed](uint32_t mod) {
        seed = seed * 1103515245u + 12345u;
        return (seed >> 16) % mod;
    };
    for (size_t max : {0u, 1u, 5u}) {
        for (size_t n = 0; n <= 12; n++) {
            for (int round = 0; round < 200; round++) {
                std::vector<uint32_t> v(n);
                for (auto& x : v) x = rnd(round % 2 ? 4 : 1000);  // odd rounds: many ties
                std::array<size_t, 5> out;
                out.fill(1000000);
                const size_t k = topN(n, [&v](size_t i) { return v.at(i); }, out.data(), max);
                std::vector<size_t> want(n);
                for (size_t i = 0; i < n; i++) want[i] = i;
                std::stable_sort(want.begin(), want.end(), [&v](size_t a, size_t b) { return v[a] > v[b]; });
                want.resize(std::min(n, max));
                CHECK(k == want.size());
                CHECK(std::equal(want.begin(), want.end(), out.begin()));
            }
        }
    }
}

// Device schedules: same-day spans, spans past midnight (they belong to the
// day they start on), whole days, and what counts as a valid rule.
static void testSchedules()
{
    constexpr int kMon = 0, kTue = 1, kFri = 4, kSat = 5, kSun = 6;
    const auto at = [](int h, int m) { return h * 60 + m; };
    ScheduleRule school{};  // weekdays 09:00-14:00
    school.days = 0x1f;
    school.from = at(9, 0);
    school.to = at(14, 0);
    CHECK(sched::active(school, kMon, at(9, 0)));
    CHECK(sched::active(school, kFri, at(13, 59)));
    CHECK(!sched::active(school, kFri, at(14, 0)));  // the end minute is free again
    CHECK(!sched::active(school, kMon, at(8, 59)));
    CHECK(!sched::active(school, kSat, at(10, 0)));

    ScheduleRule night{};  // Sunday to Thursday nights, 22:00-07:00
    night.days = 0x4f;     // Mon..Thu + Sun
    night.from = at(22, 0);
    night.to = at(7, 0);
    CHECK(sched::active(night, kSun, at(23, 30)));
    CHECK(sched::active(night, kMon, at(6, 59)));   // Sunday night's span
    CHECK(!sched::active(night, kMon, at(7, 0)));
    CHECK(sched::active(night, kTue, at(0, 0)));    // Monday night's span
    CHECK(!sched::active(night, kFri, at(23, 0)));  // Friday night is free
    CHECK(sched::active(night, kFri, at(6, 0)));    // Thursday night still runs
    CHECK(!sched::active(night, kSat, at(6, 0)));
    CHECK(!sched::active(night, kSun, at(6, 0)));   // Saturday night was free

    ScheduleRule allDay{};  // from == to: the whole day
    allDay.days = 1 << kSun;
    allDay.from = allDay.to = at(8, 0);
    CHECK(sched::active(allDay, kSun, 0));
    CHECK(sched::active(allDay, kSun, at(23, 59)));
    CHECK(!sched::active(allDay, kMon, 0));

    CHECK(sched::valid(school) && sched::valid(night) && sched::valid(allDay));
    ScheduleRule bad = school;
    bad.days = 0;
    CHECK(!sched::valid(bad));
    bad = school;
    bad.days = 0x80;
    CHECK(!sched::valid(bad));
    bad = school;
    bad.to = sched::kMinutesPerDay;
    CHECK(!sched::valid(bad));
    CHECK(sched::mondayFirst(0) == kSun && sched::mondayFirst(1) == kMon && sched::mondayFirst(6) == kSat);
}

static void testWakeTimes()
{
    WakeTime w{};
    std::strcpy(w.name, "office-pc");
    w.days = 0x1f;  // weekdays
    w.at = 8 * 60;
    CHECK(waketime::valid(w));
    CHECK(waketime::due(w, 0, 480));               // Monday 08:00
    CHECK(waketime::due(w, 4, 482));               // Friday 08:02: still in the window
    CHECK(!waketime::due(w, 4, 483));              // 08:03: missed
    CHECK(!waketime::due(w, 0, 479));              // 07:59
    CHECK(!waketime::due(w, 5, 480));              // Saturday
    WakeTime late = w;
    late.at = 1439;
    CHECK(waketime::due(late, 0, 1439));
    CHECK(!waketime::due(late, 1, 0));             // never past midnight
    CHECK(waketime::stamp(126, 10, 480) != waketime::stamp(126, 11, 480));  // one per day
    CHECK(waketime::stamp(125, 365, 480) != waketime::stamp(126, 0, 480));
    WakeTime bad = w;
    bad.days = 0;
    CHECK(!waketime::valid(bad));
    bad = w;
    bad.days = 0x80;
    CHECK(!waketime::valid(bad));
    bad = w;
    bad.at = 1440;
    CHECK(!waketime::valid(bad));
    bad = w;
    bad.name[0] = '\0';
    CHECK(!waketime::valid(bad));
    std::memset(bad.name, 'a', sizeof(bad.name));  // no terminator
    CHECK(!waketime::valid(bad));
}

static void testServices()
{
    auto svc = [](const char* n, uint32_t mask) { return services::match(n, std::strlen(n), mask); };
    auto bit = [](const char* id) {
        for (size_t i = 0; i < services::kServices.size(); i++)
            if (std::strcmp(services::kServices[i].id, id) == 0) return 1u << i;
        return 0u;
    };
    const uint32_t tiktok = bit("tiktok");
    const uint32_t youtube = bit("youtube");
    CHECK(tiktok && youtube);
    CHECK(svc("tiktok.com", tiktok) >= 0);
    CHECK(svc("v16m.tiktokcdn.com", tiktok) >= 0);       // subdomain
    CHECK(svc("nottiktok.com", tiktok) < 0);             // not a label boundary
    CHECK(svc("tiktok.com", youtube) < 0);               // other service only
    CHECK(svc("tiktok.com", 0) < 0);
    CHECK(svc("rr3---sn-abc.googlevideo.com", youtube | tiktok) >= 0);
    CHECK(svc("www.google.com", services::kAll) < 0);    // shared Google names stay up
    CHECK(svc("example.com", services::kAll) < 0);
    // Ids unique, every service has a domain, domains lower-case without dots at the ends.
    for (size_t i = 0; i < services::kServices.size(); i++) {
        const auto& s = services::kServices[i];
        CHECK(s.domains[0] != nullptr);
        for (size_t k = i + 1; k < services::kServices.size(); k++) CHECK(std::strcmp(s.id, services::kServices[k].id) != 0);
        for (const char* d : s.domains) {
            if (!d) continue;
            const size_t n = std::strlen(d);
            CHECK(n > 2 && d[0] != '.' && d[n - 1] != '.');
            for (size_t c = 0; c < n; c++) CHECK(!(d[c] >= 'A' && d[c] <= 'Z'));
            CHECK(svc(d, 1u << i) == static_cast<int>(i));
        }
    }
}

static void testMacSet()
{
    MacSet<3> s;
    CHECK(s.sane() && s.learning == 1 && s.count == 0);
    const uint8_t a[6] = {0x02, 0x5a, 0, 0, 0, 1};
    const uint8_t b[6] = {0x02, 0x5a, 0, 0, 0, 2};
    const uint8_t c[6] = {0x02, 0x5a, 0, 0, 0, 3};
    const uint8_t d[6] = {0x02, 0x5a, 0, 0, 0, 4};
    s.add(a);
    s.add(b);
    s.add(c);
    CHECK(s.contains(a) && s.contains(b) && s.contains(c) && !s.contains(d));
    s.add(d);  // full: the oldest (a) makes room
    CHECK(!s.contains(a) && s.contains(d) && s.count == 3 && s.next == 1);
    s.add(a);  // then b
    CHECK(s.contains(a) && !s.contains(b) && s.contains(c) && s.contains(d));
    const uint8_t zero[6] = {};
    const uint8_t bcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    const uint8_t mcast[6] = {0x01, 0x00, 0x5e, 0, 0, 1};
    CHECK(MacSet<3>::deviceMac(a) && !MacSet<3>::deviceMac(zero) && !MacSet<3>::deviceMac(bcast) &&
          !MacSet<3>::deviceMac(mcast));
    MacSet<3> bad = s;
    bad.count = 4;
    CHECK(!bad.sane());
    bad = s;
    bad.next = 3;
    CHECK(!bad.sane());
    bad = s;
    bad.version = 2;
    CHECK(!bad.sane());
    CHECK(sizeof(MacSet<128>) == 8 + 128 * 6);  // the NVS blob size
}

static void testInternetMonitor()
{
    inet::SlotAcc acc;
    acc.add(true, 20);
    acc.add(true, 40);
    acc.add(false, 2000);
    inet::Slot s = acc.peek();
    CHECK(s.avgMs == 30 && s.maxMs == 40 && s.probes == 3 && s.fails == 1);
    s = acc.take();
    CHECK(s.probes == 3 && acc.peek().probes == 0 && acc.peek().avgMs == 0);
    acc.add(true, 100000);  // clamped, not wrapped
    CHECK(acc.peek().maxMs == 0xffff);

    inet::Outages o;
    CHECK(!o.probe(true, 0).ended);
    auto c = o.probe(false, 30);
    CHECK(!c.started && !o.down());
    c = o.probe(false, 60);
    CHECK(!c.started);
    c = o.probe(false, 90);  // third failure in a row: down since the first
    CHECK(c.started && c.since == 30 && o.down());
    CHECK(!o.probe(false, 120).started);  // reported once
    c = o.probe(true, 150);
    CHECK(c.ended && c.since == 30 && c.seconds == 120 && !o.down());
    // Two failures then an answer: not an outage.
    o.probe(false, 200);
    o.probe(false, 230);
    c = o.probe(true, 260);
    CHECK(!c.ended && !c.started);
    // The uplink dropping resets the count.
    o.probe(false, 300);
    o.probe(false, 330);
    o.reset();
    CHECK(!o.probe(false, 360).started);
}

static void testDoh()
{
    std::array<char, 64> host{};
    std::array<char, 64> path{};
    auto url = [&](const char* u) { return doh::parseUrl(u, host.data(), host.size(), path.data(), path.size()); };
    CHECK(url("https://cloudflare-dns.com/dns-query") && std::strcmp(host.data(), "cloudflare-dns.com") == 0 &&
          std::strcmp(path.data(), "/dns-query") == 0);
    CHECK(url("https://dns.nextdns.io/abc123") && std::strcmp(path.data(), "/abc123") == 0);
    CHECK(url("https://dns.google") && std::strcmp(path.data(), "/dns-query") == 0);  // default path
    CHECK(url("https://dns.google/") && std::strcmp(path.data(), "/dns-query") == 0);
    CHECK(!url("http://dns.google/dns-query"));        // TLS only
    CHECK(!url("https://dns.google:8443/dns-query"));  // no ports
    CHECK(!url("https://localhost/dns-query"));        // needs a dot
    CHECK(!url("https:///dns-query"));
    CHECK(!url("https://dns.google/q?name=x"));        // POST only, no query strings
    CHECK(!url("https://dns.google/a b"));
    CHECK(!url("https://bad\r\nhost.com/"));
    CHECK(!doh::isUrl("dns.quad9.net"));

    const uint8_t msg[] = {0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0};
    std::array<uint8_t, 512> req{};
    const size_t n = doh::buildRequest(req.data(), req.size(), "dns.google", "/dns-query", msg, sizeof(msg));
    const std::string r(reinterpret_cast<const char*>(req.data()), n);
    CHECK(r.rfind("POST /dns-query HTTP/1.1\r\nHost: dns.google\r\n", 0) == 0);
    CHECK(r.find("Content-Length: 12\r\n\r\n") != std::string::npos);
    CHECK(std::memcmp(req.data() + n - sizeof(msg), msg, sizeof(msg)) == 0);
    CHECK(doh::buildRequest(req.data(), 40, "dns.google", "/dns-query", msg, sizeof(msg)) == 0);  // doesn't fit

    // Two pipelined answers, delivered 3 bytes at a time.
    static doh::Parser p;
    p.reset();
    std::string stream = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\ncontent-length: 4\r\n\r\nABCD"
                         "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\nEF";
    std::vector<std::string> answers;
    for (size_t at = 0; at < stream.size();) {
        const size_t chunk = std::min<size_t>(3, stream.size() - at);
        size_t off = 0;
        while (off < chunk) {
            size_t used = 0;
            const auto e = p.feed(reinterpret_cast<const uint8_t*>(stream.data()) + at + off, chunk - off, used);
            off += used;
            if (e == doh::Parser::Event::Answer)
                answers.emplace_back(reinterpret_cast<const char*>(p.body()), p.bodyLen());
            CHECK(e != doh::Parser::Event::Broken);
        }
        at += chunk;
    }
    CHECK(answers.size() == 2 && answers[0] == "ABCD" && answers[1] == "EF");

    auto one = [&](const std::string& s, size_t& used) {
        p.reset();
        return p.feed(reinterpret_cast<const uint8_t*>(s.data()), s.size(), used);
    };
    size_t used = 0;
    // Quad9 (HTTP/2 only): a 505 without a length, then the connection closes.
    CHECK(one("HTTP/1.1 505 HTTP Version Not Supported\r\nConnection: Close\r\n\r\n", used) == doh::Parser::Event::Status &&
          p.status() == 505 && p.closeAfter());
    // An error with a body: skipped, the stream stays usable.
    const std::string err = "HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\n\r\nbad";
    CHECK(one(err + "HTTP/1.1 200 OK", used) == doh::Parser::Event::Status && p.status() == 400 && used == err.size());
    CHECK(one("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", used) == doh::Parser::Event::Broken);
    CHECK(one("HTTP/1.1 200 OK\r\nContent-Type: x\r\n\r\n", used) == doh::Parser::Event::Broken);  // no length
    CHECK(one("HTTP/1.1 200 OK\r\nContent-Length: 99999\r\n\r\n", used) == doh::Parser::Event::Broken);
    CHECK(one("\x00\x00\x12\x04\x00", used) == doh::Parser::Event::None);  // HTTP/2 frames: no line yet...
    CHECK(one(std::string("\x00\x00\x12\x04\x00\x00\x00\x00\x00\n", 10), used) == doh::Parser::Event::Broken);  // ...then garbage
    CHECK(one("HTTP/2 200\r\n", used) == doh::Parser::Event::Broken);
    CHECK(one(std::string(300, 'x'), used) == doh::Parser::Event::Broken);  // endless line
}

int main(int argc, char** argv)
{
    if (argc == 3) testBuiltList(argv[1], argv[2]);
    testFuseFormat();
    testCnameTargets();
    testSafeSearch();
    testHashTable();
    testCompactFormat();
    testDnsPacket();
    testDoh();
    testBypassGuard();
    testServices();
    testNotifyParse();
    testBackupReader();
    testMacSet();
    testTxPower();
    testTopN();
    testSchedules();
    testWakeTimes();
    testInternetMonitor();
    std::printf(failures ? "%d FAILED\n" : "all host tests passed\n", failures);
    return failures ? 1 : 0;
}
