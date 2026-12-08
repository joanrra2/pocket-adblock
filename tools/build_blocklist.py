#!/usr/bin/env python3
"""Build a blocklist for pocket-adblock: 40-bit FNV-1a domain hashes with a
64-byte SHBL header (format, count, SHA-256), ready to upload or serve over HTTPS.

Usage:
  build_blocklist.py OUT.bin [SOURCE ...] [--format=v2 | --v1 | --raw] [--sign=KEY.pem]
                     [--keep-subdomains] [--allow-missing]

--sign=KEY.pem appends an ECDSA P-256 signature (key from tools/keys.py
blocklist-key; needs `pip install cryptography`).

SOURCE is a URL or a local file: hosts files, plain domain lists, or AdGuard /
Adblock basic rules (||domain^ blocks, @@||domain^ removes). With no sources a
balanced default is used (StevenBlack base + Hagezi Light, ~110k domains).

Subdomains of a listed name are dropped (they are blocked through the parent);
--keep-subdomains keeps them.

Formats:
  default      SHBL v4 "fuse": a binary fuse filter, ~22-29 bits per domain, 3 flash
               reads per lookup. Firmware 0.5.0 and later.
  --format=v2  SHBL v2 "compact": 3 bytes per domain + 65 KB index. Every firmware.
  --v1         SHBL v1: sorted 5-byte hashes
  --raw        headerless v1, the format of esp32-c3-adblock

Source parsing and hashing are derived from esp32-c3-adblock's
tools/build_blocklist.py, Copyright (c) 2026 zed, MIT License.
See THIRD_PARTY_NOTICES.md.
"""
import hashlib
import math
import os
import re
import struct
import sys
import time
import urllib.request

HASH_BYTES = 5  # 40-bit: must match components/blocklist/include/sinkhole/hash_table.hpp
MASK = (1 << (HASH_BYTES * 8)) - 1
FNV_OFFSET = 0xcbf29ce484222325
FNV_PRIME = 0x100000001b3
U64 = (1 << 64) - 1

DEFAULT_SOURCES = [
    'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts',
    'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt',
]

ADG = re.compile(r'^(@@)?\|\|([a-z0-9._-]+)\^?(\$.*)?$', re.I)


def fnv(b: bytes) -> int:
    h = FNV_OFFSET
    for c in b:
        h = ((h ^ c) * FNV_PRIME) & U64
    return h & MASK


def norm(d: str) -> str:
    d = d.strip().lower().lstrip('*').lstrip('.').rstrip('.')
    return d[4:] if d.startswith('www.') else d


def read_source(src: str) -> str:
    if os.path.exists(src):
        with open(src, errors='ignore') as f:  # NOSONAR - developer tool: the path is a command-line argument chosen by the person running it
            return f.read()
    print(f'  downloading {src} ...', file=sys.stderr)
    with urllib.request.urlopen(src, timeout=180) as r:
        return r.read().decode('utf-8', 'ignore')


def parse(sources, allow_missing):
    domains, allow, skipped = set(), set(), 0
    for src in sources:
        try:
            data = read_source(src)
        except Exception as e:  # fail loudly: a silently missing source shrinks the list
            print(f'  !! FAILED to read {src}: {e}', file=sys.stderr)
            if not allow_missing:
                sys.exit(1)
            continue
        for line in data.splitlines():
            s = line.strip()
            if s.startswith(('||', '@@')):
                line = s
            elif not s.startswith('#') and ('##' in s or '#@#' in s or '#?#' in s or '#%#' in s):
                skipped += 1  # cosmetic rule
                continue
            else:
                line = s.split('#', 1)[0].strip()
            if not line or line[0] in '!/[':
                continue
            m = ADG.match(line)
            if m:
                if m.group(3):
                    skipped += 1
                    continue
                (allow if m.group(1) else domains).add(norm(m.group(2)))
                continue
            if line.startswith(('||', '@@', '|')) or any(c in line for c in '^$*'):
                skipped += 1
                continue
            parts = line.split()
            if parts[0] in ('0.0.0.0', '127.0.0.1', '::1', '::'):
                entries = parts[1:]
            else:
                entries = parts if len(parts) == 1 else []
            for d in entries:
                d = norm(d)
                if '.' in d and ' ' not in d:
                    domains.add(d)
    if allow:
        before = len(domains)
        domains -= allow
        print(f'allowlisted      : {before - len(domains):,} removed', file=sys.stderr)
    if skipped:
        print(f'skipped rules    : {skipped:,} (not expressible as DNS hashes)', file=sys.stderr)
    return domains


def parents(d: str):
    """Parent names the device also checks for d: 'a.b.example.com' -> 'b.example.com',
    'example.com'. Stops before the bare TLD, like forEachSuffix in hash_table.hpp."""
    i = d.find('.')
    while i != -1 and d.find('.', i + 1) != -1:
        yield d[i + 1:]
        i = d.find('.', i + 1)


def prune_covered(domains):
    """Drops names whose parent is also listed: the device blocks every subdomain of a
    listed name, so those entries are dead weight. Blocking is unchanged."""
    return {d for d in domains if not any(p in domains for p in parents(d))}


def payload_v1(hashes):
    return b''.join(h.to_bytes(HASH_BYTES, 'little') for h in hashes)


def payload_v2(hashes):
    """Compact format: 16-bit buckets with 1-byte counts, 24-bit suffixes.
    Must match HashTable::containsV2 in components/blocklist/include/sinkhole/hash_table.hpp."""
    buckets = [[] for _ in range(65536)]
    for h in hashes:  # sorted, so suffixes come out ascending within each bucket
        buckets[h >> 24].append(h & 0xFFFFFF)
    biggest = max(len(b) for b in buckets)
    if biggest > 255:
        sys.exit(f'bucket with {biggest} entries: too many domains for format v2 (use --format v1)')
    coarse, total = [], 0
    for i, b in enumerate(buckets):
        if i % 256 == 0:
            coarse.append(total)
        total += len(b)
    return (struct.pack('<256I', *coarse) + bytes(len(b) for b in buckets) +
            b''.join(s.to_bytes(3, 'little') for b in buckets for s in b))


V4_HEAD, V4_PAD = 28, 8
M64 = (1 << 64) - 1


def fuse_mix(h):  # murmur3 finalizer; must match HashTable::mix
    h ^= h >> 33
    h = (h * 0xff51afd7ed558ccd) & M64
    h ^= h >> 33
    h = (h * 0xc4ceb9fe1a85ec53) & M64
    return h ^ (h >> 33)


def fuse_slots(h, seg_len, seg_count_len):
    h0 = (h * seg_count_len) >> 64
    mask = seg_len - 1
    return h0, (h0 + seg_len) ^ ((h >> 18) & mask), (h0 + 2 * seg_len) ^ (h & mask)


def payload_v4(hashes):
    """3-wise binary fuse filter (Graf & Lemire). Must match HashTable::containsV4.
    Fingerprint bits f = 40 - log2(n), rounded up: false matches no more frequent
    than v2's 40-bit hash collisions at the same list size."""
    n = len(hashes)
    f = min(24, max(8, 40 - (max(n, 1).bit_length() - 1)))  # ceil(40 - log2 n), as v4FingerprintBits()
    seg_len = min(1 << 18, 1 << int(math.floor(math.log(max(n, 2)) / math.log(3.33) + 2.25)))
    factor = max(1.125, 0.875 + 0.25 * math.log(1e6) / math.log(max(n, 2)))
    capacity = round(n * factor)
    seg_count = (capacity + seg_len - 1) // seg_len - 2
    array_len = (seg_count + 2) * seg_len
    seg_count = (array_len + seg_len - 1) // seg_len
    seg_count = 1 if seg_count <= 2 else seg_count - 2
    array_len = (seg_count + 2) * seg_len
    scl = seg_count * seg_len
    for attempt in range(100):
        seed = int.from_bytes(hashlib.sha256(b'shbl-fuse-%d' % attempt).digest()[:8], 'little')
        keys = [fuse_mix((k + seed) & M64) for k in hashes]
        count, xorh = [0] * array_len, [0] * array_len
        for h in keys:
            for i in fuse_slots(h, seg_len, scl):
                count[i] += 1
                xorh[i] ^= h
        queue = [i for i in range(array_len) if count[i] == 1]
        stack = []
        while queue:
            i = queue.pop()
            if count[i] != 1:
                continue
            h = xorh[i]
            stack.append((h, i))
            for j in fuse_slots(h, seg_len, scl):
                count[j] -= 1
                xorh[j] ^= h
                if count[j] == 1:
                    queue.append(j)
        if len(stack) == n:
            break
    else:
        sys.exit('fuse filter: construction failed 100 times')
    fmask = (1 << f) - 1
    fps = [0] * array_len
    for h, i in reversed(stack):
        a, b, c = fuse_slots(h, seg_len, scl)
        fps[i] = ((h ^ (h >> 32)) & fmask) ^ fps[a] ^ fps[b] ^ fps[c]  # fps[i] is 0 here
    out, acc, nacc = bytearray(), 0, 0
    for v in fps:
        acc |= v << nacc
        nacc += f
        while nacc >= 8:
            out.append(acc & 0xFF)
            acc >>= 8
            nacc -= 8
    if nacc:
        out.append(acc & 0xFF)
    payload = struct.pack('<QIIIBBBBI', seed, seg_len, scl, array_len, f, 0, 0, 0, 0) + bytes(out) + b'\0' * V4_PAD
    assert len(payload) == V4_HEAD + (array_len * f + 7) // 8 + V4_PAD
    assert all(fuse_contains(payload, k) for k in hashes), 'v4 self-check failed'
    return payload


def fuse_contains(p, key):
    """Reference lookup (the self-check; mirrors HashTable::containsV4)."""
    seed, seg_len, scl, _, f = struct.unpack_from('<QIIIB', p)
    h = fuse_mix((key + seed) & M64)

    def fp(i):
        bit = i * f
        return (int.from_bytes(p[V4_HEAD + (bit >> 3):V4_HEAD + (bit >> 3) + 5], 'little') >> (bit & 7)) & ((1 << f) - 1)

    a, b, c = fuse_slots(h, seg_len, scl)
    return ((h ^ (h >> 32)) & ((1 << f) - 1)) == fp(a) ^ fp(b) ^ fp(c)


def sign_header(header, key_path):
    """ECDSA P-256 over SHA-256(header[:49]) (includes the payload hash and the
    signed flag), raw r||s. Must match BlocklistStore::verifySignature."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    with open(key_path, 'rb') as f:
        key = serialization.load_pem_private_key(f.read(), password=None)
    r, s = decode_dss_signature(key.sign(header[:49], ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, 'big') + s.to_bytes(32, 'big')


def main():
    flags = {a for a in sys.argv[1:] if a.startswith('--')}
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    out = args[0] if args else 'blocklist.bin'
    sources = args[1:] or DEFAULT_SOURCES
    raw = '--raw' in flags
    if raw or '--format=v1' in flags or '--v1' in flags:
        version = 1
    elif '--format=v2' in flags or '--v2' in flags:
        version = 2
    else:
        version = 4
    sign_key = next((a.split('=', 1)[1] for a in flags if a.startswith('--sign=')), None)
    if sign_key and raw:
        sys.exit('--raw lists have no header and cannot be signed')

    domains = parse(sources, '--allow-missing' in flags)
    listed = len(domains)
    if '--keep-subdomains' not in flags:
        kept = prune_covered(domains)
        # Self-check: every source name must still match itself or a listed parent.
        assert all(d in kept or any(p in kept for p in parents(d)) for d in domains)
        domains = kept
    hashes = sorted({fnv(d.encode()) for d in domains})
    if version == 1:
        payload = payload_v1(hashes)
    elif version == 2:
        payload = payload_v2(hashes)
    else:
        payload = payload_v4(hashes)

    with open(out, 'wb') as f:  # NOSONAR - developer tool: the path is a command-line argument chosen by the person running it
        if not raw:
            flags_byte = 0x01 if sign_key else 0x00  # reserved[0] bit 0 = signed
            # reserved[4..7] = payload size (v4 can't derive it from the count). Not
            # signed itself, but a different size can't produce the signed SHA-256.
            rest = b'\0' * 3 + struct.pack('<I', len(payload) if version == 4 else 0) + b'\0' * 8
            header = struct.pack('<4sBBHII32sB15s', b'SHBL', version, HASH_BYTES, 64, len(hashes),
                                 int(time.time()), hashlib.sha256(payload).digest(), flags_byte, rest)
            assert len(header) == 64
            f.write(header)
        f.write(payload)
        if sign_key:
            f.write(sign_header(header, sign_key))

    n = len(hashes)
    print(f'source domains   : {listed:,}')
    if listed != len(domains):
        print(f'covered by parent: {listed - len(domains):,} subdomains dropped (still blocked through the listed parent)')
    print(f'hash entries     : {n:,}  (collisions: {len(domains) - n})')
    print(f'format           : {"raw v1 (esp32-c3-adblock)" if raw else f"SHBL v{version}"}'
          f'{", signed" if sign_key else ""}')
    print(f'file             : {os.path.getsize(out):,} bytes -> {out}')
    if version == 1:
        print(f'lookup           : ~{math.ceil(math.log2(max(n, 2)))} reads/query')
        print('fits             : 4 MB layout up to 144,166 / 8 MB up to 511,168 / 16 MB up to 1,350,000')
    elif version == 2:
        print('fits             : 4 MB layout up to 218,090 / 8 MB up to 829,760 / 16 MB up to 2,227,861')
    else:
        f = payload[20]
        print(f'fuse filter      : {f}-bit fingerprints (false match 1 in {2 ** f:,}); {8 * len(payload) / max(n, 1):.2f} bits/domain')
        slots = {'4 MB': 0xB0000, '8 MB': 0x270000, '16 MB': 0x670000}
        print('fits             : ' + ' / '.join(f'{name} {"yes" if 64 + len(payload) + 64 <= size else "NO"}'
                                                  for name, size in slots.items()))


if __name__ == '__main__':
    main()
