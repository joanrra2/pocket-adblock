#pragma once
// The few largest of a list, without sorting it: the overview's busiest clients.
#include <cstddef>

namespace sinkhole {

// Writes to out the indices of the `max` largest score(i) for i < n, largest
// first; equal scores keep the earlier index first (a stable sort, cut at max).
// Returns how many it wrote: min(n, max). out must hold max entries; nothing
// past what it wrote is read.
template <typename Score>
size_t topN(size_t n, Score score, size_t* out, size_t max)
{
    size_t k = 0;
    for (size_t i = 0; i < n; i++) {
        const auto s = score(i);
        size_t pos;
        if (k < max) {
            pos = k++;
        } else if (max == 0 || s <= score(out[max - 1])) {
            continue;  // full, and not above the smallest kept
        } else {
            pos = max - 1;  // replaces the smallest kept
        }
        while (pos > 0 && score(out[pos - 1]) < s) {
            out[pos] = out[pos - 1];
            pos--;
        }
        out[pos] = i;
    }
    return k;
}

}  // namespace sinkhole
