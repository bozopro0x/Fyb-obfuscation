#include "fyb/crypto/entropy_shaper.h"
#include "fyb/core/hash.h"
#include <cmath>
#include <stdexcept>

namespace fyb {

usize EntropyShaper::woven_length(usize raw_len, usize cadence) noexcept {
    if (cadence == 0 || raw_len == 0) {
        return raw_len;
    }
    return raw_len + (raw_len / cadence);
}

usize EntropyShaper::unwoven_length(usize woven_len, usize cadence) noexcept {
    if (cadence == 0 || woven_len == 0) {
        return woven_len;
    }
    usize blocks = woven_len / (cadence + 1);
    usize rem = woven_len % (cadence + 1);
    return blocks * cadence + rem;
}

MemGuard EntropyShaper::weave(const u8* src, usize len, u64 seed, usize cadence) {
    if (cadence == 0) {
        throw std::invalid_argument("fyb::EntropyShaper zero cadence");
    }
    if (len == 0) {
        return MemGuard(0);
    }
    if (!src) {
        throw std::invalid_argument("fyb::EntropyShaper null input");
    }

    u64 prng = seed == 0 ? 0x4659425F57454156ULL : seed;
    MemGuard out(woven_length(len, cadence));

    usize r_pos = 0;
    usize w_pos = 0;
    while (r_pos < len) {
        usize span = (len - r_pos < cadence) ? (len - r_pos) : cadence;
        for (usize i = 0; i < span; ++i) {
            out[w_pos++] = src[r_pos++];
        }
        if (span == cadence) {
            prng = mix64(prng + w_pos);
            out[w_pos++] = static_cast<u8>((prng >> 24) & 0xFFu);
        }
    }
    return out;
}

MemGuard EntropyShaper::unweave(const u8* src, usize len, usize cadence) {
    if (cadence == 0) {
        throw std::invalid_argument("fyb::EntropyShaper zero cadence");
    }
    if (len == 0) {
        return MemGuard(0);
    }
    if (!src) {
        throw std::invalid_argument("fyb::EntropyShaper null input");
    }

    MemGuard out(unwoven_length(len, cadence));
    usize r_pos = 0;
    usize w_pos = 0;

    while (r_pos < len) {
        usize span = (len - r_pos < cadence) ? (len - r_pos) : cadence;
        for (usize i = 0; i < span; ++i) {
            out[w_pos++] = src[r_pos++];
        }
        if (span == cadence && r_pos < len) {
            ++r_pos;
        }
    }
    out.resize(w_pos);
    return out;
}

double EntropyShaper::measure_entropy(const u8* data, usize len) noexcept {
    if (!data || len == 0) {
        return 0.0;
    }
    usize freq[256]{};
    for (usize i = 0; i < len; ++i) {
        ++freq[data[i]];
    }
    double h = 0.0;
    double inv_n = 1.0 / static_cast<double>(len);
    for (int i = 0; i < 256; ++i) {
        if (freq[i] > 0) {
            double p = static_cast<double>(freq[i]) * inv_n;
            h -= p * std::log2(p);
        }
    }
    return h;
}

}

