#pragma once

#include "fyb/core/types.h"
#include "fyb/core/mem_guard.h"

namespace fyb {

class EntropyShaper {
public:
    static constexpr usize DEFAULT_CADENCE = 6;

    static MemGuard weave(const u8* src, usize len, u64 seed, usize cadence = DEFAULT_CADENCE);
    static MemGuard unweave(const u8* src, usize len, usize cadence = DEFAULT_CADENCE);

    static usize woven_length(usize raw_len, usize cadence = DEFAULT_CADENCE) noexcept;
    static usize unwoven_length(usize woven_len, usize cadence = DEFAULT_CADENCE) noexcept;

    static double measure_entropy(const u8* data, usize len) noexcept;
};

}

