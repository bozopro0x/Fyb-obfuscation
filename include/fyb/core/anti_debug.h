#pragma once

#include "fyb/core/types.h"

namespace fyb {

inline constexpr u64 POISON_BIAS      = 0xD3ADB33F8BADF00DULL;
inline constexpr u64 RDTSC_CYCLE_CAP  = 0x00120000ULL;

struct GuardPolicy {
    bool peb_debug_flag{true};
    bool nt_global_flag{true};
    bool heap_flags{true};
    bool kuser_kd{true};
    bool hw_breakpoints{true};
    bool rdtsc_timing{true};
};

void        set_guard_policy(const GuardPolicy& policy) noexcept;
GuardPolicy get_guard_policy() noexcept;

bool probe_peb_debug() noexcept;
bool probe_nt_global_flag() noexcept;
bool probe_heap_flags() noexcept;
bool probe_kuser_kd() noexcept;
bool probe_hw_breakpoints() noexcept;
bool is_environment_tainted() noexcept;

u64 read_tsc() noexcept;
u64 compute_key_poison(u64 elapsed_cycles, u64 limit = RDTSC_CYCLE_CAP) noexcept;

}

