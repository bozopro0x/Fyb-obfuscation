#include "fyb/core/anti_debug.h"
#include "fyb/core/fence.h"
#include "fyb/core/mba.h"
#include <atomic>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

#if defined(_MSC_VER)
#include <intrin.h>
#endif

namespace fyb {

namespace {

std::atomic<u32> g_guard_mask{0x3Fu};

u32 pack_policy(const GuardPolicy& p) noexcept {
    u32 m = 0;
    if (p.peb_debug_flag) m |= 0x01u;
    if (p.nt_global_flag) m |= 0x02u;
    if (p.heap_flags)     m |= 0x04u;
    if (p.kuser_kd)       m |= 0x08u;
    if (p.hw_breakpoints) m |= 0x10u;
    if (p.rdtsc_timing)   m |= 0x20u;
    return m;
}

GuardPolicy unpack_policy(u32 m) noexcept {
    GuardPolicy p{};
    p.peb_debug_flag = (m & 0x01u) != 0;
    p.nt_global_flag = (m & 0x02u) != 0;
    p.heap_flags     = (m & 0x04u) != 0;
    p.kuser_kd       = (m & 0x08u) != 0;
    p.hw_breakpoints = (m & 0x10u) != 0;
    p.rdtsc_timing   = (m & 0x20u) != 0;
    return p;
}

}

void set_guard_policy(const GuardPolicy& policy) noexcept {
    g_guard_mask.store(pack_policy(policy), std::memory_order_relaxed);
}

GuardPolicy get_guard_policy() noexcept {
    return unpack_policy(g_guard_mask.load(std::memory_order_relaxed));
}

bool probe_peb_debug() noexcept {
#if defined(_MSC_VER) && defined(_M_X64)
    const u8* peb = reinterpret_cast<const u8*>(__readgsqword(0x60));
    u8 dbg = peb[2];
    launder_val(dbg);
    return dbg != 0;
#elif defined(_MSC_VER) && defined(_M_IX86)
    const u8* peb = reinterpret_cast<const u8*>(__readfsdword(0x30));
    u8 dbg = peb[2];
    launder_val(dbg);
    return dbg != 0;
#else
    return false;
#endif
}

bool probe_nt_global_flag() noexcept {
#if defined(_MSC_VER) && defined(_M_X64)
    const u8* peb = reinterpret_cast<const u8*>(__readgsqword(0x60));
    u32 flg = *reinterpret_cast<const u32*>(peb + 0xBC);
    launder_val(flg);
    return (flg & 0x70u) != 0;
#elif defined(_MSC_VER) && defined(_M_IX86)
    const u8* peb = reinterpret_cast<const u8*>(__readfsdword(0x30));
    u32 flg = *reinterpret_cast<const u32*>(peb + 0x68);
    launder_val(flg);
    return (flg & 0x70u) != 0;
#else
    return false;
#endif
}

bool probe_heap_flags() noexcept {
#if defined(_MSC_VER) && defined(_M_X64)
    const u8* peb = reinterpret_cast<const u8*>(__readgsqword(0x60));
    const u8* heap = *reinterpret_cast<const u8* const*>(peb + 0x30);
    if (!heap) return false;
    u32 flags = *reinterpret_cast<const u32*>(heap + 0x70);
    u32 force = *reinterpret_cast<const u32*>(heap + 0x74);
    launder_val(flags);
    launder_val(force);
    return (flags & ~0x02u) != 0 || force != 0;
#elif defined(_MSC_VER) && defined(_M_IX86)
    const u8* peb = reinterpret_cast<const u8*>(__readfsdword(0x30));
    const u8* heap = *reinterpret_cast<const u8* const*>(peb + 0x18);
    if (!heap) return false;
    u32 flags = *reinterpret_cast<const u32*>(heap + 0x40);
    u32 force = *reinterpret_cast<const u32*>(heap + 0x44);
    launder_val(flags);
    launder_val(force);
    return (flags & ~0x02u) != 0 || force != 0;
#else
    return false;
#endif
}

bool probe_kuser_kd() noexcept {
#if defined(_WIN32)
    const volatile u8* kuser = reinterpret_cast<const volatile u8*>(0x7FFE02D4ULL);
    u8 v = *kuser;
    launder_val(v);
    return (v & 0x03u) != 0;
#else
    return false;
#endif
}

bool probe_hw_breakpoints() noexcept {
#if defined(_WIN32)
    CONTEXT ctx{};
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(GetCurrentThread(), &ctx)) {
        return false;
    }
    u64 dr_bits = static_cast<u64>(ctx.Dr0) |
                  static_cast<u64>(ctx.Dr1) |
                  static_cast<u64>(ctx.Dr2) |
                  static_cast<u64>(ctx.Dr3);
    launder_val(dr_bits);
    return dr_bits != 0;
#else
    return false;
#endif
}

bool is_environment_tainted() noexcept {
    u32 m = g_guard_mask.load(std::memory_order_relaxed);
    u32 acc = 0;
    if ((m & 0x01u) && probe_peb_debug())      acc = mba_or(acc, 1u);
    if ((m & 0x02u) && probe_nt_global_flag()) acc = mba_or(acc, 2u);
    if ((m & 0x04u) && probe_heap_flags())     acc = mba_or(acc, 4u);
    if ((m & 0x08u) && probe_kuser_kd())       acc = mba_or(acc, 8u);
    if ((m & 0x10u) && probe_hw_breakpoints()) acc = mba_or(acc, 16u);
    launder_val(acc);
    return acc != 0;
}

u64 read_tsc() noexcept {
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
    return __rdtsc();
#elif defined(__GNUC__) && (defined(__x86_64__) || defined(__i386__))
    unsigned int lo = 0, hi = 0;
    __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
    return (static_cast<u64>(hi) << 32) | lo;
#else
    return 0;
#endif
}

u64 compute_key_poison(u64 elapsed_cycles, u64 limit) noexcept {
    u32 m = g_guard_mask.load(std::memory_order_relaxed);
    if ((m & 0x20u) == 0) {
        return 0;
    }
    u64 mask = (elapsed_cycles > limit) ? ~0ULL : 0ULL;
    launder_val(mask);
    return mba_and(mask, POISON_BIAS);
}

}

