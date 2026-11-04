#pragma once

#include "fyb/core/types.h"
#include "fyb/core/fence.h"
#include "fyb/core/mba.h"
#include "fyb/core/mem_guard.h"
#include "fyb/core/anti_debug.h"
#include <string>
#include <utility>

namespace fyb {

namespace detail {

constexpr u64 CT_KEY_MASK = 0x6A09E667BB67AE85ULL;

constexpr u64 ct_derive_seed(const char* file, int line, usize n) noexcept {
    u64 h = 0xCBF29CE484222325ULL;
    for (usize i = 0; file[i] != '\0'; ++i) {
        h ^= static_cast<u64>(static_cast<u8>(file[i]));
        h *= 0x00000100000001B3ULL;
    }
    h ^= static_cast<u64>(line) * 0x9E3779B97F4A7C15ULL;
    h ^= static_cast<u64>(n) * 0xBF58476D1CE4E5B9ULL;
    h ^= h >> 31;
    h *= 0x94D049BB133111EBULL;
    h ^= h >> 29;
    return h == 0 ? 0x4659425F53454544ULL : h;
}

constexpr u64 ct_step_prng(u64 s) noexcept {
    s ^= s >> 12;
    s ^= s << 25;
    s ^= s >> 27;
    return s * 0x2545F4914F6CDD1DULL;
}

constexpr u8 ct_stream_byte(u64 state, usize idx) noexcept {
    return static_cast<u8>(((state >> 36) ^ (state >> 19) ^ (idx * 0xA7u)) & 0xFFu);
}

constexpr u8 ct_enc_byte(u8 plain, u64 seed, usize idx) noexcept {
    u64 st = seed;
    for (usize i = 0; i <= idx; ++i) {
        st = ct_step_prng(st);
    }
    u8 ks = ct_stream_byte(st, idx);
    u8 sub = static_cast<u8>((plain + ks) & 0xFFu);
    unsigned rot = static_cast<unsigned>((idx % 7) + 1);
    u8 rot_b = static_cast<u8>(((sub << rot) | (sub >> (8u - rot))) & 0xFFu);
    return rot_b ^ static_cast<u8>((st >> 11) & 0xFFu);
}

inline u8 rt_dec_byte(u8 cipher, u64 st, usize idx) noexcept {
    u8 x = mba_xor(cipher, static_cast<u8>((st >> 11) & 0xFFu));
    unsigned rot = static_cast<unsigned>((idx % 7) + 1);
    u8 unrot = static_cast<u8>(((x >> rot) | (x << (8u - rot))) & 0xFFu);
    u8 ks = ct_stream_byte(st, idx);
    return mba_sub(unrot, ks);
}

}

template <usize N>
class CtString {
public:
    template <usize... Is>
    constexpr CtString(const char (&lit)[N], u64 seed, std::index_sequence<Is...>) noexcept
        : masked_seed_(seed ^ detail::CT_KEY_MASK)
        , payload_{ detail::ct_enc_byte(static_cast<u8>(lit[Is]), seed, Is)... } {}

    void unpack_to(char* dst) const noexcept {
        const u8* src = payload_;
        compiler_fence(src);

        u64 seed = opaque_load(masked_seed_) ^ detail::CT_KEY_MASK;
        u64 t0 = read_tsc();
        if (is_environment_tainted()) {
            seed = mba_xor(seed, POISON_BIAS);
        }
        launder_val(seed);

        u64 st = seed;
        for (usize i = 0; i < N - 1; ++i) {
            st = detail::ct_step_prng(st);
            u8 c = opaque_load(src[i]);
            dst[i] = static_cast<char>(detail::rt_dec_byte(c, st, i));
        }

        u64 delta = read_tsc() - t0;
        u64 poison = compute_key_poison(delta);
        if (poison != 0) {
            u64 bad_st = mba_xor(seed, poison);
            for (usize i = 0; i < N - 1; ++i) {
                bad_st = detail::ct_step_prng(bad_st);
                dst[i] = static_cast<char>(detail::rt_dec_byte(src[i], bad_st, i));
            }
        }
        dst[N - 1] = '\0';
    }

    std::string str() const {
        char buf[N]{};
        unpack_to(buf);
        std::string out(buf, N - 1);
        wipe_memory(buf, N);
        return out;
    }

    MemGuard guard() const {
        MemGuard mg(N - 1);
        char buf[N]{};
        unpack_to(buf);
        for (usize i = 0; i < N - 1; ++i) {
            mg[i] = static_cast<u8>(buf[i]);
        }
        wipe_memory(buf, N);
        return mg;
    }

    constexpr usize size() const noexcept { return N - 1; }
    const u8* raw() const noexcept { return payload_; }

private:
    u64 masked_seed_;
    u8  payload_[N];
};

template <usize N>
class CtBlob {
public:
    template <usize... Is>
    constexpr CtBlob(const u8 (&arr)[N], u64 seed, std::index_sequence<Is...>) noexcept
        : masked_seed_(seed ^ detail::CT_KEY_MASK)
        , payload_{ detail::ct_enc_byte(arr[Is], seed, Is)... } {}

    MemGuard unpack() const {
        MemGuard out(N);
        const u8* src = payload_;
        compiler_fence(src);

        u64 seed = opaque_load(masked_seed_) ^ detail::CT_KEY_MASK;
        u64 t0 = read_tsc();
        if (is_environment_tainted()) {
            seed = mba_xor(seed, POISON_BIAS);
        }
        launder_val(seed);

        u64 st = seed;
        for (usize i = 0; i < N; ++i) {
            st = detail::ct_step_prng(st);
            u8 c = opaque_load(src[i]);
            out[i] = detail::rt_dec_byte(c, st, i);
        }

        u64 delta = read_tsc() - t0;
        u64 poison = compute_key_poison(delta);
        if (poison != 0) {
            u64 bad_st = mba_xor(seed, poison);
            for (usize i = 0; i < N; ++i) {
                bad_st = detail::ct_step_prng(bad_st);
                out[i] = detail::rt_dec_byte(src[i], bad_st, i);
            }
        }
        return out;
    }

    constexpr usize size() const noexcept { return N; }
    const u8* raw() const noexcept { return payload_; }

private:
    u64 masked_seed_;
    u8  payload_[N];
};

}

#define FYB_SEED(n) (::fyb::detail::ct_derive_seed(__FILE__, __LINE__, (n)))

#define FYB_STR(lit) \
    ([]() -> std::string { \
        constexpr ::fyb::usize _len = sizeof(lit); \
        constexpr ::fyb::u64 _sd = FYB_SEED(_len); \
        static constexpr ::fyb::CtString<_len> _cs((lit), _sd, std::make_index_sequence<_len>{}); \
        return _cs.str(); \
    }())

#define FYB_STR_DEF(var, lit) \
    static constexpr ::fyb::CtString<sizeof(lit)> var( \
        (lit), FYB_SEED(sizeof(lit)), std::make_index_sequence<sizeof(lit)>{})

#define FYB_BLOB_DEF(var, ...) \
    static constexpr ::fyb::u8 _fyb_raw_##var[] = { __VA_ARGS__ }; \
    static constexpr ::fyb::CtBlob<sizeof(_fyb_raw_##var)> var( \
        _fyb_raw_##var, FYB_SEED(sizeof(_fyb_raw_##var)), std::make_index_sequence<sizeof(_fyb_raw_##var)>{})

