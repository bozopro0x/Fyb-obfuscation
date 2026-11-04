#pragma once

#include "fyb/core/types.h"

namespace fyb {

constexpr u64 HASH_BASIS = 0xCBF29CE484222325ULL;
constexpr u64 HASH_PRIME = 0x00000100000001B3ULL;

constexpr u64 fnv1a_64(const char* s, usize n) noexcept {
    u64 h = HASH_BASIS;
    for (usize i = 0; i < n; ++i) {
        h ^= static_cast<u64>(static_cast<u8>(s[i]));
        h *= HASH_PRIME;
    }
    return h;
}

constexpr u64 fnv1a_str(const char* s) noexcept {
    u64 h = HASH_BASIS;
    while (*s) {
        h ^= static_cast<u64>(static_cast<u8>(*s++));
        h *= HASH_PRIME;
    }
    return h;
}

constexpr u32 hash_ci32(const char* s, u32 seed = 0x811C9DC5u) noexcept {
    u32 h = seed;
    while (*s) {
        u8 c = static_cast<u8>(*s++);
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<u8>(c + ('a' - 'A'));
        }
        h ^= c;
        h = (h * 0x01000193u) ^ (h >> 13);
    }
    return h;
}

constexpr u32 hash_ci32_w(const wchar_t* s, u32 seed = 0x811C9DC5u) noexcept {
    u32 h = seed;
    while (*s) {
        u16 c = static_cast<u16>(*s++);
        if (c >= L'A' && c <= L'Z') {
            c = static_cast<u16>(c + (L'a' - L'A'));
        }
        h ^= static_cast<u32>(c & 0xFFu);
        h = (h * 0x01000193u) ^ (h >> 13);
    }
    return h;
}

inline u64 mix64(u64 x) noexcept {
    x ^= x >> 30;
    x *= 0xBF58476D1CE4E5B9ULL;
    x ^= x >> 27;
    x *= 0x94D049BB133111EBULL;
    x ^= x >> 31;
    return x;
}

inline u64 digest64(const void* data, usize len, u64 seed = 0x4659425F53454544ULL) noexcept {
    const u8* p = static_cast<const u8*>(data);
    u64 h = seed ^ (static_cast<u64>(len) * 0x9E3779B97F4A7C15ULL);
    usize i = 0;
    while (i + 8 <= len) {
        u64 w = static_cast<u64>(p[i]) |
                (static_cast<u64>(p[i + 1]) << 8) |
                (static_cast<u64>(p[i + 2]) << 16) |
                (static_cast<u64>(p[i + 3]) << 24) |
                (static_cast<u64>(p[i + 4]) << 32) |
                (static_cast<u64>(p[i + 5]) << 40) |
                (static_cast<u64>(p[i + 6]) << 48) |
                (static_cast<u64>(p[i + 7]) << 56);
        h = mix64(h ^ mix64(w));
        i += 8;
    }
    u64 tail = 0;
    for (usize r = 0; i + r < len; ++r) {
        tail |= static_cast<u64>(p[i + r]) << (r * 8);
    }
    return mix64(h ^ tail);
}

}

