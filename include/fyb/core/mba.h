#pragma once

#include "fyb/core/types.h"
#include "fyb/core/fence.h"
#include <type_traits>

namespace fyb {

template <typename T>
constexpr T mba_add(T x, T y) noexcept {
    static_assert(std::is_unsigned<T>::value, "unsigned integral required");
    return static_cast<T>((x ^ y) + (static_cast<T>(2) * (x & y)));
}

template <typename T>
constexpr T mba_sub(T x, T y) noexcept {
    static_assert(std::is_unsigned<T>::value, "unsigned integral required");
    return static_cast<T>((x ^ y) - (static_cast<T>(2) * (~x & y)));
}

template <typename T>
constexpr T mba_xor(T x, T y) noexcept {
    static_assert(std::is_unsigned<T>::value, "unsigned integral required");
    return static_cast<T>((x | y) - (x & y));
}

template <typename T>
constexpr T mba_and(T x, T y) noexcept {
    static_assert(std::is_unsigned<T>::value, "unsigned integral required");
    return static_cast<T>((x + y) - (x | y));
}

template <typename T>
constexpr T mba_or(T x, T y) noexcept {
    static_assert(std::is_unsigned<T>::value, "unsigned integral required");
    return static_cast<T>((x & ~y) + y);
}

inline bool opaque_true(u64 x, u64 y = 0x7F4A7C159E3779B9ULL) noexcept {
    u64 a = opaque_load(x);
    u64 b = opaque_load(y);
    u64 lhs = mba_add(a, b);
    u64 rhs = (a | b) + (a & b);
    launder_val(lhs);
    launder_val(rhs);
    return lhs == rhs;
}

inline bool opaque_false(u64 x, u64 y = 0x517CC1B727220A95ULL) noexcept {
    u64 a = opaque_load(x);
    u64 b = opaque_load(y);
    u64 lhs = mba_xor(a, b);
    u64 rhs = (a + b) - (2ULL * (a & b));
    launder_val(lhs);
    launder_val(rhs);
    return lhs != rhs;
}

template <typename T, u64 Key = 0xA5C3F19D6E2B8407ULL>
class OpaqueVal {
public:
    static_assert(std::is_integral<T>::value, "integral type required");
    using U = typename std::make_unsigned<T>::type;

    constexpr explicit OpaqueVal(T v) noexcept
        : s0_(static_cast<U>(v) ^ static_cast<U>(Key))
        , s1_(static_cast<U>(Key)) {}

    T get() const noexcept {
        U a = opaque_load(s0_);
        U b = opaque_load(s1_);
        return static_cast<T>(mba_xor(a, b));
    }

    void set(T v) noexcept {
        U k = opaque_load(s1_) ^ static_cast<U>(0x3C6EF372FE94F82AULL);
        s1_ = k;
        s0_ = mba_xor(static_cast<U>(v), k);
    }

    operator T() const noexcept { return get(); }

private:
    U s0_;
    U s1_;
};

}

#define FYB_INT(val) (::fyb::OpaqueVal<decltype(val), (__LINE__ * 0x9E3779B97F4A7C15ULL) + 0x465942ULL>(val).get())

