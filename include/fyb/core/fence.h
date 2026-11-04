#pragma once

#include "fyb/core/types.h"
#include <atomic>

namespace fyb {

inline void compiler_fence(const volatile void* p) noexcept {
    (void)p;
    std::atomic_signal_fence(std::memory_order_seq_cst);
}

template <typename T>
inline void launder_val(T& v) noexcept {
    volatile T tmp = v;
    v = tmp;
    std::atomic_signal_fence(std::memory_order_seq_cst);
}

template <typename T>
inline T opaque_load(const T& v) noexcept {
    volatile T tmp = v;
    std::atomic_signal_fence(std::memory_order_seq_cst);
    return tmp;
}

}

