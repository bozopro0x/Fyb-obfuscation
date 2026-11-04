#pragma once

#include "fyb/core/types.h"
#include "fyb/core/mba.h"
#include "fyb/core/hash.h"

namespace fyb {

class StateDispatcher {
public:
    constexpr explicit StateDispatcher(u32 initial_tag, u32 salt = 0x46594231u) noexcept
        : salt_(salt)
        , state_(encode(initial_tag, salt)) {}

    constexpr static u32 encode(u32 tag, u32 salt) noexcept {
        u32 x = mba_xor(tag, salt);
        x = (x << 7) | (x >> 25);
        return mba_add(x, 0x9E3779B9u);
    }

    u32 current() const noexcept {
        u32 raw = opaque_load(state_);
        u32 sub = mba_sub(raw, 0x9E3779B9u);
        u32 unrot = (sub >> 7) | (sub << 25);
        return mba_xor(unrot, opaque_load(salt_));
    }

    void transition(u32 next_tag) noexcept {
        u32 s = opaque_load(salt_);
        state_ = encode(next_tag, s);
    }

    void branch(bool cond, u32 true_tag, u32 false_tag) noexcept {
        u32 mask = cond ? ~0u : 0u;
        launder_val(mask);
        u32 picked = mba_or(mba_and(true_tag, mask), mba_and(false_tag, ~mask));
        transition(picked);
    }

private:
    u32 salt_;
    u32 state_;
};

}

