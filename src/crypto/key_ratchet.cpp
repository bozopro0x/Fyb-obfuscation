#include "fyb/crypto/key_ratchet.h"
#include "fyb/core/hash.h"
#include "fyb/core/mba.h"
#include <stdexcept>

namespace fyb {

KeyRatchet::KeyRatchet(const MemGuard& master_key, const std::string& context)
    : KeyRatchet(master_key.data(), master_key.size(), context) {}

KeyRatchet::KeyRatchet(const u8* master_key, usize len, const std::string& context)
    : context_(context) {
    if (!master_key || len == 0) {
        throw std::invalid_argument("fyb::KeyRatchet empty master key");
    }
    state_  = MemGuard(master_key, len);
    origin_ = MemGuard(master_key, len);
}

KeyRatchet::~KeyRatchet() {
    state_.scrub();
    origin_.scrub();
}

MemGuard KeyRatchet::compute_epoch_key(const MemGuard& base, u64 ep) const {
    u64 h = digest64(base.data(), base.size(), 0x4659425F52544348ULL ^ ep);
    if (!context_.empty()) {
        h = digest64(context_.data(), context_.size(), h);
    }
    MemGuard out(base.size());
    for (usize i = 0; i < base.size(); ++i) {
        h = mix64(mba_add(h, static_cast<u64>(i) + ep));
        u8 stream_b = static_cast<u8>((h >> ((i % 8) * 8)) & 0xFFu);
        out[i] = mba_xor(base[i], stream_b);
    }
    return out;
}

MemGuard KeyRatchet::current() const {
    return compute_epoch_key(state_, epoch_);
}

MemGuard KeyRatchet::step() {
    MemGuard k = compute_epoch_key(state_, epoch_);
    state_ = compute_epoch_key(k, mba_add(epoch_, 0x9E3779B97F4A7C15ULL));
    ++epoch_;
    return k;
}

MemGuard KeyRatchet::at_epoch(u64 target_epoch) const {
    MemGuard cur = origin_;
    for (u64 e = 0; e < target_epoch; ++e) {
        MemGuard k = compute_epoch_key(cur, e);
        cur = compute_epoch_key(k, mba_add(e, 0x9E3779B97F4A7C15ULL));
    }
    return compute_epoch_key(cur, target_epoch);
}

void KeyRatchet::advance(u64 count) {
    for (u64 i = 0; i < count; ++i) {
        (void)step();
    }
}

void KeyRatchet::inject_entropy(const u8* data, usize len) {
    if (!data || len == 0) {
        return;
    }
    u64 h = digest64(data, len, epoch_ ^ 0x4659425F454E5452ULL);
    for (usize i = 0; i < state_.size(); ++i) {
        h = mix64(h ^ static_cast<u64>(state_[i]));
        state_[i] = mba_xor(state_[i], static_cast<u8>(h & 0xFFu));
    }
}

void KeyRatchet::rewind() {
    state_ = origin_;
    epoch_ = 0;
}

}

