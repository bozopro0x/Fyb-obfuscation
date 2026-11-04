#pragma once

#include "fyb/core/types.h"
#include "fyb/core/mem_guard.h"
#include <string>

namespace fyb {

class KeyRatchet {
public:
    explicit KeyRatchet(const MemGuard& master_key, const std::string& context = "");
    KeyRatchet(const u8* master_key, usize len, const std::string& context = "");
    ~KeyRatchet();

    KeyRatchet(const KeyRatchet&) = delete;
    KeyRatchet& operator=(const KeyRatchet&) = delete;
    KeyRatchet(KeyRatchet&&) noexcept = default;
    KeyRatchet& operator=(KeyRatchet&&) noexcept = default;

    MemGuard current() const;
    MemGuard step();
    MemGuard at_epoch(u64 epoch) const;

    void advance(u64 count = 1);
    void inject_entropy(const u8* data, usize len);
    void rewind();

    u64 epoch() const noexcept { return epoch_; }

private:
    MemGuard    state_;
    MemGuard    origin_;
    std::string context_;
    u64         epoch_{0};

    MemGuard compute_epoch_key(const MemGuard& base, u64 ep) const;
};

}

