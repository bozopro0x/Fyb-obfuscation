#pragma once

#include "fyb/core/types.h"
#include "fyb/core/fence.h"

namespace fyb {

void wipe_memory(void* ptr, usize len) noexcept;

class MemGuard {
public:
    MemGuard() = default;
    explicit MemGuard(usize len);
    MemGuard(const u8* src, usize len);
    explicit MemGuard(const ByteVec& vec);
    ~MemGuard();

    MemGuard(const MemGuard& other);
    MemGuard& operator=(const MemGuard& other);
    MemGuard(MemGuard&& other) noexcept;
    MemGuard& operator=(MemGuard&& other) noexcept;

    u8*       data() noexcept;
    const u8* data() const noexcept;
    usize     size() const noexcept;
    bool      empty() const noexcept;

    void resize(usize n);
    void scrub() noexcept;

    u8&       operator[](usize idx);
    const u8& operator[](usize idx) const;

    ByteVec copy_vec() const;

private:
    ByteVec buf_;
};

}

