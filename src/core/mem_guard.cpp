#include "fyb/core/mem_guard.h"
#include <stdexcept>
#include <utility>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace fyb {

void wipe_memory(void* ptr, usize len) noexcept {
    if (!ptr || len == 0) {
        return;
    }
#if defined(_WIN32)
    SecureZeroMemory(ptr, len);
#else
    volatile u8* p = static_cast<volatile u8*>(ptr);
    for (usize i = 0; i < len; ++i) {
        p[i] = 0;
    }
#endif
    compiler_fence(ptr);
}

MemGuard::MemGuard(usize len)
    : buf_(len, 0) {}

MemGuard::MemGuard(const u8* src, usize len) {
    if (len > 0) {
        if (!src) {
            throw std::invalid_argument("fyb::MemGuard null source");
        }
        buf_.assign(src, src + len);
    }
}

MemGuard::MemGuard(const ByteVec& vec)
    : buf_(vec) {}

MemGuard::~MemGuard() {
    scrub();
}

MemGuard::MemGuard(const MemGuard& other)
    : buf_(other.buf_) {}

MemGuard& MemGuard::operator=(const MemGuard& other) {
    if (this != &other) {
        scrub();
        buf_ = other.buf_;
    }
    return *this;
}

MemGuard::MemGuard(MemGuard&& other) noexcept
    : buf_(std::move(other.buf_)) {}

MemGuard& MemGuard::operator=(MemGuard&& other) noexcept {
    if (this != &other) {
        scrub();
        buf_ = std::move(other.buf_);
    }
    return *this;
}

u8* MemGuard::data() noexcept { return buf_.data(); }
const u8* MemGuard::data() const noexcept { return buf_.data(); }
usize MemGuard::size() const noexcept { return buf_.size(); }
bool MemGuard::empty() const noexcept { return buf_.empty(); }

void MemGuard::resize(usize n) {
    if (n < buf_.size()) {
        wipe_memory(buf_.data() + n, buf_.size() - n);
    }
    buf_.resize(n, 0);
}

void MemGuard::scrub() noexcept {
    if (!buf_.empty()) {
        wipe_memory(buf_.data(), buf_.size());
        buf_.clear();
    }
}

u8& MemGuard::operator[](usize idx) { return buf_[idx]; }
const u8& MemGuard::operator[](usize idx) const { return buf_[idx]; }

ByteVec MemGuard::copy_vec() const { return buf_; }

}

