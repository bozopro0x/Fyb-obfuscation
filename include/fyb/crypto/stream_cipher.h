#pragma once

#include "fyb/core/types.h"
#include "fyb/core/mem_guard.h"
#include <string>

namespace fyb {

class StreamCipher {
public:
    static constexpr usize KEY_BYTES   = 32;
    static constexpr usize NONCE_BYTES = 12;
    static constexpr usize TAG_BYTES   = 8;
    static constexpr usize BLOCK_BYTES = 64;

    explicit StreamCipher(const MemGuard& key, unsigned rounds = 12);
    StreamCipher(const u8* key, usize key_len, unsigned rounds = 12);
    ~StreamCipher();

    StreamCipher(const StreamCipher&) = delete;
    StreamCipher& operator=(const StreamCipher&) = delete;

    MemGuard seal(const u8* data, usize len) const;
    MemGuard open(const u8* data, usize len) const;

    static MemGuard derive_key(const std::string& passphrase,
                               const u8* salt, usize salt_len,
                               usize out_len = KEY_BYTES,
                               unsigned iterations = 2048);

    static MemGuard derive_default(const std::string& passphrase,
                                   usize out_len = KEY_BYTES);

private:
    u32 k_[8]{};
    unsigned rounds_;

    void expand_key(const u8* key, usize len);
    void generate_block(u32 n0, u32 n1, u32 n2, u64 ctr, u8 out[BLOCK_BYTES]) const noexcept;
    void xor_keystream(u32 n0, u32 n1, u32 n2, const u8* in, usize len, u8* out) const noexcept;
};

}

