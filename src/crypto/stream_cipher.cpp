#include "fyb/crypto/stream_cipher.h"
#include "fyb/core/hash.h"
#include "fyb/core/mba.h"
#include "fyb/core/anti_debug.h"
#include "fyb/core/fence.h"
#include <random>
#include <stdexcept>
#include <cstring>

namespace fyb {

namespace {

constexpr u32 SIGMA0 = 0x61707865u;
constexpr u32 SIGMA1 = 0x3320646Eu;
constexpr u32 SIGMA2 = 0x79622D32u;
constexpr u32 SIGMA3 = 0x6B206574u;

constexpr u32 rotl(u32 v, unsigned c) noexcept {
    return (v << c) | (v >> (32u - c));
}

u32 rd_le32(const u8* p) noexcept {
    return static_cast<u32>(p[0]) |
           (static_cast<u32>(p[1]) << 8) |
           (static_cast<u32>(p[2]) << 16) |
           (static_cast<u32>(p[3]) << 24);
}

void wr_le32(u8* p, u32 v) noexcept {
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24) & 0xFFu);
}

void wr_le64(u8* p, u64 v) noexcept {
    for (int i = 0; i < 8; ++i) {
        p[i] = static_cast<u8>((v >> (i * 8)) & 0xFFu);
    }
}

void quarter_round(u32& a, u32& b, u32& c, u32& d) noexcept {
    a += b; d ^= a; d = rotl(d, 16);
    c += d; b ^= c; b = rotl(b, 12);
    a += b; d ^= a; d = rotl(d, 8);
    c += d; b ^= c; b = rotl(b, 7);
}

bool ct_verify_tag(const u8* a, const u8* b, usize n) noexcept {
    u8 acc = 0;
    for (usize i = 0; i < n; ++i) {
        acc |= static_cast<u8>(a[i] ^ b[i]);
    }
    launder_val(acc);
    return acc == 0;
}

void fill_entropy(u8* dst, usize len) {
    std::random_device rd;
    usize pos = 0;
    while (pos < len) {
        u32 r = rd();
        usize step = (len - pos < sizeof(r)) ? (len - pos) : sizeof(r);
        for (usize i = 0; i < step; ++i) {
            dst[pos + i] = static_cast<u8>((r >> (i * 8)) & 0xFFu);
        }
        pos += step;
    }
}

}

StreamCipher::StreamCipher(const MemGuard& key, unsigned rounds)
    : rounds_(rounds < 2 ? 2u : rounds) {
    expand_key(key.data(), key.size());
}

StreamCipher::StreamCipher(const u8* key, usize key_len, unsigned rounds)
    : rounds_(rounds < 2 ? 2u : rounds) {
    expand_key(key, key_len);
}

StreamCipher::~StreamCipher() {
    wipe_memory(k_, sizeof(k_));
}

void StreamCipher::expand_key(const u8* key, usize len) {
    if (!key || len == 0) {
        throw std::invalid_argument("fyb::StreamCipher empty key");
    }
    u8 material[KEY_BYTES]{};
    u64 state = digest64(key, len, 0x4659425F4B455931ULL);
    for (usize i = 0; i < KEY_BYTES; ++i) {
        state = mix64(state ^ static_cast<u64>(key[i % len]) ^ (i * 0x9E3779B9u));
        material[i] = static_cast<u8>((state >> ((i % 8) * 8)) & 0xFFu);
    }
    for (int i = 0; i < 8; ++i) {
        k_[i] = rd_le32(material + i * 4);
    }
    wipe_memory(material, sizeof(material));
}

void StreamCipher::generate_block(u32 n0, u32 n1, u32 n2, u64 ctr, u8 out[BLOCK_BYTES]) const noexcept {
    u32 st[16] = {
        SIGMA0, SIGMA1, SIGMA2, SIGMA3,
        k_[0],  k_[1],  k_[2],  k_[3],
        k_[4],  k_[5],  k_[6],  k_[7],
        static_cast<u32>(ctr & 0xFFFFFFFFu),
        n0 ^ static_cast<u32>(ctr >> 32),
        n1,
        n2
    };

    u32 wk[16];
    std::memcpy(wk, st, sizeof(st));

    for (unsigned r = 0; r < rounds_; r += 2) {
        quarter_round(wk[0], wk[4], wk[8],  wk[12]);
        quarter_round(wk[1], wk[5], wk[9],  wk[13]);
        quarter_round(wk[2], wk[6], wk[10], wk[14]);
        quarter_round(wk[3], wk[7], wk[11], wk[15]);

        quarter_round(wk[0], wk[5], wk[10], wk[15]);
        quarter_round(wk[1], wk[6], wk[11], wk[12]);
        quarter_round(wk[2], wk[7], wk[8],  wk[13]);
        quarter_round(wk[3], wk[4], wk[9],  wk[14]);
    }

    for (int i = 0; i < 16; ++i) {
        wr_le32(out + i * 4, wk[i] + st[i]);
    }
    wipe_memory(wk, sizeof(wk));
}

void StreamCipher::xor_keystream(u32 n0, u32 n1, u32 n2, const u8* in, usize len, u8* out) const noexcept {
    u8 blk[BLOCK_BYTES]{};
    usize off = 0;
    u64 ctr = 1;
    while (off < len) {
        generate_block(n0, n1, n2, ctr, blk);
        usize chunk = (len - off < BLOCK_BYTES) ? (len - off) : BLOCK_BYTES;
        for (usize i = 0; i < chunk; ++i) {
            out[off + i] = mba_xor(in[off + i], blk[i]);
        }
        off += chunk;
        ++ctr;
    }
    wipe_memory(blk, sizeof(blk));
}

MemGuard StreamCipher::seal(const u8* data, usize len) const {
    if (len > 0 && !data) {
        throw std::invalid_argument("fyb::StreamCipher null plaintext");
    }
    u8 nonce[NONCE_BYTES]{};
    fill_entropy(nonce, NONCE_BYTES);

    u32 n0 = rd_le32(nonce + 0);
    u32 n1 = rd_le32(nonce + 4);
    u32 n2 = rd_le32(nonce + 8);

    u8 auth_blk[BLOCK_BYTES]{};
    generate_block(n0, n1, n2, 0, auth_blk);
    u64 mac_seed = static_cast<u64>(rd_le32(auth_blk)) |
                   (static_cast<u64>(rd_le32(auth_blk + 4)) << 32);
    wipe_memory(auth_blk, sizeof(auth_blk));

    MemGuard out(NONCE_BYTES + len + TAG_BYTES);
    std::memcpy(out.data(), nonce, NONCE_BYTES);
    if (len > 0) {
        xor_keystream(n0, n1, n2, data, len, out.data() + NONCE_BYTES);
    }

    u64 tag = digest64(out.data() + NONCE_BYTES, len, mac_seed);
    wr_le64(out.data() + NONCE_BYTES + len, tag);
    wipe_memory(nonce, sizeof(nonce));
    return out;
}

MemGuard StreamCipher::open(const u8* data, usize len) const {
    if (!data || len < NONCE_BYTES + TAG_BYTES) {
        throw std::runtime_error("fyb::StreamCipher truncated frame");
    }

    bool tainted_pre = is_environment_tainted();
    u64 t0 = read_tsc();

    u32 n0 = rd_le32(data + 0);
    u32 n1 = rd_le32(data + 4);
    u32 n2 = rd_le32(data + 8);

    usize cipher_len = len - NONCE_BYTES - TAG_BYTES;
    const u8* cipher_ptr = data + NONCE_BYTES;
    const u8* tag_ptr = cipher_ptr + cipher_len;

    u8 auth_blk[BLOCK_BYTES]{};
    generate_block(n0, n1, n2, 0, auth_blk);
    u64 mac_seed = static_cast<u64>(rd_le32(auth_blk)) |
                   (static_cast<u64>(rd_le32(auth_blk + 4)) << 32);
    wipe_memory(auth_blk, sizeof(auth_blk));

    u64 calc_tag = digest64(cipher_ptr, cipher_len, mac_seed);
    u64 delta = read_tsc() - t0;

    if (tainted_pre || is_environment_tainted() || compute_key_poison(delta) != 0) {
        calc_tag = mba_xor(calc_tag, POISON_BIAS);
    }

    u8 expected_tag[TAG_BYTES]{};
    wr_le64(expected_tag, calc_tag);

    if (!ct_verify_tag(expected_tag, tag_ptr, TAG_BYTES)) {
        throw std::runtime_error("fyb::StreamCipher authentication failed");
    }

    MemGuard plain(cipher_len);
    if (cipher_len > 0) {
        xor_keystream(n0, n1, n2, cipher_ptr, cipher_len, plain.data());
    }
    return plain;
}

MemGuard StreamCipher::derive_key(const std::string& passphrase,
                                  const u8* salt, usize salt_len,
                                  usize out_len,
                                  unsigned iterations) {
    if (out_len == 0) {
        throw std::invalid_argument("fyb::StreamCipher zero key length");
    }
    u64 acc = digest64(passphrase.data(), passphrase.size(), 0x4659425F4B444631ULL);
    if (salt && salt_len > 0) {
        acc = digest64(salt, salt_len, acc);
    }
    unsigned rounds = iterations == 0 ? 1u : iterations;
    for (unsigned i = 0; i < rounds; ++i) {
        acc = mix64(acc ^ static_cast<u64>(i) * 0x9E3779B97F4A7C15ULL);
    }

    MemGuard derived(out_len);
    for (usize i = 0; i < out_len; ++i) {
        acc = mix64(acc + i);
        derived[i] = static_cast<u8>((acc >> ((i % 8) * 8)) & 0xFFu);
    }
    return derived;
}

MemGuard StreamCipher::derive_default(const std::string& passphrase, usize out_len) {
    static constexpr u8 kSalt[] = {
        0x46, 0x79, 0x62, 0x2D, 0x4F, 0x62, 0x66, 0x75,
        0x73, 0x63, 0x61, 0x74, 0x69, 0x6F, 0x6E, 0x21
    };
    return derive_key(passphrase, kSalt, sizeof(kSalt), out_len, 2048);
}

}

