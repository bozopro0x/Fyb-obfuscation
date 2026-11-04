#pragma once

#include "fyb/core/types.h"
#include "fyb/core/mem_guard.h"
#include "fyb/crypto/key_ratchet.h"
#include <string>
#include <vector>
#include <unordered_map>
#include <mutex>

namespace fyb {

struct AssetDescriptor {
    u64         id{0};
    std::string label;
    usize       raw_bytes{0};
    usize       packed_bytes{0};
    u64         digest{0};
    u64         ratchet_epoch{0};
};

class AssetPack {
public:
    explicit AssetPack(const MemGuard& root_key, bool shape_entropy = true, unsigned rounds = 12);
    ~AssetPack();

    AssetPack(const AssetPack&) = delete;
    AssetPack& operator=(const AssetPack&) = delete;

    u64 pack(const std::string& label, const u8* data, usize len);
    u64 pack(const std::string& label, const ByteVec& data);
    u64 pack_text(const std::string& label, const std::string& text);

    MemGuard    unpack(u64 id) const;
    MemGuard    unpack(const std::string& label) const;
    std::string unpack_text(u64 id) const;
    std::string unpack_text(const std::string& label) const;

    bool verify(u64 id) const;
    bool verify_all() const;
    bool contains(u64 id) const;
    bool contains(const std::string& label) const;

    void erase(u64 id);
    void clear();
    usize count() const;
    std::vector<AssetDescriptor> list() const;

private:
    struct Node {
        AssetDescriptor desc;
        MemGuard        payload;
        usize           cadence{0};
        bool            shaped{false};
    };

    KeyRatchet ratchet_;
    bool       shape_;
    unsigned   rounds_;
    mutable std::mutex lock_;
    std::unordered_map<u64, Node> nodes_;
};

}

