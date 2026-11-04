#include "fyb/vault/asset_pack.h"
#include "fyb/crypto/stream_cipher.h"
#include "fyb/crypto/entropy_shaper.h"
#include "fyb/core/hash.h"
#include <stdexcept>

namespace fyb {

AssetPack::AssetPack(const MemGuard& root_key, bool shape_entropy, unsigned rounds)
    : ratchet_(root_key, "fyb.asset.pack.v2")
    , shape_(shape_entropy)
    , rounds_(rounds < 2 ? 2u : rounds) {}

AssetPack::~AssetPack() {
    clear();
}

u64 AssetPack::pack(const std::string& label, const u8* data, usize len) {
    if (len > 0 && !data) {
        throw std::invalid_argument("fyb::AssetPack null buffer");
    }

    std::lock_guard<std::mutex> g(lock_);
    u64 id = fnv1a_64(label.data(), label.size());
    u64 ep = ratchet_.epoch();
    MemGuard key = ratchet_.step();

    StreamCipher cipher(key, rounds_);
    usize cadence = EntropyShaper::DEFAULT_CADENCE;
    u64 weave_seed = mix64(id ^ ep ^ 0x4659425F5041434BULL);

    MemGuard staged = (shape_ && len > 0)
        ? EntropyShaper::weave(data, len, weave_seed, cadence)
        : MemGuard(data, len);

    MemGuard sealed = cipher.seal(staged.data(), staged.size());

    Node node{};
    node.desc.id            = id;
    node.desc.label         = label;
    node.desc.raw_bytes     = len;
    node.desc.packed_bytes  = sealed.size();
    node.desc.digest        = digest64(data, len);
    node.desc.ratchet_epoch = ep;
    node.payload            = std::move(sealed);
    node.cadence            = cadence;
    node.shaped             = shape_ && len > 0;

    nodes_[id] = std::move(node);
    return id;
}

u64 AssetPack::pack(const std::string& label, const ByteVec& data) {
    return pack(label, data.data(), data.size());
}

u64 AssetPack::pack_text(const std::string& label, const std::string& text) {
    return pack(label, reinterpret_cast<const u8*>(text.data()), text.size());
}

MemGuard AssetPack::unpack(u64 id) const {
    Node snapshot;
    MemGuard key;
    {
        std::lock_guard<std::mutex> g(lock_);
        auto it = nodes_.find(id);
        if (it == nodes_.end()) {
            throw std::out_of_range("fyb::AssetPack missing asset id");
        }
        snapshot = it->second;
        key = ratchet_.at_epoch(snapshot.desc.ratchet_epoch);
    }

    StreamCipher cipher(key, rounds_);
    MemGuard opened = cipher.open(snapshot.payload.data(), snapshot.payload.size());
    MemGuard plain = snapshot.shaped
        ? EntropyShaper::unweave(opened.data(), opened.size(), snapshot.cadence)
        : std::move(opened);

    if (digest64(plain.data(), plain.size()) != snapshot.desc.digest) {
        plain.scrub();
        throw std::runtime_error("fyb::AssetPack digest mismatch");
    }
    return plain;
}

MemGuard AssetPack::unpack(const std::string& label) const {
    return unpack(fnv1a_64(label.data(), label.size()));
}

std::string AssetPack::unpack_text(u64 id) const {
    MemGuard g = unpack(id);
    return std::string(reinterpret_cast<const char*>(g.data()), g.size());
}

std::string AssetPack::unpack_text(const std::string& label) const {
    return unpack_text(fnv1a_64(label.data(), label.size()));
}

bool AssetPack::verify(u64 id) const {
    try {
        MemGuard g = unpack(id);
        return g.size() > 0 || contains(id);
    } catch (...) {
        return false;
    }
}

bool AssetPack::verify_all() const {
    std::vector<u64> ids;
    {
        std::lock_guard<std::mutex> g(lock_);
        ids.reserve(nodes_.size());
        for (const auto& kv : nodes_) {
            ids.push_back(kv.first);
        }
    }
    for (u64 id : ids) {
        if (!verify(id)) {
            return false;
        }
    }
    return true;
}

bool AssetPack::contains(u64 id) const {
    std::lock_guard<std::mutex> g(lock_);
    return nodes_.find(id) != nodes_.end();
}

bool AssetPack::contains(const std::string& label) const {
    return contains(fnv1a_64(label.data(), label.size()));
}

void AssetPack::erase(u64 id) {
    std::lock_guard<std::mutex> g(lock_);
    auto it = nodes_.find(id);
    if (it != nodes_.end()) {
        it->second.payload.scrub();
        nodes_.erase(it);
    }
}

void AssetPack::clear() {
    std::lock_guard<std::mutex> g(lock_);
    for (auto& kv : nodes_) {
        kv.second.payload.scrub();
    }
    nodes_.clear();
}

usize AssetPack::count() const {
    std::lock_guard<std::mutex> g(lock_);
    return nodes_.size();
}

std::vector<AssetDescriptor> AssetPack::list() const {
    std::lock_guard<std::mutex> g(lock_);
    std::vector<AssetDescriptor> out;
    out.reserve(nodes_.size());
    for (const auto& kv : nodes_) {
        out.push_back(kv.second.desc);
    }
    return out;
}

}

