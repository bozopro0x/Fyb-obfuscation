#include "fyb/vault/secret_store.h"
#include "fyb/crypto/entropy_shaper.h"
#include "fyb/core/hash.h"
#include <stdexcept>

namespace fyb {

SecretStore::SecretStore(std::shared_ptr<const StreamCipher> cipher, bool shape_entropy)
    : cipher_(std::move(cipher))
    , shape_(shape_entropy) {
    if (!cipher_) {
        throw std::invalid_argument("fyb::SecretStore null cipher");
    }
}

SecretStore::~SecretStore() {
    purge();
}

void SecretStore::put(u64 slot_id, const std::string& secret) {
    MemGuard raw(reinterpret_cast<const u8*>(secret.data()), secret.size());
    u64 seed = mix64(slot_id ^ 0x4659425F534C4F54ULL);
    usize cadence = EntropyShaper::DEFAULT_CADENCE;

    MemGuard staged = shape_
        ? EntropyShaper::weave(raw.data(), raw.size(), seed, cadence)
        : raw;

    Record rec{};
    rec.blob    = cipher_->seal(staged.data(), staged.size());
    rec.seed    = seed;
    rec.cadence = cadence;
    rec.shaped  = shape_;

    std::lock_guard<std::mutex> g(lock_);
    slots_[slot_id] = std::move(rec);
}

u64 SecretStore::put(const std::string& alias, const std::string& secret) {
    u64 id = fnv1a_64(alias.data(), alias.size());
    put(id, secret);
    return id;
}

MemGuard SecretStore::get_guarded(u64 slot_id) const {
    Record rec;
    {
        std::lock_guard<std::mutex> g(lock_);
        auto it = slots_.find(slot_id);
        if (it == slots_.end()) {
            throw std::out_of_range("fyb::SecretStore unknown slot");
        }
        rec = it->second;
    }

    MemGuard opened = cipher_->open(rec.blob.data(), rec.blob.size());
    if (rec.shaped) {
        return EntropyShaper::unweave(opened.data(), opened.size(), rec.cadence);
    }
    return opened;
}

std::string SecretStore::get(u64 slot_id) const {
    MemGuard g = get_guarded(slot_id);
    return std::string(reinterpret_cast<const char*>(g.data()), g.size());
}

std::string SecretStore::get(const std::string& alias) const {
    return get(fnv1a_64(alias.data(), alias.size()));
}

bool SecretStore::has(u64 slot_id) const {
    std::lock_guard<std::mutex> g(lock_);
    return slots_.find(slot_id) != slots_.end();
}

bool SecretStore::has(const std::string& alias) const {
    return has(fnv1a_64(alias.data(), alias.size()));
}

void SecretStore::drop(u64 slot_id) {
    std::lock_guard<std::mutex> g(lock_);
    auto it = slots_.find(slot_id);
    if (it != slots_.end()) {
        it->second.blob.scrub();
        slots_.erase(it);
    }
}

void SecretStore::purge() {
    std::lock_guard<std::mutex> g(lock_);
    for (auto& kv : slots_) {
        kv.second.blob.scrub();
    }
    slots_.clear();
}

usize SecretStore::count() const {
    std::lock_guard<std::mutex> g(lock_);
    return slots_.size();
}

}

