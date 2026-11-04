#pragma once

#include "fyb/core/types.h"
#include "fyb/core/mem_guard.h"
#include "fyb/crypto/stream_cipher.h"
#include <string>
#include <unordered_map>
#include <memory>
#include <mutex>

namespace fyb {

class SecretStore {
public:
    explicit SecretStore(std::shared_ptr<const StreamCipher> cipher, bool shape_entropy = true);
    ~SecretStore();

    SecretStore(const SecretStore&) = delete;
    SecretStore& operator=(const SecretStore&) = delete;

    void put(u64 slot_id, const std::string& secret);
    u64  put(const std::string& alias, const std::string& secret);

    std::string get(u64 slot_id) const;
    std::string get(const std::string& alias) const;
    MemGuard    get_guarded(u64 slot_id) const;

    bool has(u64 slot_id) const;
    bool has(const std::string& alias) const;
    void drop(u64 slot_id);
    void purge();
    usize count() const;

private:
    struct Record {
        MemGuard blob;
        u64      seed{0};
        usize    cadence{0};
        bool     shaped{false};
    };

    std::shared_ptr<const StreamCipher> cipher_;
    bool shape_;
    mutable std::mutex lock_;
    std::unordered_map<u64, Record> slots_;
};

}

