#pragma once

#include "fyb/core/types.h"
#include "fyb/core/hash.h"

namespace fyb {

void* resolve_peb_export(u32 module_hash, u32 proc_hash) noexcept;
void* resolve_module_base(u32 module_hash) noexcept;

template <typename FnPtr>
inline FnPtr import_by_hash(u32 mod_hash, u32 fn_hash) noexcept {
    return reinterpret_cast<FnPtr>(resolve_peb_export(mod_hash, fn_hash));
}

}

#define FYB_MOD_HASH(wlit) (::fyb::hash_ci32_w(wlit))
#define FYB_API_HASH(lit)  (::fyb::hash_ci32(lit))
#define FYB_RESOLVE(fn_type, wmod, api_str) \
    (::fyb::import_by_hash<fn_type>(FYB_MOD_HASH(wmod), FYB_API_HASH(api_str)))

