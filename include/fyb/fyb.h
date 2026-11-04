#pragma once

#include "fyb/core/types.h"
#include "fyb/core/fence.h"
#include "fyb/core/mem_guard.h"
#include "fyb/core/hash.h"
#include "fyb/core/mba.h"
#include "fyb/core/cff.h"
#include "fyb/core/peb_import.h"
#include "fyb/core/anti_debug.h"

#include "fyb/crypto/stream_cipher.h"
#include "fyb/crypto/key_ratchet.h"
#include "fyb/crypto/entropy_shaper.h"
#include "fyb/crypto/ct_crypt.h"

#include "fyb/vault/secret_store.h"
#include "fyb/vault/asset_pack.h"

#include "fyb/pe/pe_hardener.h"

namespace fyb {

inline constexpr const char* FYB_NAME    = "Fyb-obfuscation";
inline constexpr const char* FYB_AUTHOR  = "BOZO";
inline constexpr const char* FYB_VERSION = "2.1.0";

}
