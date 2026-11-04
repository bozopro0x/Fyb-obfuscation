#include "fyb/fyb.h"
#include <iostream>
#include <iomanip>
#include <memory>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

FYB_STR_DEF(kEndpointUrl, "https://auth.fyb.internal/v2/session");
FYB_BLOB_DEF(kEmbeddedKey, 0x46, 0x79, 0x62, 0x9E, 0x37, 0x79, 0xB9, 0x7F,
                           0x4A, 0x7C, 0x15, 0xF1, 0x2B, 0x84, 0x07, 0xC3);

int main() {
    std::cout << "[" << FYB_STR("Fyb-obfuscation") << " | " << FYB_STR("BOZO") << "]\n\n";

    std::cout << "1. Compile-time string & blob unpacking:\n";
    std::cout << "   Endpoint : " << kEndpointUrl.str() << "\n";
    fyb::MemGuard blob = kEmbeddedKey.unpack();
    std::cout << "   Key Blob : " << blob.size() << " bytes unpacked\n\n";

    std::cout << "2. Mixed Boolean-Arithmetic (MBA) & Opaque Predicates:\n";
    fyb::u32 a = FYB_INT(0x13572468u);
    fyb::u32 b = FYB_INT(0x24681357u);
    fyb::u32 sum = fyb::mba_add(a, b);
    fyb::u32 xr  = fyb::mba_xor(a, b);
    std::cout << "   mba_add  : 0x" << std::hex << sum << "\n"
              << "   mba_xor  : 0x" << xr << std::dec << "\n"
              << "   opaque   : " << (fyb::opaque_true(sum) ? "verified" : "failed") << "\n\n";

#if defined(_WIN32)
    std::cout << "3. PEB Export Resolution (hash-only, no IAT string):\n";
    using GetPidFn = DWORD(WINAPI*)();
    auto fn_pid = FYB_RESOLVE(GetPidFn, L"kernel32.dll", "GetCurrentProcessId");
    if (fn_pid) {
        std::cout << "   Resolved GetCurrentProcessId -> PID: " << fn_pid() << "\n\n";
    }
#endif

    std::cout << "4. StreamCipher, SecretStore & AssetPack:\n";
    fyb::MemGuard master = fyb::StreamCipher::derive_default("fyb#root$key!2026");
    auto cipher = std::make_shared<fyb::StreamCipher>(master, 12);

    fyb::SecretStore store(cipher, true);
    store.put("lic.server", "10.88.4.19:9443");
    store.put("lic.token",  "FYB-8841-902A-CC1E");
    std::cout << "   lic.server -> " << store.get("lic.server") << "\n"
              << "   lic.token  -> " << store.get("lic.token") << "\n";

    fyb::AssetPack pack(master, true, 12);
    pack.pack_text("cfg.manifest", "{\"owner\":\"BOZO\",\"mode\":\"hardened\"}");
    std::cout << "   manifest   -> " << pack.unpack_text("cfg.manifest") << "\n";
    std::cout << "   integrity  -> " << (pack.verify_all() ? "OK" : "ERR") << "\n";

    store.purge();
    pack.clear();
    return 0;
}

