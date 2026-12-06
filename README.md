<div align="center">

# Fyb-obfuscation

**C++17 Compile-Time Obfuscation Framework & Post-Link PE32/PE32+ Binary Hardener**

[![Language](https://img.shields.io/badge/C%2B%2B-17-00599C?style=flat-square&logo=cplusplus)](https://isocpp.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20x86%20%7C%20x64-0078D6?style=flat-square&logo=windows)](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
[![CI](https://github.com/bozopro0x/Fyb-obfuscation/actions/workflows/ci.yml/badge.svg)](https://github.com/bozopro0x/Fyb-obfuscation/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/Version-2.1.0-4CAF50?style=flat-square)](https://github.com/bozopro0x/Fyb-obfuscation/releases)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue?style=flat-square)](LICENSE)

</div>

---

## Overview

**Fyb-obfuscation** is a dual-layer software protection and intellectual property defense toolkit for Windows (`x86` / `x64`) native applications. It combines compile-time C++17 source transformations with a post-link Portable Executable (PE) hardener—without requiring external packers or runtime dependencies.

The framework is organized into two primary components:

| Component | Artifact | Purpose |
| :--- | :--- | :--- |
| **CLI Hardener** | `fyb.exe` | Post-link PE32/PE32+ inspector, patcher, and section hardener. |
| **Protection SDK** | `fyb.lib` & `include/fyb/` | Compile-time string/blob encryption, MBA, CFF, anti-debug, and secure storage. |

---

## Legal & Authorized Use

> [!IMPORTANT]
> **Fyb-obfuscation** is developed strictly for **legitimate software protection**, **intellectual property defense**, **DRM/licensing enforcement**, and **authorized security research**.
>
> - Use this software **only** on binaries, source code, and systems that you own or have explicit written authorization to protect or test.
> - The authors and contributors assume no liability for misuse, unauthorized binary modification, or any damages resulting from the use of this software.
> - Licensed under the **Apache License, Version 2.0** (see [`LICENSE`](LICENSE)).

---

## Table of Contents

- [Core Architecture](#core-architecture)
- [PE Hardening Passes](#pe-hardening-passes)
- [CLI Usage](#cli-usage)
- [SDK Integration](#sdk-integration)
- [Project Structure](#project-structure)
- [Building from Source](#building-from-source)
- [License](#license)

---

## Core Architecture

### 1. In-Place OEP Encryption & Section Hardening
- **OEP Prologue Encryption (`--ep-crypt`)**: Encrypts the Original Entry Point (`OEP`) prologue bytes (16–32 bytes) in-place using an arithmetic rolling cipher keyed by the image digest, avoiding full-binary compression spikes.
- **Dedicated `.fyb` Stub Section**: Injects an executable `.fyb` section (`0x60000020`) containing the runtime verification stub and `FybSealHeader` metadata (`FYB!` magic `0x21425946`, integrity token, OEP RVA, profile mask, and 64-bit 8-round image digest).

### 2. Cryptographic Primitives
- **Authenticated Stream Cipher (`StreamCipher`)**: 16-word (64-byte) ARX state machine with 256-bit key, 96-bit nonce, 64-bit block counter, 12 unrolled quarter-round passes, and an 8-byte split-mix MAC tag.
- **Forward-Stepping Key Schedule (`KeyRatchet`)**: One-way key progression across epochs so compromised future states cannot recover prior keys:
  $$\text{State}_{E+1} = \text{Mix64}\left(\text{State}_E \oplus \text{Digest64}(\text{Context}) + E \cdot \phi\right)$$
- **Shannon Entropy Shaping (`EntropyShaper`)**: Interleaves deterministic padding bytes at configurable cadences to keep `.text` entropy within realistic bounds (`6.2`–`6.6` bits/byte).
- **Compile-Time Encryption (`CtString`, `CtBlob`)**: Evaluated at compile time via `constexpr` index sequences and FNV-1a seeds derived from `__FILE__`, `__LINE__`, and literal length.

### 3. Anti-Analysis & Control Flow Protection
- **Mixed Boolean-Arithmetic (`mba.h`)**: Algebraic bitwise equivalents for `add`, `sub`, `xor`, `and`, `or`, and volatile-fenced `opaque_true` / `opaque_false` predicates.
- **Control-Flow Flattening (`StateDispatcher`)**: Converts structured control flow into an MBA-masked `switch` state machine.
- **Dynamic PEB Import Resolution (`peb_import.h`)**: Resolves APIs via `PEB->Ldr->InMemoryOrderModuleList` and compile-time 32-bit case-insensitive export hashes (`hash_ci32`), keeping sensitive imports out of the IAT.

---

## PE Hardening Passes

| Pass | CLI Flag | Mechanism |
| :--- | :--- | :--- |
| **PEB BeingDebugged** | `--peb-debug` | Inspects `PEB.BeingDebugged` at offset `0x02`. |
| **PEB NtGlobalFlag** | `--nt-global` | Checks `NtGlobalFlag` (`0xBC` x64 / `0x68` x86) for debug heap flags (`0x70`). |
| **ProcessHeap ForceFlags** | `--heap-flags` | Reads `ProcessHeap->ForceFlags` to detect hidden debugger attachments. |
| **KUSER_SHARED_DATA** | `--kuser-kd` | Checks `0x7FFE02D4` (`KdDebuggerEnabled`) for kernel-mode debugging. |
| **RDTSC Delta Probe** | `--rdtsc` | Measures cycle deltas across the stub prologue to detect single-stepping. |
| **OEP Code Crypt** | `--ep-crypt` | Encrypts the entry point prologue in-place and restores it at runtime. |
| **Opaque Predicate Stub** | `--poly-stub` | Emits misaligned opcodes behind opaque branches to disrupt linear disassembly. |
| **Import Scrubbing** | `--iat-scrub` | Clears `TimeDateStamp` / `ForwarderChain` in `IMAGE_IMPORT_DESCRIPTOR` and unlinks bound imports. |
| **Metadata Stripping** | `--strip-meta` | Clears MSVC Rich Header signatures, `IMAGE_DIRECTORY_ENTRY_DEBUG`, and COFF symbol tables. |
| **Stream Seal** | `--seal` | Signs the `.fyb` section and recalculates the PE image checksum. |

---

## CLI Usage

### Interactive Mode

```bat
fyb.exe
fyb.exe target.exe
```

### Headless & Batch Mode

```bat
fyb.exe --inspect target.exe
fyb.exe --in app.exe --out app_fyb.exe --preset all
fyb.exe --in app.exe --out app_stealth.exe --preset stealth
fyb.exe --in app.exe --out app_custom.exe --rdtsc off --kuser-kd off --ep-crypt on
```

---

## SDK Integration

Link against `fyb.lib` and include `fyb/fyb.h`:

```cpp
#include "fyb/fyb.h"
#include <windows.h>
#include <iostream>

FYB_STR_DEF(kSecretEndpoint, "https://api.internal.network/v1/auth");
FYB_BLOB_DEF(kSignKey, 0x46, 0x79, 0x62, 0x9E, 0x37, 0x79, 0xB9, 0x7F);

int main() {
    std::string endpoint = kSecretEndpoint.str();

    fyb::u32 v1 = FYB_INT(0x10A0u);
    fyb::u32 v2 = FYB_INT(0x0240u);
    fyb::u32 res = fyb::mba_add(v1, v2);

    using GetProcessIdFn = DWORD(WINAPI*)();
    auto pfnGetPid = FYB_RESOLVE(GetProcessIdFn, L"kernel32.dll", "GetCurrentProcessId");

    if (pfnGetPid && fyb::opaque_true(res)) {
        std::cout << "PID: " << pfnGetPid() << " | Target: " << endpoint << "\n";
    }

    return 0;
}
```

---

## Project Structure

```text
Fyb-obfuscation/
├── include/fyb/
│   ├── fyb.h
│   ├── core/          (anti_debug, cff, fence, hash, mba, mem_guard, peb_import, types)
│   ├── crypto/        (ct_crypt, entropy_shaper, key_ratchet, stream_cipher)
│   ├── pe/            (pe_hardener)
│   └── vault/         (asset_pack, secret_store)
├── src/
│   ├── cli/           (main.cpp)
│   ├── core/
│   ├── crypto/
│   ├── pe/
│   └── vault/
├── examples/          (sdk_demo.cpp, license_guard_demo.cpp)
├── CMakeLists.txt
├── Fyb-obfuscation.sln
├── build.bat
└── LICENSE
```

---

## Building from Source

### MSVC Build Script

```bat
build.bat Release
build.bat Debug
```

### Visual Studio IDE

Open `Fyb-obfuscation.sln` and build the `x64` / `Release` configuration.

### CMake

```bat
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
```

---

## License

Copyright 2026 **BOZO**.

Licensed under the **Apache License, Version 2.0**. See [`LICENSE`](LICENSE) for the full license text.
