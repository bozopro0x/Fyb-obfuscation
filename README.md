# Fyb-obfuscation

C++17 compile-time obfuscation framework and post-link PE32/PE32+ (`x86` / `x64`) executable hardener for Windows binaries.

Created and authored by **BOZO**.

---

## Technical Architecture & Core Algorithms

`Fyb-obfuscation` is built to protect Windows binaries against static disassembly, symbolic execution, automated unpacking, and debugger attachment without relying on runtime dependencies or external packers. It is structured into two main components:

1. **`fyb.exe`**: Post-link Portable Executable (PE) hardener and patcher.
2. **`fyb.lib` / SDK Headers**: Header-only and compiled C++17 modules for source-level hardening.

---

### 1. In-Place Code Encryption & Section Hardening

* **OEP Prologue Encryption (`ep-code-crypt`)**:
  * Instead of wrapping the original code into a compressed virtual container that triggers high entropy alarms across the entire binary, `fyb.exe` calculates the available space at the Original Entry Point (`OEP`) inside the executable section.
  * Encrypts the entry prologue bytes (16 to 32 bytes) in-place using an arithmetic rolling cipher driven by the overall image digest.
  * Renames the primary execution section to `bozo` and marks it with appropriate flags.
  * When the process boots, the stub in the newly injected `.fyb` section executes first, performs integrity and anti-debugging checks, restores the prologue in memory, and jumps directly to the entry point.

* **Section Structure & Injection**:
  * Appends a dedicated `.fyb` section (characteristics `0x60000020` - `IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ`).
  * Emits an authentication seal block (`FybSealHeader`) containing:
    * Magic identifier: `0x21425946` (`FYB!`)
    * Integrity token: `0x5F425946 ^ 0xA53C9E71`
    * Original Entry Point RVA
    * Profile configuration bitmask
    * 64-bit 8-round mixed image digest

---

### 2. Cryptographic Algorithms & Primitives

* **Authenticated Stream Cipher (`StreamCipher`)**:
  * **Design**: 16-word (64-byte) ARX-based state machine inspired by ChaCha20/Salsa20 quarter-rounds (`Add-Rotate-Xor`).
  * **Parameters**: 256-bit key (`k[0..7]`), 96-bit randomized nonce (`n0, n1, n2`), and a 64-bit block counter.
  * **Rounds**: 12 unrolled quarter-round passes.
  * **Authentication**: Emits an 8-byte Message Authentication Code (MAC) tag calculated via a high-diffusion 64-bit split-mix function over the ciphertext.

* **Forward-Stepping Key Schedule (`KeyRatchet`)**:
  * One-way cryptographic ratchet for asset encryption.
  * At each epoch step $E$, the internal key state is transformed:
    $$\text{State}_{E+1} = \text{Mix64}\left(\text{State}_E \oplus \text{Digest64}(\text{Context}) + E \cdot \phi\right)$$
  * Past keys cannot be recovered from future states if compromised during execution.

* **Shannon Entropy Shaping (`EntropyShaper`)**:
  * High-entropy encrypted payloads normally trigger heuristic flags in scanner tools like Detect It Easy (DiE).
  * `EntropyShaper::weave` inserts pseudo-randomized padding bytes at configurable cadences (default: every 6 bytes) according to a deterministic filler seed, lowering the byte distribution variance and maintaining realistic `.text` entropy levels (between 6.2 and 6.6 bits/byte).

* **Compile-Time PRNG & Stream Cipher (`CtString`, `CtBlob`)**:
  * Evaluated entirely at compile time via `constexpr` index sequences.
  * Seeds are generated via a compile-time FNV-1a hash of `__FILE__`, `__LINE__`, and string length.
  * Each character is rotated and mixed through a multi-pass PRNG keystream.

---

### 3. Anti-Analysis, Opaque Predicates & Control Flow

* **Mixed Boolean-Arithmetic (MBA)**:
  * Replaces standard arithmetic operations with complex algebraic bitwise equivalents to defeat SMT solvers (such as Z3) and dynamic symbolic execution:
    * Addition: $x + y = (x \oplus y) + 2(x \land y)$
    * Subtraction: $x - y = (x \oplus y) - 2(\neg x \land y)$
    * XOR: $x \oplus y = (x \lor y) - (x \land y)$
    * AND: $x \land y = (x + y) - (x \lor y)$
    * OR: $x \lor y = (x \land \neg y) + y$
  * **Opaque Predicates (`opaque_true`, `opaque_false`)**: MBA identities evaluated with volatile memory barriers that the compiler cannot optimize away into constant values, forcing disassemblers into analyzing fake branches.

* **Control-Flow Flattening (`StateDispatcher`)**:
  * Transforms linear and nested control flow logic into a centralized, flattened `switch` state machine.
  * State transitions are masked using MBA operations and dynamic salt values, preventing static decompilers from reconstructing function graphs.

* **Dynamic PEB Import Resolution (`peb_import.h`)**:
  * Traverses the Thread Environment Block (`TEB`) via `gs:[0x60]` (`x64`) or `fs:[0x30]` (`x86`) to locate the Process Environment Block (`PEB`).
  * Walks the `InMemoryOrderModuleList` doubly linked list without calling `LoadLibraryA` or `GetModuleHandle`.
  * Parses Export Address Tables (EAT) and matches exported functions against compile-time 32-bit case-insensitive hashes (`hash_ci32`), completely eliminating plain-text API strings from the Import Address Table (`IAT`).

---

### 4. PE Hardening Passes

| Pass | Command Flag | Mechanism |
| :--- | :--- | :--- |
| **PEB BeingDebugged** | `--peb-debug` | Directly inspects byte at offset `0x02` of the PEB (`BeingDebugged`). |
| **PEB NtGlobalFlag** | `--nt-global` | Reads `NtGlobalFlag` (offset `0xBC` on x64, `0x68` on x86) for debugging heap flags (`0x70` = `FLG_HEAP_ENABLE_TAIL_CHECK \| FLG_HEAP_ENABLE_FREE_CHECK \| FLG_HEAP_VALIDATE_PARAMETERS`). |
| **ProcessHeap ForceFlags** | `--heap-flags` | Inspects `ProcessHeap->ForceFlags` (offset `0x74` on x64) to detect debuggers that bypass `BeingDebugged`. |
| **KUSER_SHARED_DATA** | `--kuser-kd` | Checks read-only user page `0x7FFE02D4` (`KdDebuggerEnabled`) for kernel-level debuggers. |
| **RDTSC Delta Probe** | `--rdtsc` | Measures elapsed clock cycles across the stub prologue to detect hardware breakpoints and hypervisor single-stepping. |
| **OEP Code Crypt** | `--ep-crypt` | In-place encryption of the original entry point instructions; dynamically restored at runtime. |
| **Opaque Predicate Stub** | `--poly-stub` | Injects misaligned opcodes (`0xE8`, `0xEB`) behind opaque conditional branches to desynchronize linear disassemblers. |
| **Import Scrubbing** | `--iat-scrub` | Clears `TimeDateStamp` and `ForwarderChain` fields in `IMAGE_IMPORT_DESCRIPTOR` structures and unlinks bound imports. |
| **Metadata Stripping** | `--strip-meta` | Clears MSVC `Rich Header` signatures between DOS and NT headers, wipes `IMAGE_DIRECTORY_ENTRY_DEBUG`, and zeroes COFF symbol tables. |
| **Stream Seal** | `--seal` | Signs the `.fyb` section, writes the author tag `Owner: BOZO`, and recalculates the PE image checksum. |

---

## Command-Line Usage (`fyb.exe`)

### Interactive TUI

Launch without arguments or with a target binary:

```bat
fyb.exe
fyb.exe target.exe
```

### Headless & Batch Modes

```bat
:: Inspect PE structure, sections, and Shannon entropy
fyb.exe --inspect target.exe

:: Apply all hardening passes
fyb.exe --in app.exe --out app_fyb.exe --preset all

:: Apply stealth preset (skips intrusive timing checks)
fyb.exe --in app.exe --out app_stealth.exe --preset stealth

:: Granular toggle options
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
    // 1. Compile-time decrypted string
    std::string endpoint = kSecretEndpoint.str();

    // 2. Mixed Boolean-Arithmetic computation
    fyb::u32 v1 = FYB_INT(0x10A0u);
    fyb::u32 v2 = FYB_INT(0x0240u);
    fyb::u32 res = fyb::mba_add(v1, v2);

    // 3. Dynamic API import by hash (no IAT entry)
    using GetProcessIdFn = DWORD(WINAPI*)();
    auto pfnGetPid = FYB_RESOLVE(GetProcessIdFn, L"kernel32.dll", "GetCurrentProcessId");

    if (pfnGetPid && fyb::opaque_true(res)) {
        std::cout << "PID: " << pfnGetPid() << " | Target: " << endpoint << "\n";
    }

    return 0;
}
```

---

## Building from Source

### Visual Studio 2022 / MSVC CLI

```bat
build.bat Release
build.bat Debug
```

### Visual Studio IDE

Open `Fyb-obfuscation.sln` and build the desired solution configuration (`x64` / `Release`).

### CMake

```bat
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
```

---

## License

MIT License — Copyright (c) 2026 **BOZO**. All rights reserved.
