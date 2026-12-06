# Changelog

All notable changes to **Fyb-obfuscation** are documented in this file.

## [2.1.0] - 2026-12-05

### Added
- Post-link PE32/PE32+ (`x86` / `x64`) hardener (`fyb.exe`) with interactive TUI and headless CLI modes.
- In-place OEP prologue encryption (`--ep-crypt`) and `.fyb` stub section injection (`--seal`).
- Anti-debug probes: `PEB.BeingDebugged`, `NtGlobalFlag`, `ProcessHeap->ForceFlags`, `KUSER_SHARED_DATA`, and `RDTSC` delta checks.
- C++17 Protection SDK (`fyb.lib` & `include/fyb/`): compile-time string/blob encryption, MBA arithmetic, opaque predicates, control-flow flattening (`StateDispatcher`), and hash-based PEB export resolution.
- Authenticated `StreamCipher`, `KeyRatchet`, `EntropyShaper`, `SecretStore`, and `AssetPack`.
- Apache License 2.0, legal/authorized-use documentation, and GitHub Actions CI/Release workflows.
