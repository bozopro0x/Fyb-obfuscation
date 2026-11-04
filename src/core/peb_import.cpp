#include "fyb/core/peb_import.h"
#include "fyb/core/mba.h"

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winternl.h>
#endif

#if defined(_MSC_VER)
#include <intrin.h>
#endif

namespace fyb {

namespace {

#if defined(_WIN32)
struct FullLdrEntry {
    LIST_ENTRY     InLoadOrderLinks;
    LIST_ENTRY     InMemoryOrderLinks;
    LIST_ENTRY     InInitializationOrderLinks;
    PVOID          DllBase;
    PVOID          EntryPoint;
    ULONG          SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
};

u32 hash_unicode_span(const wchar_t* buf, u16 byte_len) noexcept {
    u32 h = 0x811C9DC5u;
    usize count = byte_len / sizeof(wchar_t);
    for (usize i = 0; i < count && buf[i] != L'\0'; ++i) {
        u16 c = static_cast<u16>(buf[i]);
        if (c >= L'A' && c <= L'Z') {
            c = static_cast<u16>(c + (L'a' - L'A'));
        }
        h ^= static_cast<u32>(c & 0xFFu);
        h = (h * 0x01000193u) ^ (h >> 13);
    }
    return h;
}
#endif

}

void* resolve_module_base(u32 module_hash) noexcept {
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
#if defined(_M_X64)
    PEB* peb = reinterpret_cast<PEB*>(__readgsqword(0x60));
#else
    PEB* peb = reinterpret_cast<PEB*>(__readfsdword(0x30));
#endif
    if (!peb || !peb->Ldr) {
        return nullptr;
    }

    LIST_ENTRY* head = &peb->Ldr->InMemoryOrderModuleList;
    LIST_ENTRY* curr = head->Flink;

    while (curr && curr != head) {
        auto* entry = CONTAINING_RECORD(curr, FullLdrEntry, InMemoryOrderLinks);
        if (entry->BaseDllName.Buffer && entry->BaseDllName.Length > 0) {
            u32 h = hash_unicode_span(entry->BaseDllName.Buffer, entry->BaseDllName.Length);
            if (mba_xor(h, module_hash) == 0) {
                return entry->DllBase;
            }
        }
        curr = curr->Flink;
    }
#else
    (void)module_hash;
#endif
    return nullptr;
}

void* resolve_peb_export(u32 module_hash, u32 proc_hash) noexcept {
#if defined(_WIN32)
    u8* base = static_cast<u8*>(resolve_module_base(module_hash));
    if (!base) {
        return nullptr;
    }

    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return nullptr;
    }

    auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return nullptr;
    }

    const auto& exp_dir_entry = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (exp_dir_entry.VirtualAddress == 0 || exp_dir_entry.Size == 0) {
        return nullptr;
    }

    auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(base + exp_dir_entry.VirtualAddress);
    const u32* names = reinterpret_cast<const u32*>(base + exp->AddressOfNames);
    const u32* funcs = reinterpret_cast<const u32*>(base + exp->AddressOfFunctions);
    const u16* ords  = reinterpret_cast<const u16*>(base + exp->AddressOfNameOrdinals);

    for (u32 i = 0; i < exp->NumberOfNames; ++i) {
        const char* fn_name = reinterpret_cast<const char*>(base + names[i]);
        if (mba_xor(hash_ci32(fn_name), proc_hash) == 0) {
            u16 ord = ords[i];
            u32 fn_rva = funcs[ord];
            if (fn_rva >= exp_dir_entry.VirtualAddress &&
                fn_rva < exp_dir_entry.VirtualAddress + exp_dir_entry.Size) {
                return nullptr;
            }
            return base + fn_rva;
        }
    }
#else
    (void)module_hash;
    (void)proc_hash;
#endif
    return nullptr;
}

}

