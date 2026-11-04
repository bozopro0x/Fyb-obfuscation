#include "fyb/pe/pe_hardener.h"
#include "fyb/core/hash.h"
#include "fyb/core/mba.h"
#include "fyb/crypto/stream_cipher.h"
#include "fyb/crypto/entropy_shaper.h"
#include <fstream>
#include <filesystem>
#include <cstring>
#include <algorithm>

namespace fyb {

namespace {

#pragma pack(push, 1)

struct DosHdr {
    u16 e_magic;
    u16 e_cblp;
    u16 e_cp;
    u16 e_crlc;
    u16 e_cparhdr;
    u16 e_minalloc;
    u16 e_maxalloc;
    u16 e_ss;
    u16 e_sp;
    u16 e_csum;
    u16 e_ip;
    u16 e_cs;
    u16 e_lfarlc;
    u16 e_ovno;
    u16 e_res[4];
    u16 e_oemid;
    u16 e_oeminfo;
    u16 e_res2[10];
    i32 e_lfanew;
};

struct CoffHdr {
    u16 Machine;
    u16 NumberOfSections;
    u32 TimeDateStamp;
    u32 PointerToSymbolTable;
    u32 NumberOfSymbols;
    u16 SizeOfOptionalHeader;
    u16 Characteristics;
};

struct DataDir {
    u32 VirtualAddress;
    u32 Size;
};

struct OptHdr32 {
    u16     Magic;
    u8      MajorLinkerVersion;
    u8      MinorLinkerVersion;
    u32     SizeOfCode;
    u32     SizeOfInitializedData;
    u32     SizeOfUninitializedData;
    u32     AddressOfEntryPoint;
    u32     BaseOfCode;
    u32     BaseOfData;
    u32     ImageBase;
    u32     SectionAlignment;
    u32     FileAlignment;
    u16     MajorOperatingSystemVersion;
    u16     MinorOperatingSystemVersion;
    u16     MajorImageVersion;
    u16     MinorImageVersion;
    u16     MajorSubsystemVersion;
    u16     MinorSubsystemVersion;
    u32     Win32VersionValue;
    u32     SizeOfImage;
    u32     SizeOfHeaders;
    u32     CheckSum;
    u16     Subsystem;
    u16     DllCharacteristics;
    u32     SizeOfStackReserve;
    u32     SizeOfStackCommit;
    u32     SizeOfHeapReserve;
    u32     SizeOfHeapCommit;
    u32     LoaderFlags;
    u32     NumberOfRvaAndSizes;
    DataDir DataDirectory[16];
};

struct OptHdr64 {
    u16     Magic;
    u8      MajorLinkerVersion;
    u8      MinorLinkerVersion;
    u32     SizeOfCode;
    u32     SizeOfInitializedData;
    u32     SizeOfUninitializedData;
    u32     AddressOfEntryPoint;
    u32     BaseOfCode;
    u64     ImageBase;
    u32     SectionAlignment;
    u32     FileAlignment;
    u16     MajorOperatingSystemVersion;
    u16     MinorOperatingSystemVersion;
    u16     MajorImageVersion;
    u16     MinorImageVersion;
    u16     MajorSubsystemVersion;
    u16     MinorSubsystemVersion;
    u32     Win32VersionValue;
    u32     SizeOfImage;
    u32     SizeOfHeaders;
    u32     CheckSum;
    u16     Subsystem;
    u16     DllCharacteristics;
    u64     SizeOfStackReserve;
    u64     SizeOfStackCommit;
    u64     SizeOfHeapReserve;
    u64     SizeOfHeapCommit;
    u32     LoaderFlags;
    u32     NumberOfRvaAndSizes;
    DataDir DataDirectory[16];
};

struct SecHdr {
    char Name[8];
    u32  VirtualSize;
    u32  VirtualAddress;
    u32  SizeOfRawData;
    u32  PointerToRawData;
    u32  PointerToRelocations;
    u32  PointerToLinenumbers;
    u16  NumberOfRelocations;
    u16  NumberOfLinenumbers;
    u32  Characteristics;
};

struct ImportDesc {
    u32 OriginalFirstThunk;
    u32 TimeDateStamp;
    u32 ForwarderChain;
    u32 Name;
    u32 FirstThunk;
};

struct RelocBlock {
    u32 VirtualAddress;
    u32 SizeOfBlock;
};

struct FybSealHeader {
    u32 magic;
    u32 guard_token;
    u32 original_ep_rva;
    u32 encrypted_ep_len;
    u32 ep_cipher_key;
    u32 profile_bits;
    u64 image_digest;
    u32 payload_bytes;
    u32 reserved;
};

#pragma pack(pop)

constexpr u16 SIG_MZ          = 0x5A4Du;
constexpr u32 SIG_PE          = 0x00004550u;
constexpr u16 MAGIC_PE32      = 0x010Bu;
constexpr u16 MAGIC_PE64      = 0x020Bu;
constexpr u16 ARCH_I386       = 0x014Cu;
constexpr u16 ARCH_AMD64      = 0x8664u;

constexpr u32 SCN_CODE        = 0x00000020u;
constexpr u32 SCN_INIT_DATA   = 0x00000040u;
constexpr u32 SCN_MEM_EXEC    = 0x20000000u;
constexpr u32 SCN_MEM_READ    = 0x40000000u;
constexpr u32 SCN_MEM_WRITE   = 0x80000000u;

constexpr u32 FYB_SEAL_MAGIC  = 0x21425946u;
constexpr u32 FYB_GUARD_PLAIN = 0x5F425946u;
constexpr u32 FYB_GUARD_MASK  = 0xA53C9E71u;

u32 align_up(u32 v, u32 a) noexcept {
    if (a == 0) return v;
    return (v + a - 1u) & ~(a - 1u);
}

void emit_bytes(ByteVec& b, const void* src, usize n) {
    const u8* p = static_cast<const u8*>(src);
    b.insert(b.end(), p, p + n);
}

void emit_u8(ByteVec& b, u8 v) {
    b.push_back(v);
}

void emit_u32(ByteVec& b, u32 v) {
    b.push_back(static_cast<u8>(v & 0xFFu));
    b.push_back(static_cast<u8>((v >> 8) & 0xFFu));
    b.push_back(static_cast<u8>((v >> 16) & 0xFFu));
    b.push_back(static_cast<u8>((v >> 24) & 0xFFu));
}

bool detect_rich_header(const ByteVec& img, i32 lfanew) noexcept {
    if (lfanew <= 0x80 || static_cast<usize>(lfanew) > img.size()) {
        return false;
    }
    for (i32 i = 0x80; i + 4 <= lfanew; ++i) {
        if (img[i] == 'R' && img[i + 1] == 'i' && img[i + 2] == 'c' && img[i + 3] == 'h') {
            return true;
        }
    }
    return false;
}

usize rva_to_file_off(const SecHdr* secs, u16 count, u32 rva, usize file_len, u16* out_sec_idx = nullptr) noexcept {
    for (u16 i = 0; i < count; ++i) {
        u32 va = secs[i].VirtualAddress;
        u32 span = std::max(secs[i].VirtualSize, secs[i].SizeOfRawData);
        if (rva >= va && rva < va + span) {
            usize off = static_cast<usize>(secs[i].PointerToRawData) + (rva - va);
            if (off < file_len) {
                if (out_sec_idx) *out_sec_idx = i;
                return off;
            }
        }
    }
    return 0;
}

u32 pack_profile_bits(const HardenerProfile& p) noexcept {
    u32 f = 0;
    if (p.peb_debug_flag)    f |= (1u << 0);
    if (p.nt_global_flag)    f |= (1u << 1);
    if (p.heap_flags_guard)  f |= (1u << 2);
    if (p.kuser_kd_check)    f |= (1u << 3);
    if (p.rdtsc_delta_probe) f |= (1u << 4);
    if (p.ep_code_crypt)     f |= (1u << 5);
    if (p.mba_stub_poly)     f |= (1u << 6);
    if (p.iat_scrub)         f |= (1u << 7);
    if (p.strip_headers)     f |= (1u << 8);
    if (p.fyb_seal_block)    f |= (1u << 9);
    return f;
}

unsigned count_enabled_passes(const HardenerProfile& p) noexcept {
    unsigned c = 0;
    if (p.peb_debug_flag)    ++c;
    if (p.nt_global_flag)    ++c;
    if (p.heap_flags_guard)  ++c;
    if (p.kuser_kd_check)    ++c;
    if (p.rdtsc_delta_probe) ++c;
    if (p.ep_code_crypt)     ++c;
    if (p.mba_stub_poly)     ++c;
    if (p.iat_scrub)         ++c;
    if (p.strip_headers)     ++c;
    if (p.fyb_seal_block)    ++c;
    return c;
}

bool has_reloc_overlap(const ByteVec& img, const SecHdr* secs, u16 sec_count,
                       const DataDir& reloc_dir, u32 start_rva, u32 len) noexcept {
    if (reloc_dir.VirtualAddress == 0 || reloc_dir.Size < sizeof(RelocBlock)) {
        return false;
    }
    usize off = rva_to_file_off(secs, sec_count, reloc_dir.VirtualAddress, img.size());
    if (off == 0 || off + reloc_dir.Size > img.size()) {
        return true;
    }

    u32 parsed = 0;
    while (parsed + sizeof(RelocBlock) <= reloc_dir.Size) {
        const auto* blk = reinterpret_cast<const RelocBlock*>(img.data() + off + parsed);
        if (blk->SizeOfBlock < sizeof(RelocBlock) || parsed + blk->SizeOfBlock > reloc_dir.Size) {
            break;
        }
        u32 entries = (blk->SizeOfBlock - sizeof(RelocBlock)) / sizeof(u16);
        const u16* items = reinterpret_cast<const u16*>(img.data() + off + parsed + sizeof(RelocBlock));
        for (u32 i = 0; i < entries; ++i) {
            u16 type = items[i] >> 12;
            u16 page_off = items[i] & 0x0FFFu;
            if (type != 0) {
                u32 fix_rva = blk->VirtualAddress + page_off;
                if (fix_rva + 8 > start_rva && fix_rva < start_rva + len) {
                    return true;
                }
            }
        }
        parsed += blk->SizeOfBlock;
    }
    return false;
}

u32 select_ep_crypt_span(const ByteVec& img, const SecHdr* secs, u16 sec_count,
                         const DataDir* dirs, u32 num_dirs, u32 ep_rva) noexcept {
    u16 ep_sec = 0;
    usize ep_off = rva_to_file_off(secs, sec_count, ep_rva, img.size(), &ep_sec);
    if (ep_off == 0) {
        return 0;
    }

    const SecHdr& sh = secs[ep_sec];
    u32 offset_in_sec = ep_rva - sh.VirtualAddress;
    if (offset_in_sec >= sh.SizeOfRawData) {
        return 0;
    }

    u32 avail = sh.SizeOfRawData - offset_in_sec;
    u32 span = std::min<u32>(avail, 32u);
    if (span < 16u || ep_off + span > img.size()) {
        return 0;
    }

    if (img[ep_off] == 0xE9u || (img[ep_off] == 0xFFu && img[ep_off + 1] == 0x25u)) {
        return 0;
    }

    for (u32 d = 0; d < num_dirs && d < 16; ++d) {
        if (dirs[d].VirtualAddress != 0 && dirs[d].Size != 0) {
            u32 d_start = dirs[d].VirtualAddress;
            u32 d_end = d_start + dirs[d].Size;
            if (ep_rva < d_end && ep_rva + span > d_start) {
                return 0;
            }
        }
    }

    if (num_dirs > 5) {
        if (has_reloc_overlap(img, secs, sec_count, dirs[5], ep_rva, span)) {
            return 0;
        }
    }

    return span;
}

void encrypt_ep_in_place(u8* buf, u32 len, u32 key32) noexcept {
    u32 k = key32;
    for (u32 i = 0; i < len; ++i) {
        buf[i] ^= static_cast<u8>(k & 0xFFu);
        k = (k >> 5) | (k << 27);
        k += 0x9E3779B9u;
    }
}

ByteVec assemble_x64_stub(const HardenerProfile& prof,
                          u32 stub_rva,
                          u32 seal_hdr_off,
                          u32 original_ep_rva,
                          u32 crypt_len,
                          u32 crypt_key32) {
    ByteVec c;
    c.reserve(320);

    emit_u8(c, 0x50);
    emit_u8(c, 0x51);
    emit_u8(c, 0x52);
    emit_u8(c, 0x57);
    emit_u8(c, 0x41); emit_u8(c, 0x50);

    emit_u8(c, 0x45); emit_u8(c, 0x31); emit_u8(c, 0xC0);

    if (prof.mba_stub_poly) {
        const u8 poly1[] = {
            0x31, 0xC0,
            0x74, 0x02,
            0xE8, 0xFF
        };
        emit_bytes(c, poly1, sizeof(poly1));
    }

    if (prof.peb_debug_flag) {
        const u8 seq[] = {
            0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00,
            0x0F, 0xB6, 0x48, 0x02,
            0x41, 0x09, 0xC8
        };
        emit_bytes(c, seq, sizeof(seq));
    }

    if (prof.nt_global_flag) {
        const u8 seq[] = {
            0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00,
            0x8B, 0x88, 0xBC, 0x00, 0x00, 0x00,
            0x83, 0xE1, 0x70,
            0x41, 0x09, 0xC8
        };
        emit_bytes(c, seq, sizeof(seq));
    }

    if (prof.heap_flags_guard) {
        const u8 seq[] = {
            0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00,
            0x48, 0x8B, 0x40, 0x30,
            0x8B, 0x48, 0x74,
            0x85, 0xC9,
            0x0F, 0x95, 0xC1,
            0x0F, 0xB6, 0xC9,
            0x41, 0x09, 0xC8
        };
        emit_bytes(c, seq, sizeof(seq));
    }

    if (prof.kuser_kd_check) {
        const u8 seq[] = {
            0xB8, 0xD4, 0x02, 0xFE, 0x7F,
            0x0F, 0xB6, 0x08,
            0x83, 0xE1, 0x03,
            0x41, 0x09, 0xC8
        };
        emit_bytes(c, seq, sizeof(seq));
    }

    if (prof.rdtsc_delta_probe) {
        const u8 seq[] = {
            0x0F, 0x31,
            0x48, 0xC1, 0xE2, 0x20,
            0x48, 0x09, 0xD0,
            0x48, 0x89, 0xC1,
            0x0F, 0x31,
            0x48, 0xC1, 0xE2, 0x20,
            0x48, 0x09, 0xD0,
            0x48, 0x29, 0xC8,
            0x48, 0x3D, 0x00, 0x00, 0x18, 0x00,
            0x0F, 0x97, 0xC1,
            0x0F, 0xB6, 0xC9,
            0x41, 0x09, 0xC8
        };
        emit_bytes(c, seq, sizeof(seq));
    }

    if (prof.fyb_seal_block) {
        u32 next_off = static_cast<u32>(c.size()) + 7u;
        i32 disp = static_cast<i32>(seal_hdr_off + 4u) - static_cast<i32>(next_off);
        emit_u8(c, 0x48); emit_u8(c, 0x8D); emit_u8(c, 0x05);
        emit_u32(c, static_cast<u32>(disp));
        emit_u8(c, 0x8B); emit_u8(c, 0x08);
        emit_u8(c, 0x81); emit_u8(c, 0xF1);
        emit_u32(c, FYB_GUARD_MASK);
        emit_u8(c, 0x81); emit_u8(c, 0xF9);
        emit_u32(c, FYB_GUARD_PLAIN);
        const u8 tail[] = {
            0x0F, 0x95, 0xC1,
            0x0F, 0xB6, 0xC9,
            0x41, 0x09, 0xC8
        };
        emit_bytes(c, tail, sizeof(tail));
    }

    if (prof.ep_code_crypt && crypt_len > 0) {
        u32 lea_end_rva = stub_rva + static_cast<u32>(c.size()) + 7u;
        i32 disp_to_oep = static_cast<i32>(original_ep_rva) - static_cast<i32>(lea_end_rva);
        emit_u8(c, 0x48); emit_u8(c, 0x8D); emit_u8(c, 0x3D);
        emit_u32(c, static_cast<u32>(disp_to_oep));

        emit_u8(c, 0xB9);
        emit_u32(c, crypt_len);

        emit_u8(c, 0xBA);
        emit_u32(c, crypt_key32);

        emit_u8(c, 0x44); emit_u8(c, 0x31); emit_u8(c, 0xC2);

        const u8 dec_loop[] = {
            0x30, 0x17,
            0xC1, 0xCA, 0x05,
            0x81, 0xC2, 0xB9, 0x79, 0x37, 0x9E,
            0x48, 0xFF, 0xC7,
            0xFF, 0xC9,
            0x75, 0xEE
        };
        emit_bytes(c, dec_loop, sizeof(dec_loop));
    }

    if (prof.mba_stub_poly) {
        const u8 poly2[] = {
            0x45, 0x85, 0xC0,
            0x74, 0x02,
            0xEB, 0xFF
        };
        emit_bytes(c, poly2, sizeof(poly2));
    }

    const u8 epilogue[] = {
        0x45, 0x85, 0xC0,
        0x41, 0x58,
        0x5F,
        0x5A,
        0x59,
        0x58,
        0x74, 0x06,
        0xB8, 0x0D, 0xF0, 0xAD, 0xBA,
        0xC3
    };
    emit_bytes(c, epilogue, sizeof(epilogue));

    u32 jmp_rva = stub_rva + static_cast<u32>(c.size());
    i32 rel_oep = static_cast<i32>(original_ep_rva) - static_cast<i32>(jmp_rva + 5u);
    emit_u8(c, 0xE9);
    emit_u32(c, static_cast<u32>(rel_oep));

    return c;
}

ByteVec assemble_x86_stub(const HardenerProfile& prof,
                          u32 stub_rva,
                          u32 original_ep_rva,
                          u32 crypt_len,
                          u32 crypt_key32) {
    ByteVec c;
    c.reserve(256);

    emit_u8(c, 0x50);
    emit_u8(c, 0x51);
    emit_u8(c, 0x52);
    emit_u8(c, 0x56);
    emit_u8(c, 0x57);

    emit_u8(c, 0x31); emit_u8(c, 0xF6);

    if (prof.mba_stub_poly) {
        const u8 poly[] = {
            0x31, 0xC0,
            0x74, 0x02,
            0xE8, 0xFF
        };
        emit_bytes(c, poly, sizeof(poly));
    }

    if (prof.peb_debug_flag) {
        const u8 seq[] = {
            0x64, 0xA1, 0x30, 0x00, 0x00, 0x00,
            0x0F, 0xB6, 0x48, 0x02,
            0x09, 0xCE
        };
        emit_bytes(c, seq, sizeof(seq));
    }

    if (prof.nt_global_flag) {
        const u8 seq[] = {
            0x64, 0xA1, 0x30, 0x00, 0x00, 0x00,
            0x8B, 0x48, 0x68,
            0x83, 0xE1, 0x70,
            0x09, 0xCE
        };
        emit_bytes(c, seq, sizeof(seq));
    }

    if (prof.heap_flags_guard) {
        const u8 seq[] = {
            0x64, 0xA1, 0x30, 0x00, 0x00, 0x00,
            0x8B, 0x40, 0x18,
            0x8B, 0x48, 0x44,
            0x85, 0xC9,
            0x0F, 0x95, 0xC1,
            0x0F, 0xB6, 0xC9,
            0x09, 0xCE
        };
        emit_bytes(c, seq, sizeof(seq));
    }

    if (prof.kuser_kd_check) {
        const u8 seq[] = {
            0xB8, 0xD4, 0x02, 0xFE, 0x7F,
            0x0F, 0xB6, 0x08,
            0x83, 0xE1, 0x03,
            0x09, 0xCE
        };
        emit_bytes(c, seq, sizeof(seq));
    }

    if (prof.rdtsc_delta_probe) {
        const u8 seq[] = {
            0x0F, 0x31,
            0x89, 0xC1,
            0x0F, 0x31,
            0x29, 0xC8,
            0x3D, 0x00, 0x00, 0x18, 0x00,
            0x0F, 0x97, 0xC1,
            0x0F, 0xB6, 0xC9,
            0x09, 0xCE
        };
        emit_bytes(c, seq, sizeof(seq));
    }

    if (prof.ep_code_crypt && crypt_len > 0) {
        emit_u8(c, 0xE8);
        emit_u32(c, 0);
        u32 pop_rva = stub_rva + static_cast<u32>(c.size());
        emit_u8(c, 0x5F);

        i32 delta_to_oep = static_cast<i32>(original_ep_rva) - static_cast<i32>(pop_rva);
        emit_u8(c, 0x81); emit_u8(c, 0xC7);
        emit_u32(c, static_cast<u32>(delta_to_oep));

        emit_u8(c, 0xB9);
        emit_u32(c, crypt_len);

        emit_u8(c, 0xBA);
        emit_u32(c, crypt_key32);

        emit_u8(c, 0x31); emit_u8(c, 0xF2);

        const u8 dec_loop[] = {
            0x30, 0x17,
            0xC1, 0xCA, 0x05,
            0x81, 0xC2, 0xB9, 0x79, 0x37, 0x9E,
            0xFF, 0xC7,
            0xFF, 0xC9,
            0x75, 0xEF
        };
        emit_bytes(c, dec_loop, sizeof(dec_loop));
    }

    const u8 epilogue[] = {
        0x85, 0xF6,
        0x5F,
        0x5E,
        0x5A,
        0x59,
        0x58,
        0x74, 0x06,
        0xB8, 0x0D, 0xF0, 0xAD, 0xBA,
        0xC3
    };
    emit_bytes(c, epilogue, sizeof(epilogue));

    u32 jmp_rva = stub_rva + static_cast<u32>(c.size());
    i32 rel_oep = static_cast<i32>(original_ep_rva) - static_cast<i32>(jmp_rva + 5u);
    emit_u8(c, 0xE9);
    emit_u32(c, static_cast<u32>(rel_oep));

    return c;
}

void scrub_import_metadata(ByteVec& img, const SecHdr* secs, u16 sec_count,
                           DataDir* dirs, u32 num_dirs) noexcept {
    if (num_dirs > 11) {
        dirs[11].VirtualAddress = 0;
        dirs[11].Size = 0;
    }
    if (num_dirs <= 1 || dirs[1].VirtualAddress == 0 || dirs[1].Size < sizeof(ImportDesc)) {
        return;
    }
    usize imp_off = rva_to_file_off(secs, sec_count, dirs[1].VirtualAddress, img.size());
    if (imp_off == 0) {
        return;
    }

    usize cursor = imp_off;
    while (cursor + sizeof(ImportDesc) <= img.size()) {
        auto* desc = reinterpret_cast<ImportDesc*>(img.data() + cursor);
        if (desc->OriginalFirstThunk == 0 && desc->Name == 0 && desc->FirstThunk == 0) {
            break;
        }
        desc->TimeDateStamp = 0;
        desc->ForwarderChain = 0;
        cursor += sizeof(ImportDesc);
    }
}

}

HardenerProfile HardenerProfile::all_enabled() noexcept {
    return HardenerProfile{true, true, true, true, true, true, true, true, true, true};
}

HardenerProfile HardenerProfile::all_disabled() noexcept {
    return HardenerProfile{false, false, false, false, false, false, false, false, false, false};
}

HardenerProfile HardenerProfile::stealth_preset() noexcept {
    return HardenerProfile{true, true, true, false, false, true, true, true, true, true};
}

u32 PeHardener::compute_pe_checksum(const u8* data, usize len, usize checksum_offset) noexcept {
    u64 sum = 0;
    usize words = len / 2;
    const u16* p = reinterpret_cast<const u16*>(data);
    usize skip_word0 = checksum_offset / 2;
    usize skip_word1 = skip_word0 + 1;

    for (usize i = 0; i < words; ++i) {
        if (i == skip_word0 || i == skip_word1) {
            continue;
        }
        sum += p[i];
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    if (len & 1u) {
        sum += data[len - 1];
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    sum = (sum & 0xFFFFu) + (sum >> 16);
    return static_cast<u32>(sum + len);
}

std::string PeHardener::default_output_path(const std::string& input_path) {
    std::filesystem::path p(input_path);
    std::filesystem::path stem = p.stem();
    std::filesystem::path ext = p.extension();
    if (ext.empty()) {
        ext = ".exe";
    }
    std::filesystem::path out_file = stem.string() + "_fyb" + ext.string();
    return (p.parent_path() / out_file).string();
}

PeInspection PeHardener::inspect(const std::string& path) {
    PeInspection info{};
    info.file_path = path;

    std::error_code ec;
    std::filesystem::path fs_path(path);
    info.file_name = fs_path.filename().string();

    if (!std::filesystem::exists(fs_path, ec) || !std::filesystem::is_regular_file(fs_path, ec)) {
        info.error_reason = "Target path does not exist or is not a regular file.";
        return info;
    }

    std::ifstream in(fs_path, std::ios::binary | std::ios::ate);
    if (!in) {
        info.error_reason = "Cannot open file for reading.";
        return info;
    }

    std::streamsize sz = in.tellg();
    if (sz < static_cast<std::streamsize>(sizeof(DosHdr) + sizeof(CoffHdr) + 4)) {
        info.error_reason = "File is smaller than minimum PE header size.";
        return info;
    }

    info.file_size = static_cast<usize>(sz);
    ByteVec buf(info.file_size);
    in.seekg(0, std::ios::beg);
    if (!in.read(reinterpret_cast<char*>(buf.data()), sz)) {
        info.error_reason = "Read error while loading PE image.";
        return info;
    }

    const auto* dos = reinterpret_cast<const DosHdr*>(buf.data());
    if (dos->e_magic != SIG_MZ || dos->e_lfanew <= 0 ||
        static_cast<usize>(dos->e_lfanew) + 4 + sizeof(CoffHdr) > buf.size()) {
        info.error_reason = "Missing MZ magic or out-of-range e_lfanew offset.";
        return info;
    }

    u32 pe_magic = *reinterpret_cast<const u32*>(buf.data() + dos->e_lfanew);
    if (pe_magic != SIG_PE) {
        info.error_reason = "Invalid NT PE header signature.";
        return info;
    }

    const auto* coff = reinterpret_cast<const CoffHdr*>(buf.data() + dos->e_lfanew + 4);
    info.machine = coff->Machine;
    info.section_count = coff->NumberOfSections;

    usize opt_off = static_cast<usize>(dos->e_lfanew) + 4 + sizeof(CoffHdr);
    if (opt_off + coff->SizeOfOptionalHeader > buf.size() || coff->SizeOfOptionalHeader < 2) {
        info.error_reason = "Malformed Optional Header.";
        return info;
    }

    u16 opt_magic = *reinterpret_cast<const u16*>(buf.data() + opt_off);
    if (opt_magic == MAGIC_PE64 && coff->Machine == ARCH_AMD64) {
        if (coff->SizeOfOptionalHeader < sizeof(OptHdr64)) {
            info.error_reason = "Truncated PE32+ Optional Header.";
            return info;
        }
        const auto* opt64 = reinterpret_cast<const OptHdr64*>(buf.data() + opt_off);
        info.is_64bit      = true;
        info.entry_rva     = opt64->AddressOfEntryPoint;
        info.image_base    = opt64->ImageBase;
        info.subsystem     = opt64->Subsystem;
        info.checksum      = opt64->CheckSum;
        info.has_imports   = (opt64->NumberOfRvaAndSizes > 1 && opt64->DataDirectory[1].VirtualAddress != 0);
        info.has_debug_dir = (opt64->NumberOfRvaAndSizes > 6 && opt64->DataDirectory[6].VirtualAddress != 0);
    } else if (opt_magic == MAGIC_PE32 && coff->Machine == ARCH_I386) {
        if (coff->SizeOfOptionalHeader < sizeof(OptHdr32)) {
            info.error_reason = "Truncated PE32 Optional Header.";
            return info;
        }
        const auto* opt32 = reinterpret_cast<const OptHdr32*>(buf.data() + opt_off);
        info.is_64bit      = false;
        info.entry_rva     = opt32->AddressOfEntryPoint;
        info.image_base    = opt32->ImageBase;
        info.subsystem     = opt32->Subsystem;
        info.checksum      = opt32->CheckSum;
        info.has_imports   = (opt32->NumberOfRvaAndSizes > 1 && opt32->DataDirectory[1].VirtualAddress != 0);
        info.has_debug_dir = (opt32->NumberOfRvaAndSizes > 6 && opt32->DataDirectory[6].VirtualAddress != 0);
    } else {
        info.error_reason = "Unsupported target architecture (x64 and x86 PE only).";
        return info;
    }

    usize sec_off = opt_off + coff->SizeOfOptionalHeader;
    if (sec_off + static_cast<usize>(coff->NumberOfSections) * sizeof(SecHdr) > buf.size()) {
        info.error_reason = "Section table exceeds image size.";
        return info;
    }

    const auto* secs = reinterpret_cast<const SecHdr*>(buf.data() + sec_off);
    for (u16 i = 0; i < coff->NumberOfSections; ++i) {
        if (std::strncmp(secs[i].Name, ".fyb", 4) == 0 ||
            std::strncmp(secs[i].Name, "bozo", 4) == 0) {
            info.has_fyb_section = true;
        }
        if ((secs[i].Characteristics & SCN_CODE) != 0 && info.text_entropy == 0.0) {
            if (secs[i].PointerToRawData + secs[i].SizeOfRawData <= buf.size() && secs[i].SizeOfRawData > 0) {
                info.text_entropy = EntropyShaper::measure_entropy(
                    buf.data() + secs[i].PointerToRawData, secs[i].SizeOfRawData);
            }
        }
    }

    info.has_rich_header = detect_rich_header(buf, dos->e_lfanew);
    info.valid = true;
    return info;
}

HardenerReport PeHardener::harden(const std::string& input_path,
                                  const std::string& output_path,
                                  const HardenerProfile& profile) {
    HardenerReport rep{};

    PeInspection info = inspect(input_path);
    if (!info.valid) {
        rep.message = info.error_reason;
        return rep;
    }
    if (info.has_fyb_section) {
        rep.message = "Binary already contains a .fyb section.";
        return rep;
    }

    std::error_code ec;
    if (std::filesystem::exists(output_path, ec) &&
        std::filesystem::equivalent(input_path, output_path, ec)) {
        rep.message = "Output file path cannot overwrite the source executable in place.";
        return rep;
    }

    std::ifstream in(input_path, std::ios::binary);
    if (!in) {
        rep.message = "Unable to open input executable.";
        return rep;
    }
    ByteVec img(info.file_size);
    if (!in.read(reinterpret_cast<char*>(img.data()), static_cast<std::streamsize>(info.file_size))) {
        rep.message = "Failed reading executable bytes.";
        return rep;
    }
    in.close();

    rep.source_bytes    = img.size();
    rep.original_ep_rva = info.entry_rva;
    rep.active_passes   = count_enabled_passes(profile);

    auto* dos = reinterpret_cast<DosHdr*>(img.data());
    auto* coff = reinterpret_cast<CoffHdr*>(img.data() + dos->e_lfanew + 4);
    usize opt_off = static_cast<usize>(dos->e_lfanew) + 4 + sizeof(CoffHdr);
    usize sec_table_off = opt_off + coff->SizeOfOptionalHeader;
    usize appended_sec_off = sec_table_off + static_cast<usize>(coff->NumberOfSections) * sizeof(SecHdr);

    u32 sec_align = 0x1000u;
    u32 file_align = 0x200u;
    u32 hdr_limit = 0;
    DataDir* dirs = nullptr;
    u32 num_dirs = 0;

    if (info.is_64bit) {
        auto* opt64 = reinterpret_cast<OptHdr64*>(img.data() + opt_off);
        sec_align  = opt64->SectionAlignment;
        file_align = opt64->FileAlignment;
        hdr_limit  = opt64->SizeOfHeaders;
        dirs       = opt64->DataDirectory;
        num_dirs   = opt64->NumberOfRvaAndSizes;
    } else {
        auto* opt32 = reinterpret_cast<OptHdr32*>(img.data() + opt_off);
        sec_align  = opt32->SectionAlignment;
        file_align = opt32->FileAlignment;
        hdr_limit  = opt32->SizeOfHeaders;
        dirs       = opt32->DataDirectory;
        num_dirs   = opt32->NumberOfRvaAndSizes;
    }

    if (appended_sec_off + sizeof(SecHdr) > hdr_limit) {
        rep.message = "Not enough slack space in PE header to insert .fyb section entry.";
        return rep;
    }

    auto* secs = reinterpret_cast<SecHdr*>(img.data() + sec_table_off);

    if (profile.strip_headers) {
        if (detect_rich_header(img, dos->e_lfanew)) {
            std::memset(img.data() + 0x80, 0, static_cast<usize>(dos->e_lfanew - 0x80));
        }
        if (num_dirs > 6 && dirs[6].VirtualAddress != 0 && dirs[6].Size != 0) {
            usize dbg_raw = rva_to_file_off(secs, coff->NumberOfSections, dirs[6].VirtualAddress, img.size());
            if (dbg_raw != 0 && dbg_raw + dirs[6].Size <= img.size()) {
                std::memset(img.data() + dbg_raw, 0, dirs[6].Size);
            }
            dirs[6].VirtualAddress = 0;
            dirs[6].Size = 0;
        }
        coff->PointerToSymbolTable = 0;
        coff->NumberOfSymbols = 0;
        coff->TimeDateStamp = 0;
    }

    if (profile.iat_scrub) {
        scrub_import_metadata(img, secs, coff->NumberOfSections, dirs, num_dirs);
    }

    u64 base_digest = digest64(img.data(), img.size());
    rep.image_digest = base_digest;

    u32 crypt_len = 0;
    u32 crypt_key32 = static_cast<u32>((base_digest ^ (base_digest >> 32)) | 0x01010101u);

    u16 oep_sec_idx = 0;
    usize oep_raw_off = rva_to_file_off(secs, coff->NumberOfSections, info.entry_rva, img.size(), &oep_sec_idx);

    if (profile.ep_code_crypt) {
        crypt_len = select_ep_crypt_span(img, secs, coff->NumberOfSections, dirs, num_dirs, info.entry_rva);
        if (crypt_len > 0 && oep_raw_off != 0) {
            encrypt_ep_in_place(img.data() + oep_raw_off, crypt_len, crypt_key32);
            secs[oep_sec_idx].Characteristics |= SCN_MEM_WRITE;
            rep.encrypted_ep_bytes = crypt_len;
        } else {
            crypt_len = 0;
        }
    }

    if (oep_raw_off != 0 && (profile.fyb_seal_block || profile.ep_code_crypt)) {
        std::memcpy(secs[oep_sec_idx].Name, "bozo\0\0\0\0", 8);
        secs[oep_sec_idx].Characteristics |= SCN_MEM_WRITE;
    }

    u32 max_va = hdr_limit;
    u32 max_raw = hdr_limit;
    for (u16 i = 0; i < coff->NumberOfSections; ++i) {
        u32 v_span = std::max(secs[i].VirtualSize, secs[i].SizeOfRawData);
        u32 v_end = secs[i].VirtualAddress + v_span;
        if (v_end > max_va) max_va = v_end;

        u32 r_end = secs[i].PointerToRawData + secs[i].SizeOfRawData;
        if (r_end > max_raw) max_raw = r_end;
    }

    u32 fyb_sec_rva = align_up(max_va, sec_align);
    u32 fyb_sec_raw = align_up(std::max(max_raw, static_cast<u32>(img.size())), file_align);

    if (img.size() < fyb_sec_raw) {
        img.resize(fyb_sec_raw, 0);
    }

    bool need_stub = profile.peb_debug_flag ||
                     profile.nt_global_flag ||
                     profile.heap_flags_guard ||
                     profile.kuser_kd_check ||
                     profile.rdtsc_delta_probe ||
                     profile.ep_code_crypt ||
                     profile.mba_stub_poly ||
                     profile.fyb_seal_block;

    constexpr u32 STUB_RESERVE = 384u;
    ByteVec sec_data(STUB_RESERVE, 0xCCu);

    if (need_stub) {
        ByteVec stub = info.is_64bit
            ? assemble_x64_stub(profile, fyb_sec_rva, STUB_RESERVE, info.entry_rva, crypt_len, crypt_key32)
            : assemble_x86_stub(profile, fyb_sec_rva, info.entry_rva, crypt_len, crypt_key32);
        std::memcpy(sec_data.data(), stub.data(), stub.size());
    }

    FybSealHeader seal{};
    seal.magic            = FYB_SEAL_MAGIC;
    seal.guard_token      = FYB_GUARD_PLAIN ^ FYB_GUARD_MASK;
    seal.original_ep_rva  = info.entry_rva;
    seal.encrypted_ep_len = crypt_len;
    seal.ep_cipher_key    = crypt_key32 ^ FYB_GUARD_MASK;
    seal.profile_bits     = pack_profile_bits(profile);
    seal.image_digest     = base_digest;
    seal.reserved         = 0;

    ByteVec seal_body;
    emit_bytes(seal_body, &seal, sizeof(seal));
    const char sig_tag[] = "Fyb-obfuscation | Owner: BOZO";
    emit_bytes(seal_body, sig_tag, sizeof(sig_tag));

    if (profile.fyb_seal_block) {
        MemGuard woven = EntropyShaper::weave(seal_body.data(), seal_body.size(), base_digest ^ 0x465942ULL);
        MemGuard key = StreamCipher::derive_default("FYB_MASTER_SEAL_KEY_V2", StreamCipher::KEY_BYTES);
        StreamCipher cipher(key, 12);
        MemGuard enc = cipher.seal(woven.data(), woven.size());
        seal_body = enc.copy_vec();
    }

    seal.payload_bytes = static_cast<u32>(seal_body.size());
    emit_bytes(sec_data, &seal, sizeof(seal));
    emit_bytes(sec_data, seal_body.data(), seal_body.size());

    u32 virt_sz = static_cast<u32>(sec_data.size());
    u32 raw_sz = align_up(virt_sz, file_align);
    sec_data.resize(raw_sz, 0);

    dos  = reinterpret_cast<DosHdr*>(img.data());
    coff = reinterpret_cast<CoffHdr*>(img.data() + dos->e_lfanew + 4);
    secs = reinterpret_cast<SecHdr*>(img.data() + sec_table_off);

    SecHdr fyb_sec{};
    std::memcpy(fyb_sec.Name, ".fyb\0\0\0\0", 8);
    fyb_sec.VirtualSize     = virt_sz;
    fyb_sec.VirtualAddress  = fyb_sec_rva;
    fyb_sec.SizeOfRawData   = raw_sz;
    fyb_sec.PointerToRawData = fyb_sec_raw;
    fyb_sec.Characteristics = SCN_CODE | SCN_INIT_DATA | SCN_MEM_EXEC | SCN_MEM_READ;

    secs[coff->NumberOfSections] = fyb_sec;
    coff->NumberOfSections += 1;

    u32 updated_img_size = align_up(fyb_sec_rva + virt_sz, sec_align);

    if (info.is_64bit) {
        auto* opt64 = reinterpret_cast<OptHdr64*>(img.data() + opt_off);
        opt64->SizeOfImage = updated_img_size;
        if (need_stub) {
            opt64->AddressOfEntryPoint = fyb_sec_rva;
            rep.hardened_ep_rva = fyb_sec_rva;
        } else {
            rep.hardened_ep_rva = opt64->AddressOfEntryPoint;
        }
    } else {
        auto* opt32 = reinterpret_cast<OptHdr32*>(img.data() + opt_off);
        opt32->SizeOfImage = updated_img_size;
        if (need_stub) {
            opt32->AddressOfEntryPoint = fyb_sec_rva;
            rep.hardened_ep_rva = fyb_sec_rva;
        } else {
            rep.hardened_ep_rva = opt32->AddressOfEntryPoint;
        }
    }

    emit_bytes(img, sec_data.data(), sec_data.size());

    usize csum_off = opt_off + 64;
    u32 pe_csum = compute_pe_checksum(img.data(), img.size(), csum_off);
    if (info.is_64bit) {
        reinterpret_cast<OptHdr64*>(img.data() + opt_off)->CheckSum = pe_csum;
    } else {
        reinterpret_cast<OptHdr32*>(img.data() + opt_off)->CheckSum = pe_csum;
    }
    rep.pe_checksum = pe_csum;

    std::filesystem::path out_fs(output_path);
    if (out_fs.has_parent_path()) {
        std::filesystem::create_directories(out_fs.parent_path(), ec);
    }

    std::ofstream out(out_fs, std::ios::binary | std::ios::trunc);
    if (!out) {
        rep.message = "Unable to open output path for writing.";
        return rep;
    }
    if (!out.write(reinterpret_cast<const char*>(img.data()), static_cast<std::streamsize>(img.size()))) {
        rep.message = "Failed writing hardened image to disk.";
        return rep;
    }
    out.close();

    rep.ok           = true;
    rep.output_path  = output_path;
    rep.output_bytes = img.size();
    rep.message      = "Binary hardened.";
    return rep;
}

}

