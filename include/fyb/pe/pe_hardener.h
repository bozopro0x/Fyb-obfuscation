#pragma once

#include "fyb/core/types.h"
#include "fyb/core/anti_debug.h"
#include <string>
#include <vector>

namespace fyb {

struct HardenerProfile {
    bool peb_debug_flag{true};
    bool nt_global_flag{true};
    bool heap_flags_guard{true};
    bool kuser_kd_check{true};
    bool rdtsc_delta_probe{true};
    bool ep_code_crypt{true};
    bool mba_stub_poly{true};
    bool iat_scrub{true};
    bool strip_headers{true};
    bool fyb_seal_block{true};

    static HardenerProfile all_enabled() noexcept;
    static HardenerProfile all_disabled() noexcept;
    static HardenerProfile stealth_preset() noexcept;
};

struct PeInspection {
    bool        valid{false};
    std::string file_path;
    std::string file_name;
    usize       file_size{0};
    bool        is_64bit{false};
    u16         machine{0};
    u16         subsystem{0};
    u16         section_count{0};
    u32         entry_rva{0};
    u64         image_base{0};
    u32         checksum{0};
    double      text_entropy{0.0};
    bool        has_rich_header{false};
    bool        has_debug_dir{false};
    bool        has_imports{false};
    bool        has_fyb_section{false};
    std::string error_reason;
};

struct HardenerReport {
    bool        ok{false};
    std::string output_path;
    usize       source_bytes{0};
    usize       output_bytes{0};
    u32         original_ep_rva{0};
    u32         hardened_ep_rva{0};
    u32         encrypted_ep_bytes{0};
    u32         pe_checksum{0};
    u64         image_digest{0};
    unsigned    active_passes{0};
    std::string message;
};

class PeHardener {
public:
    static PeInspection inspect(const std::string& path);
    static HardenerReport harden(const std::string& input_path,
                                 const std::string& output_path,
                                 const HardenerProfile& profile);
    static std::string default_output_path(const std::string& input_path);
    static u32 compute_pe_checksum(const u8* data, usize len, usize checksum_offset) noexcept;
};

}

