#include "fyb/fyb.h"
#include <iostream>
#include <iomanip>
#include <string>
#include <sstream>
#include <filesystem>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

namespace {

struct Term {
    static constexpr const char* rst    = "\x1b[0m";
    static constexpr const char* bold   = "\x1b[1m";
    static constexpr const char* dim    = "\x1b[2m";
    static constexpr const char* blue   = "\x1b[38;5;75m";
    static constexpr const char* steel  = "\x1b[38;5;110m";
    static constexpr const char* green  = "\x1b[38;5;78m";
    static constexpr const char* red    = "\x1b[38;5;203m";
    static constexpr const char* amber  = "\x1b[38;5;215m";
    static constexpr const char* white  = "\x1b[97m";
    static constexpr const char* muted  = "\x1b[38;5;244m";
};

void init_console() {
#if defined(_WIN32)
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    if (out != INVALID_HANDLE_VALUE) {
        DWORD mode = 0;
        if (GetConsoleMode(out, &mode)) {
            SetConsoleMode(out, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        }
    }
    SetConsoleTitleA("Fyb-obfuscation | BOZO");
#endif
}

void wipe_screen() {
#if defined(_WIN32)
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    if (out != INVALID_HANDLE_VALUE) {
        CONSOLE_SCREEN_BUFFER_INFO csbi{};
        if (GetConsoleScreenBufferInfo(out, &csbi)) {
            DWORD total = csbi.dwSize.X * csbi.dwSize.Y;
            DWORD written = 0;
            COORD origin{0, 0};
            FillConsoleOutputCharacterA(out, ' ', total, origin, &written);
            FillConsoleOutputAttribute(out, csbi.wAttributes, total, origin, &written);
            SetConsoleCursorPosition(out, origin);
            return;
        }
    }
#endif
    std::cout << "\x1b[2J\x1b[H";
}

std::string strip_quotes(std::string s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n')) {
        s.erase(s.begin());
    }
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
        s.pop_back();
    }
    if (s.size() >= 2 && ((s.front() == '"' && s.back() == '"') || (s.front() == '\'' && s.back() == '\''))) {
        s = s.substr(1, s.size() - 2);
    }
    return s;
}

std::string hex_str(fyb::u64 v, int w = 8) {
    std::ostringstream os;
    os << "0x" << std::uppercase << std::hex << std::setw(w) << std::setfill('0') << v;
    return os.str();
}

std::string size_str(fyb::usize n) {
    std::ostringstream os;
    if (n >= 1024 * 1024) {
        os << std::fixed << std::setprecision(2) << (static_cast<double>(n) / (1024.0 * 1024.0)) << " MB (" << n << " B)";
    } else if (n >= 1024) {
        os << std::fixed << std::setprecision(2) << (static_cast<double>(n) / 1024.0) << " KB (" << n << " B)";
    } else {
        os << n << " B";
    }
    return os.str();
}

const char* subsystem_label(fyb::u16 sub) noexcept {
    switch (sub) {
        case 1:  return "Native";
        case 2:  return "Windows GUI";
        case 3:  return "Windows CUI";
        default: return "Other";
    }
}

void render_header() {
    std::string name   = FYB_STR("Fyb-obfuscation");
    std::string author = FYB_STR("BOZO");
    std::string ver    = fyb::FYB_VERSION;

    std::cout << Term::steel << "  +--------------------------------------------------------------------------+\n"
              << "  |  " << Term::bold << Term::white << name << Term::rst
              << Term::muted << "  v" << ver << "   |    PE32/PE32+ Binary Hardener   |  "
              << Term::bold << Term::blue << author << Term::rst
              << Term::steel << "   |\n"
              << "  +--------------------------------------------------------------------------+"
              << Term::rst << "\n";
}

void render_target_summary(const fyb::PeInspection& info, const std::string& out_path) {
    std::ostringstream ent;
    ent << std::fixed << std::setprecision(2) << info.text_entropy << " bits/B";

    std::cout << Term::muted << "  Input Binary : " << Term::white << info.file_name
              << Term::muted << " (" << info.file_path << ")\n"
              << Term::muted << "  Output Path  : " << Term::white << out_path << "\n"
              << Term::muted << "  Format       : " << Term::blue << (info.is_64bit ? "PE32+ (x86_64)" : "PE32 (i386)")
              << Term::muted << "  |  Subsystem: " << Term::white << subsystem_label(info.subsystem)
              << Term::muted << "  |  Size: " << Term::white << size_str(info.file_size) << "\n"
              << Term::muted << "  Entry RVA    : " << Term::amber << hex_str(info.entry_rva, 8)
              << Term::muted << "  |  ImageBase: " << Term::white << hex_str(info.image_base, info.is_64bit ? 12 : 8)
              << Term::muted << "  |  .text H: " << Term::white << ent.str() << "\n"
              << Term::muted << "  Sections     : " << Term::white << info.section_count
              << Term::muted << "  |  RichHdr: " << (info.has_rich_header ? "Present" : "None")
              << Term::muted << "  |  DebugDir: " << (info.has_debug_dir ? "Present" : "None")
              << Term::rst << "\n"
              << Term::steel << "  ----------------------------------------------------------------------------"
              << Term::rst << "\n";
}

void render_pass_row(const char* key_label, const char* group, const char* desc, bool enabled) {
    std::cout << "   " << Term::blue << "[" << key_label << "]" << Term::rst << " "
              << Term::muted << std::left << std::setw(13) << group << Term::rst
              << std::left << std::setw(41) << desc << " : ";
    if (enabled) {
        std::cout << Term::bold << Term::green << "[ ENABLED  ]" << Term::rst << "\n";
    } else {
        std::cout << Term::bold << Term::red << "[ DISABLED ]" << Term::rst << "\n";
    }
}

void sync_guard_state(const fyb::HardenerProfile& p) {
    fyb::GuardPolicy gp{};
    gp.peb_debug_flag = p.peb_debug_flag;
    gp.nt_global_flag = p.nt_global_flag;
    gp.heap_flags     = p.heap_flags_guard;
    gp.kuser_kd       = p.kuser_kd_check;
    gp.hw_breakpoints = true;
    gp.rdtsc_timing   = p.rdtsc_delta_probe;
    fyb::set_guard_policy(gp);
}

bool acquire_target(fyb::PeInspection& out_info) {
    while (true) {
        wipe_screen();
        render_header();
        std::cout << "\n"
                  << "  " << Term::white << "Enter target executable path or drag and drop an .exe into this window." << Term::rst << "\n"
                  << "  " << Term::muted << "Type 'Q' to quit." << Term::rst << "\n\n"
                  << "  " << Term::blue << "Target > " << Term::rst;

        std::string line;
        if (!std::getline(std::cin, line)) {
            return false;
        }
        std::string path = strip_quotes(line);
        if (path.empty()) {
            continue;
        }
        if (path == "q" || path == "Q" || path == "exit") {
            return false;
        }

        fyb::PeInspection inspected = fyb::PeHardener::inspect(path);
        if (!inspected.valid) {
            std::cout << "\n  " << Term::red << "[!] " << inspected.error_reason << Term::rst << "\n"
                      << "  " << Term::muted << "Press Enter to retry..." << Term::rst;
            std::string dummy;
            std::getline(std::cin, dummy);
            continue;
        }
        if (inspected.has_fyb_section) {
            std::cout << "\n  " << Term::amber << "[!] Target already contains a .fyb section." << Term::rst << "\n"
                      << "  " << Term::muted << "Press Enter to select an unmodified binary..." << Term::rst;
            std::string dummy;
            std::getline(std::cin, dummy);
            continue;
        }

        out_info = std::move(inspected);
        return true;
    }
}

void render_report_view(const fyb::PeInspection& info,
                        const fyb::HardenerProfile& prof,
                        const fyb::HardenerReport& rep) {
    wipe_screen();
    render_header();
    std::cout << "\n";

    if (rep.ok) {
        std::cout << "  " << Term::bold << Term::green << "[OK] Binary hardening complete." << Term::rst << "\n\n"
                  << "  " << Term::muted << "Input File       : " << Term::white << info.file_path << "\n"
                  << "  " << Term::muted << "Output File      : " << Term::green << rep.output_path << "\n"
                  << "  " << Term::muted << "Original Size    : " << Term::white << size_str(rep.source_bytes) << "\n"
                  << "  " << Term::muted << "Hardened Size    : " << Term::white << size_str(rep.output_bytes) << "\n"
                  << "  " << Term::muted << "Original EP RVA  : " << Term::amber << hex_str(rep.original_ep_rva, 8) << "\n"
                  << "  " << Term::muted << "New .fyb EP RVA  : " << Term::blue << hex_str(rep.hardened_ep_rva, 8) << "\n"
                  << "  " << Term::muted << "OEP Encrypted    : " << Term::white << rep.encrypted_ep_bytes << " bytes\n"
                  << "  " << Term::muted << "PE CheckSum      : " << Term::white << hex_str(rep.pe_checksum, 8) << "\n"
                  << "  " << Term::muted << "Image Digest     : " << Term::white << hex_str(rep.image_digest, 16) << "\n"
                  << "  " << Term::muted << "Active Passes    : " << Term::green << rep.active_passes << " / 10" << Term::rst << "\n\n";

        std::cout << "  " << Term::blue << "Pass Breakdown:" << Term::rst << "\n"
                  << "    PEB BeingDebugged       : " << (prof.peb_debug_flag ? "ON" : "OFF") << "\n"
                  << "    PEB NtGlobalFlag        : " << (prof.nt_global_flag ? "ON" : "OFF") << "\n"
                  << "    ProcessHeap ForceFlags  : " << (prof.heap_flags_guard ? "ON" : "OFF") << "\n"
                  << "    KUSER_SHARED_DATA KD    : " << (prof.kuser_kd_check ? "ON" : "OFF") << "\n"
                  << "    RDTSC Delta Probe       : " << (prof.rdtsc_delta_probe ? "ON" : "OFF") << "\n"
                  << "    OEP Prologue Encryption : " << (prof.ep_code_crypt ? "ON" : "OFF") << "\n"
                  << "    Opaque Predicate Stub   : " << (prof.mba_stub_poly ? "ON" : "OFF") << "\n"
                  << "    Import Table Scrub      : " << (prof.iat_scrub ? "ON" : "OFF") << "\n"
                  << "    Strip Rich & Debug Dir  : " << (prof.strip_headers ? "ON" : "OFF") << "\n"
                  << "    .fyb Stream Cipher Seal : " << (prof.fyb_seal_block ? "ON" : "OFF") << "\n";
    } else {
        std::cout << "  " << Term::bold << Term::red << "[ERR] Hardening failed." << Term::rst << "\n\n"
                  << "  " << Term::muted << "Detail : " << Term::red << rep.message << Term::rst << "\n";
    }

    std::cout << "\n  " << Term::steel << "----------------------------------------------------------------------------" << Term::rst << "\n"
              << "  " << Term::white << "[B]" << Term::muted << " Return to Menu    "
              << Term::white << "[T]" << Term::muted << " Load Another Binary    "
              << Term::white << "[Q]" << Term::muted << " Quit" << Term::rst << "\n"
              << "  " << Term::blue << "Action > " << Term::rst;
}

int interactive_loop(const std::string& initial_target) {
    fyb::PeInspection target{};
    fyb::HardenerProfile prof = fyb::HardenerProfile::all_enabled();

    if (!initial_target.empty()) {
        fyb::PeInspection check = fyb::PeHardener::inspect(initial_target);
        if (check.valid && !check.has_fyb_section) {
            target = std::move(check);
        } else {
            wipe_screen();
            render_header();
            std::cout << "\n  " << Term::red << "[!] "
                      << (check.has_fyb_section ? "Target already contains a .fyb section." : check.error_reason)
                      << Term::rst << "\n"
                      << "  " << Term::muted << "Press Enter to choose a different file..." << Term::rst;
            std::string dummy;
            std::getline(std::cin, dummy);
            if (!acquire_target(target)) {
                return 0;
            }
        }
    } else {
        if (!acquire_target(target)) {
            return 0;
        }
    }

    std::string out_path = fyb::PeHardener::default_output_path(target.file_path);

    while (true) {
        sync_guard_state(prof);
        wipe_screen();
        render_header();
        render_target_summary(target, out_path);

        std::cout << "  " << Term::bold << Term::white << "Protection Passes:" << Term::rst << "\n";
        render_pass_row("1", "[Anti-Debug]", "PEB BeingDebugged Flag",         prof.peb_debug_flag);
        render_pass_row("2", "[Anti-Debug]", "PEB NtGlobalFlag Trace Mask",    prof.nt_global_flag);
        render_pass_row("3", "[Anti-Debug]", "ProcessHeap ForceFlags Check",   prof.heap_flags_guard);
        render_pass_row("4", "[Anti-Debug]", "KUSER_SHARED_DATA Kernel Probe", prof.kuser_kd_check);
        render_pass_row("5", "[Anti-Debug]", "RDTSC Cycle Delta Guard",        prof.rdtsc_delta_probe);
        render_pass_row("6", "[Code Crypt]", "In-Place OEP Prologue Cipher",   prof.ep_code_crypt);
        render_pass_row("7", "[Obfuscate] ", "Opaque Predicate Anti-Disasm",   prof.mba_stub_poly);
        render_pass_row("8", "[Metadata]  ", "Import Descriptor Scrubbing",    prof.iat_scrub);
        render_pass_row("9", "[Metadata]  ", "Strip Rich Header & Debug Dir",  prof.strip_headers);
        render_pass_row("0", "[Integrity] ", ".fyb Stream Seal & PE Checksum", prof.fyb_seal_block);

        std::cout << Term::steel << "  ----------------------------------------------------------------------------" << Term::rst << "\n"
                  << "   " << Term::green << "[A]" << Term::white << " Harden Binary      "
                  << Term::amber << "[E]" << Term::white << " Enable All       "
                  << Term::blue  << "[S]" << Term::white << " Stealth Preset   "
                  << Term::red   << "[D]" << Term::white << " Disable All\n"
                  << "   " << Term::blue  << "[O]" << Term::white << " Set Output Path    "
                  << Term::blue  << "[T]" << Term::white << " Change Target    "
                  << Term::muted << "[Q]" << Term::white << " Quit\n"
                  << Term::steel << "  ----------------------------------------------------------------------------" << Term::rst << "\n"
                  << "  " << Term::blue << "Command (1-9, 0, A, E, S, D, O, T, Q) > " << Term::rst;

        std::string cmd;
        if (!std::getline(std::cin, cmd)) {
            break;
        }
        cmd = strip_quotes(cmd);
        if (cmd.empty()) {
            continue;
        }

        if (cmd == "10") cmd = "0";
        char c = cmd[0];

        if (c == '1')      prof.peb_debug_flag    = !prof.peb_debug_flag;
        else if (c == '2') prof.nt_global_flag    = !prof.nt_global_flag;
        else if (c == '3') prof.heap_flags_guard  = !prof.heap_flags_guard;
        else if (c == '4') prof.kuser_kd_check    = !prof.kuser_kd_check;
        else if (c == '5') prof.rdtsc_delta_probe = !prof.rdtsc_delta_probe;
        else if (c == '6') prof.ep_code_crypt     = !prof.ep_code_crypt;
        else if (c == '7') prof.mba_stub_poly     = !prof.mba_stub_poly;
        else if (c == '8') prof.iat_scrub         = !prof.iat_scrub;
        else if (c == '9') prof.strip_headers     = !prof.strip_headers;
        else if (c == '0') prof.fyb_seal_block    = !prof.fyb_seal_block;
        else if (c == 'e' || c == 'E') {
            prof = fyb::HardenerProfile::all_enabled();
        } else if (c == 's' || c == 'S') {
            prof = fyb::HardenerProfile::stealth_preset();
        } else if (c == 'd' || c == 'D') {
            prof = fyb::HardenerProfile::all_disabled();
        } else if (c == 'o' || c == 'O') {
            std::cout << "\n  " << Term::blue << "Output Path > " << Term::rst;
            std::string next_out;
            if (std::getline(std::cin, next_out)) {
                next_out = strip_quotes(next_out);
                if (!next_out.empty()) {
                    out_path = next_out;
                }
            }
        } else if (c == 't' || c == 'T') {
            if (!acquire_target(target)) {
                break;
            }
            out_path = fyb::PeHardener::default_output_path(target.file_path);
        } else if (c == 'a' || c == 'A') {
            sync_guard_state(prof);
            fyb::HardenerReport rep = fyb::PeHardener::harden(target.file_path, out_path, prof);
            render_report_view(target, prof, rep);

            std::string next_act;
            if (!std::getline(std::cin, next_act)) {
                break;
            }
            next_act = strip_quotes(next_act);
            if (!next_act.empty()) {
                char na = next_act[0];
                if (na == 'q' || na == 'Q') {
                    break;
                }
                if (na == 't' || na == 'T') {
                    if (!acquire_target(target)) {
                        break;
                    }
                    out_path = fyb::PeHardener::default_output_path(target.file_path);
                }
            }
        } else if (c == 'q' || c == 'Q') {
            break;
        }
    }
    return 0;
}

bool parse_toggle(const std::string& s, bool& dst) {
    if (s == "1" || s == "on" || s == "ON" || s == "true") {
        dst = true;
        return true;
    }
    if (s == "0" || s == "off" || s == "OFF" || s == "false") {
        dst = false;
        return true;
    }
    return false;
}

void print_help() {
    render_header();
    std::cout << "\nUsage:\n"
              << "  fyb.exe                                   Interactive TUI\n"
              << "  fyb.exe <target.exe>                      Interactive TUI with target preloaded\n"
              << "  fyb.exe --inspect <target.exe>            Inspect PE headers and section entropy\n"
              << "  fyb.exe --in <target.exe> [--out <path>] [options]\n\n"
              << "Presets:\n"
              << "  --preset <all|stealth|none>\n\n"
              << "Pass Flags (accept on/off or 1/0):\n"
              << "  --peb-debug <on|off>       PEB BeingDebugged check\n"
              << "  --nt-global <on|off>       PEB NtGlobalFlag check\n"
              << "  --heap-flags <on|off>      ProcessHeap ForceFlags check\n"
              << "  --kuser-kd <on|off>        KUSER_SHARED_DATA kernel debugger check\n"
              << "  --rdtsc <on|off>           RDTSC cycle delta probe\n"
              << "  --ep-crypt <on|off>        In-place OEP prologue encryption\n"
              << "  --poly-stub <on|off>       Opaque predicate anti-disassembly stub\n"
              << "  --iat-scrub <on|off>       Scrub import timestamps and forwarders\n"
              << "  --strip-meta <on|off>      Wipe Rich header, debug directory, COFF symbols\n"
              << "  --seal <on|off>            Append encrypted .fyb seal and update PE checksum\n";
}

int batch_cli(int argc, char* argv[]) {
    std::string in_path;
    std::string out_path;
    bool inspect_only = false;
    fyb::HardenerProfile prof = fyb::HardenerProfile::all_enabled();

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if ((a == "--in" || a == "-i") && i + 1 < argc) {
            in_path = strip_quotes(argv[++i]);
        } else if ((a == "--out" || a == "-o") && i + 1 < argc) {
            out_path = strip_quotes(argv[++i]);
        } else if (a == "--inspect" && i + 1 < argc) {
            in_path = strip_quotes(argv[++i]);
            inspect_only = true;
        } else if (a == "--preset" && i + 1 < argc) {
            std::string p = argv[++i];
            if (p == "all")          prof = fyb::HardenerProfile::all_enabled();
            else if (p == "stealth") prof = fyb::HardenerProfile::stealth_preset();
            else if (p == "none")    prof = fyb::HardenerProfile::all_disabled();
        } else if (a == "--peb-debug" && i + 1 < argc) {
            parse_toggle(argv[++i], prof.peb_debug_flag);
        } else if (a == "--nt-global" && i + 1 < argc) {
            parse_toggle(argv[++i], prof.nt_global_flag);
        } else if (a == "--heap-flags" && i + 1 < argc) {
            parse_toggle(argv[++i], prof.heap_flags_guard);
        } else if (a == "--kuser-kd" && i + 1 < argc) {
            parse_toggle(argv[++i], prof.kuser_kd_check);
        } else if (a == "--rdtsc" && i + 1 < argc) {
            parse_toggle(argv[++i], prof.rdtsc_delta_probe);
        } else if (a == "--ep-crypt" && i + 1 < argc) {
            parse_toggle(argv[++i], prof.ep_code_crypt);
        } else if (a == "--poly-stub" && i + 1 < argc) {
            parse_toggle(argv[++i], prof.mba_stub_poly);
        } else if (a == "--iat-scrub" && i + 1 < argc) {
            parse_toggle(argv[++i], prof.iat_scrub);
        } else if (a == "--strip-meta" && i + 1 < argc) {
            parse_toggle(argv[++i], prof.strip_headers);
        } else if (a == "--seal" && i + 1 < argc) {
            parse_toggle(argv[++i], prof.fyb_seal_block);
        } else if (a == "--all-on") {
            prof = fyb::HardenerProfile::all_enabled();
        } else if (a == "--all-off") {
            prof = fyb::HardenerProfile::all_disabled();
        } else if (a == "--help" || a == "-h") {
            print_help();
            return 0;
        } else if (in_path.empty() && a[0] != '-') {
            in_path = strip_quotes(a);
        }
    }

    if (in_path.empty()) {
        std::cerr << "[fyb] error: missing input executable path.\n";
        return 1;
    }

    if (inspect_only) {
        fyb::PeInspection info = fyb::PeHardener::inspect(in_path);
        if (!info.valid) {
            std::cerr << "[fyb] error: " << info.error_reason << "\n";
            return 1;
        }
        render_header();
        render_target_summary(info, fyb::PeHardener::default_output_path(in_path));
        std::cout << "  " << Term::muted << ".fyb Section : " << Term::white
                  << (info.has_fyb_section ? "Present" : "Not present") << Term::rst << "\n";
        return 0;
    }

    if (out_path.empty()) {
        out_path = fyb::PeHardener::default_output_path(in_path);
    }

    sync_guard_state(prof);
    fyb::HardenerReport rep = fyb::PeHardener::harden(in_path, out_path, prof);
    if (!rep.ok) {
        std::cerr << "[fyb] failed: " << rep.message << "\n";
        return 1;
    }

    std::cout << "[Fyb-obfuscation] Hardened: " << rep.output_path
              << " | Size: " << rep.output_bytes << " B"
              << " | EP: " << hex_str(rep.hardened_ep_rva, 8)
              << " | OEP Crypt: " << rep.encrypted_ep_bytes << " B"
              << " | CheckSum: " << hex_str(rep.pe_checksum, 8)
              << " | Passes: " << rep.active_passes << "/10\n";
    return 0;
}

}

int main(int argc, char* argv[]) {
    init_console();

    if (argc == 1) {
        return interactive_loop("");
    }

    if (argc == 2) {
        std::string a1 = strip_quotes(argv[1]);
        if (a1 != "--help" && a1 != "-h" && a1.rfind("--", 0) != 0) {
            return interactive_loop(a1);
        }
    }

    return batch_cli(argc, argv);
}

