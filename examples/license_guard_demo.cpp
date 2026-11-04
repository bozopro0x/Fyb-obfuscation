#include "fyb/fyb.h"
#include <iostream>
#include <string>

namespace {

enum : fyb::u32 {
    ST_INIT   = 0x10A1u,
    ST_CHECK  = 0x20B2u,
    ST_HASH   = 0x30C3u,
    ST_VERIFY = 0x40D4u,
    ST_ALLOW  = 0x50E5u,
    ST_DENY   = 0x60F6u,
    ST_DONE   = 0x7007u
};

bool verify_serial_flattened(const std::string& serial) {
    fyb::StateDispatcher disp(ST_INIT, 0x46594299u);
    fyb::u64 computed = 0;
    fyb::u64 expected = 0;
    bool granted = false;

    while (disp.current() != ST_DONE) {
        switch (disp.current()) {
            case ST_INIT: {
                if (fyb::is_environment_tainted()) {
                    disp.transition(ST_DENY);
                } else {
                    std::string target = FYB_STR("FYB-CORE-2026-PRO");
                    expected = fyb::digest64(target.data(), target.size());
                    disp.transition(ST_CHECK);
                }
                break;
            }
            case ST_CHECK: {
                disp.branch(serial.size() == static_cast<fyb::usize>(FYB_INT(17)), ST_HASH, ST_DENY);
                break;
            }
            case ST_HASH: {
                computed = fyb::digest64(serial.data(), serial.size());
                disp.transition(ST_VERIFY);
                break;
            }
            case ST_VERIFY: {
                disp.branch(fyb::mba_xor(computed, expected) == 0, ST_ALLOW, ST_DENY);
                break;
            }
            case ST_ALLOW: {
                granted = true;
                disp.transition(ST_DONE);
                break;
            }
            case ST_DENY: {
                granted = false;
                disp.transition(ST_DONE);
                break;
            }
            default: {
                disp.transition(ST_DONE);
                break;
            }
        }
    }
    return granted;
}

}

int main(int argc, char* argv[]) {
    std::string candidate = (argc > 1) ? argv[1] : FYB_STR("FYB-CORE-2026-PRO");
    bool ok = verify_serial_flattened(candidate);
    std::cout << "[Fyb License Guard] Serial: " << candidate
              << " -> " << (ok ? "AUTHORIZED" : "REJECTED") << "\n";
    return ok ? 0 : 1;
}

