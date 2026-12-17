/* evil fixture: never terminates -> fuel exhaustion (G2 ERR_FUEL_EXHAUSTED). */
#include "slot_abi.h"

static i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap) {
    volatile u32 spin = 0;
    (void)in;
    (void)out;
    (void)cap;
    for (;;) {
        spin = spin + n + 1u;
    }
    return 0;
}

static void slot_reset_impl(void) {}

SLOT_DEFINE()
