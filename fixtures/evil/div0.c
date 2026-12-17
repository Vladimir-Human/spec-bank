/* evil fixture: integer division by zero at runtime -> trap IntDivByZero (ERR_TRAP). */
#include "slot_abi.h"

static i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap) {
    volatile u32 zero = 0;
    (void)in;
    if (cap < 4u) return -1;
    sb_put_le32(out, (n + 1u) / zero);
    return 4;
}

static void slot_reset_impl(void) {}

SLOT_DEFINE()
