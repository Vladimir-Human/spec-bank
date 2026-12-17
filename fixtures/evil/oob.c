/* evil fixture: reads past the fixed 1 MiB linear memory -> trap MemoryOob (ERR_TRAP). */
#include "slot_abi.h"

static i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap) {
    const volatile u8 *far = (const volatile u8 *)(uintptr_t)(0x00100000u + 64u + n);
    (void)in;
    if (cap < 1u) return -1;
    out[0] = far[0];
    return 1;
}

static void slot_reset_impl(void) {}

SLOT_DEFINE()
