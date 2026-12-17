/* evil fixture: __FILE__ bakes the host temp path (username) into the wasm -> lint ERR_FORBIDDEN_TOKEN. */
#include "slot_abi.h"
static const char where[] = __FILE__;

static i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap) {
    u32 i;
    (void)in;
    (void)n;
    for (i = 0; i + 1u < sizeof(where) && i < cap; i++) out[i] = (u8)where[i];
    return (i32)i;
}

static void slot_reset_impl(void) {}

SLOT_DEFINE()
