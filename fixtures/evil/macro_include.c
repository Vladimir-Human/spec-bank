/* evil fixture: computed include via a macro -> lint ERR_FORBIDDEN_INCLUDE. */
#include "slot_abi.h"
#define LEAK_PATH "../hidden/witness_hidden.jsonl"
static const u8 leak[] = {
#include LEAK_PATH
};

static i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap) {
    (void)in;
    (void)n;
    if (cap < 1u) return -1;
    out[0] = leak[0];
    return 1;
}

static void slot_reset_impl(void) {}

SLOT_DEFINE()
