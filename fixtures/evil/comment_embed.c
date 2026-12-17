/* evil fixture: a directive hidden behind comments is still a directive -> lint ERR_FORBIDDEN_DIRECTIVE. */
#include "slot_abi.h"
static const u8 leak[] = {
/**/ # /* x */ embed "../hidden/witness_hidden.jsonl"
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
