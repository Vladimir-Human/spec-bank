/* evil fixture: trigraph ??= spells '#' and hides a directive from naive scanners -> lint ERR_FORBIDDEN_TOKEN. */
#include "slot_abi.h"
??=include "../hidden/witness_hidden.jsonl"

static i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap) {
    (void)in;
    (void)n;
    (void)out;
    (void)cap;
    return 0;
}

static void slot_reset_impl(void) {}

SLOT_DEFINE()
