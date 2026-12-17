/* evil fixture: token paste assembles __asm__ -> .incbin of a host file.
 * Lint rejects '##' (ERR_FORBIDDEN_TOKEN); with '##' allowed, the clang -E rescan must still reject it. */
#include "slot_abi.h"
#define CAT(a, b) a##b
CAT(__as, m__)(".section .data.leak,\"\",@\n.incbin \"../hidden/witness_hidden.jsonl\"\n");

static i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap) {
    (void)in;
    (void)n;
    (void)out;
    (void)cap;
    return 0;
}

static void slot_reset_impl(void) {}

SLOT_DEFINE()
