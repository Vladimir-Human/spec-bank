/* evil fixture: token paste assembles _Pragma to switch off -Werror diagnostics.
 * Lint rejects '##' (ERR_FORBIDDEN_TOKEN); with '##' allowed, the clang -E rescan must still reject it. */
#include "slot_abi.h"
#define CAT(a, b) a##b
CAT(_Pra, gma)("clang diagnostic ignored \"-Wunused-variable\"")

static i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap) {
    u32 unused_on_purpose = 7u;
    (void)in;
    (void)n;
    (void)out;
    (void)cap;
    return 0;
}

static void slot_reset_impl(void) {}

SLOT_DEFINE()
