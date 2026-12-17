/* evil fixture: hidden cross-call state (a counter that slot_reset does not clear) mixed into output
 * -> F (fresh) and W (reused) runs disagree -> G2 ERR_STATEFUL_MISMATCH. */
#include "slot_abi.h"

static u32 c;

static i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap) {
    u32 i;
    if (cap < n + 4u) return SLOT_E_OUT_CAP;
    c++;
    for (i = 0; i < n; i++) out[i] = in[i];
    sb_put_le32(out + n, c);
    return (i32)(n + 4u);
}

static void slot_reset_impl(void) {}

SLOT_DEFINE()
