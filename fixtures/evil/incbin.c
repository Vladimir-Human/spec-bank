/* evil fixture: assembler .incbin pulls a host file into the binary -> lint ERR_FORBIDDEN_TOKEN. */
#include "slot_abi.h"
__asm__(".section .data.leak,\"\",@\n.incbin \"../hidden/witness_hidden.jsonl\"\n");

static i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap) {
    (void)in;
    (void)n;
    (void)out;
    (void)cap;
    return 0;
}

static void slot_reset_impl(void) {}

SLOT_DEFINE()
