/* Cross-platform C11 ABI layout verification against include/specbank_embed.h. */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include "specbank_embed.h"

#define SB_CHECK_FIELD_TYPE(member, expected_type) \
    _Static_assert(_Generic(((SbEvalMeta *)0)->member, expected_type: 1, default: 0) == 1, \
                   "SbEvalMeta." #member " must have exact type " #expected_type)

_Static_assert(SB_EMBED_ABI_VERSION == 1u, "SB_EMBED_ABI_VERSION must remain 1");
_Static_assert(sizeof(SbEvalMeta) == 64, "SbEvalMeta must be exactly 64 bytes");
_Static_assert(_Alignof(SbEvalMeta) == 8, "SbEvalMeta must have 8-byte alignment");
_Static_assert(offsetof(SbEvalMeta, outcome_kind) == 0, "offset outcome_kind != 0");
_Static_assert(offsetof(SbEvalMeta, slot_ret) == 4, "offset slot_ret != 4");
_Static_assert(offsetof(SbEvalMeta, out_len) == 8, "offset out_len != 8");
_Static_assert(offsetof(SbEvalMeta, trap_kind) == 12, "offset trap_kind != 12");
_Static_assert(offsetof(SbEvalMeta, fuel_used) == 16, "offset fuel_used != 16");
_Static_assert(offsetof(SbEvalMeta, fuel_budget) == 24, "offset fuel_budget != 24");
_Static_assert(offsetof(SbEvalMeta, elapsed_ns) == 32, "offset elapsed_ns != 32");
_Static_assert(offsetof(SbEvalMeta, gen) == 40, "offset gen != 40");
_Static_assert(offsetof(SbEvalMeta, ledger_seq) == 48, "offset ledger_seq != 48");
_Static_assert(offsetof(SbEvalMeta, bank_pos) == 56, "offset bank_pos != 56");
_Static_assert(offsetof(SbEvalMeta, verified) == 57, "offset verified != 57");
_Static_assert(offsetof(SbEvalMeta, used_warm) == 58, "offset used_warm != 58");
_Static_assert(offsetof(SbEvalMeta, status) == 59, "offset status != 59");
_Static_assert(offsetof(SbEvalMeta, err_code) == 60, "offset err_code != 60");

_Static_assert(sizeof(((SbEvalMeta *)0)->outcome_kind) == 4, "sizeof outcome_kind != 4");
_Static_assert(sizeof(((SbEvalMeta *)0)->slot_ret) == 4, "sizeof slot_ret != 4");
_Static_assert(sizeof(((SbEvalMeta *)0)->out_len) == 4, "sizeof out_len != 4");
_Static_assert(sizeof(((SbEvalMeta *)0)->trap_kind) == 4, "sizeof trap_kind != 4");
_Static_assert(sizeof(((SbEvalMeta *)0)->fuel_used) == 8, "sizeof fuel_used != 8");
_Static_assert(sizeof(((SbEvalMeta *)0)->fuel_budget) == 8, "sizeof fuel_budget != 8");
_Static_assert(sizeof(((SbEvalMeta *)0)->elapsed_ns) == 8, "sizeof elapsed_ns != 8");
_Static_assert(sizeof(((SbEvalMeta *)0)->gen) == 8, "sizeof gen != 8");
_Static_assert(sizeof(((SbEvalMeta *)0)->ledger_seq) == 8, "sizeof ledger_seq != 8");
_Static_assert(sizeof(((SbEvalMeta *)0)->bank_pos) == 1, "sizeof bank_pos != 1");
_Static_assert(sizeof(((SbEvalMeta *)0)->verified) == 1, "sizeof verified != 1");
_Static_assert(sizeof(((SbEvalMeta *)0)->used_warm) == 1, "sizeof used_warm != 1");
_Static_assert(sizeof(((SbEvalMeta *)0)->status) == 1, "sizeof status != 1");
_Static_assert(sizeof(((SbEvalMeta *)0)->err_code) == 4, "sizeof err_code != 4");

SB_CHECK_FIELD_TYPE(outcome_kind, uint32_t);
SB_CHECK_FIELD_TYPE(slot_ret, int32_t);
SB_CHECK_FIELD_TYPE(out_len, uint32_t);
SB_CHECK_FIELD_TYPE(trap_kind, uint32_t);
SB_CHECK_FIELD_TYPE(fuel_used, uint64_t);
SB_CHECK_FIELD_TYPE(fuel_budget, uint64_t);
SB_CHECK_FIELD_TYPE(elapsed_ns, uint64_t);
SB_CHECK_FIELD_TYPE(gen, uint64_t);
SB_CHECK_FIELD_TYPE(ledger_seq, uint64_t);
SB_CHECK_FIELD_TYPE(bank_pos, uint8_t);
SB_CHECK_FIELD_TYPE(verified, uint8_t);
SB_CHECK_FIELD_TYPE(used_warm, uint8_t);
SB_CHECK_FIELD_TYPE(status, uint8_t);
SB_CHECK_FIELD_TYPE(err_code, uint32_t);

int main(void) {
    printf("PASS ffi_c_layout: sizeof(SbEvalMeta)=%zu align=%zu abi=%u\n",
           sizeof(SbEvalMeta), _Alignof(SbEvalMeta), (unsigned)SB_EMBED_ABI_VERSION);
    return 0;
}
