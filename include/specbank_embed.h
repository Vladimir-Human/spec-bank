/* START_MODULE_CONTRACT
 * Module: M-FFI (include/specbank_embed.h)
 * Purpose: Frozen C99 native embedding ABI v1 for SpecBank v2 (SPEC-V2.md §2.2).
 * Scope: Return codes, flags, outcome/trap/bank/status enums, 64-byte SbEvalMeta struct
 *   with compile-time layout assertions, and the 8 caller-owned-buffer C-ABI exports
 *   implemented by `specbank_ffi.dll` (ZERO cross-DLL heap free, ZERO guest pointer exposure).
 * Links: M-FFI, M-RUNTIME, R-SDK.cabi-soundness, R-SDK.read-only-runtime,
 *   R-SDK.one-snapshot-batch, R-SDK.live-reload-monotonic.
 * END_MODULE_CONTRACT
 * START_MODULE_MAP
 *   SB_EMBED_ABI_VERSION, SB_RC_*, SB_FLAG_*, SB_OUTCOME_*, SB_TRAP_*, SB_BANK_*, SB_STATUS_*
 *   sb_handle_t, SbEvalMeta (64 B, align 8, 0 padding) + static layout checks
 *   sb_embed_abi_version, sb_open, sb_eval, sb_eval_batch, sb_reload, sb_status_json, sb_last_error, sb_close
 * END_MODULE_MAP */
#ifndef SPECBANK_EMBED_H
#define SPECBANK_EMBED_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32)
#  if defined(SPECBANK_FFI_BUILDING)
#    define SB_API __declspec(dllexport)
#  else
#    define SB_API __declspec(dllimport)
#  endif
#  define SB_CALL __cdecl
#elif defined(__GNUC__) || defined(__clang__)
#  define SB_API __attribute__((visibility("default")))
#  define SB_CALL
#else
#  define SB_API
#  define SB_CALL
#endif

/* START_BLOCK_CONSTANTS */
#define SB_EMBED_ABI_VERSION  1u

/* Stable int32_t return codes (never tied to OS errno or Rust enum discriminants).
 * Note: sb_reload returns 0 (unchanged), 1 (updated), or a negative SB_RC_* code. */
#define SB_RC_OK              0
#define SB_RC_NULL_PTR       (-1)
#define SB_RC_INVALID_HANDLE (-2)
#define SB_RC_SPACE          (-3)
#define SB_RC_BAD_FORMAT     (-4)
#define SB_RC_LIMIT          (-5)
#define SB_RC_BAD_ARG        (-6)
#define SB_RC_NOT_READY      (-7)
#define SB_RC_INTEGRITY      (-8)
#define SB_RC_HOST_ERR       (-9)
#define SB_RC_PANIC          (-99)

/* Evaluation flags (unknown bits rejected with SB_RC_BAD_ARG). */
#define SB_FLAG_NO_CANARY      (1u << 0) /* skip 256 KiB 0xA5 fill/verify (IN immutability still checked) */
#define SB_FLAG_WARM           (1u << 1) /* stack-scoped W-mode inside sb_eval_batch ONLY if verified == 1 */
#define SB_FLAG_AUTO_RELOAD    (1u << 2) /* run fast reload(force=0) before eval */
#define SB_FLAG_ALLOW_DEGRADED (1u << 3) /* explicitly allow DEGRADED/unverified banks (always F-mode) */
#define SB_KNOWN_FLAGS         0x0Fu

/* SbEvalMeta.outcome_kind */
#define SB_OUTCOME_OK            1u
#define SB_OUTCOME_SLOT_ERR      2u
#define SB_OUTCOME_TRAP          3u
#define SB_OUTCOME_ABI_VIOLATION 4u
#define SB_OUTCOME_HOST_REJECT   5u

/* SbEvalMeta.trap_kind */
#define SB_TRAP_NONE            0u
#define SB_TRAP_FUEL_EXHAUSTED  1u
#define SB_TRAP_MEMORY_OOB      2u
#define SB_TRAP_INT_DIV_BY_ZERO 3u
#define SB_TRAP_INT_OVERFLOW    4u
#define SB_TRAP_UNREACHABLE     5u
#define SB_TRAP_STACK_OVERFLOW  6u
#define SB_TRAP_INTERRUPTED     7u
#define SB_TRAP_OTHER           8u

/* SbEvalMeta.bank_pos */
#define SB_BANK_A 0u
#define SB_BANK_B 1u

/* SbEvalMeta.status */
#define SB_STATUS_HEALTHY             0u
#define SB_STATUS_DEGRADED            1u
#define SB_STATUS_DEGRADED_NEEDS_HEAL 2u

/* Hard FFI & batch limits */
#define SB_MAX_PATH_BYTES    4096u
#define SB_MAX_PILOT_BYTES   128u
#define SB_MAX_SINGLE_IN     (1u * 1024u * 1024u)
#define SB_MAX_BATCH_ITEMS   4096u
#define SB_MAX_BATCH_IN      (16u * 1024u * 1024u)
#define SB_MAX_BATCH_OUT     (32u * 1024u * 1024u)
#define SB_MAX_OPEN_HANDLES  64u
#define SB_MAX_LAST_ERROR    512u
/* END_BLOCK_CONSTANTS */

/* START_BLOCK_TYPES */
typedef uint64_t sb_handle_t; /* 0 = invalid; monotonic non-zero registry ID */

typedef struct SbEvalMeta {
    uint32_t outcome_kind;  /* offset 0:  1=Ok, 2=SlotErr, 3=Trap, 4=AbiViolation, 5=HostReject */
    int32_t  slot_ret;      /* offset 4:  >=0 output bytes if Ok, <0 pilot err if SlotErr */
    uint32_t out_len;       /* offset 8:  bytes written (or required bytes on SB_RC_SPACE) */
    uint32_t trap_kind;     /* offset 12: 0=None, 1=FuelExhausted..7=Interrupted, 8=Other */
    uint64_t fuel_used;     /* offset 16 */
    uint64_t fuel_budget;   /* offset 24 */
    uint64_t elapsed_ns;    /* offset 32 */
    uint64_t gen;           /* offset 40 */
    uint64_t ledger_seq;    /* offset 48 */
    uint8_t  bank_pos;      /* offset 56: 0=A, 1=B */
    uint8_t  verified;      /* offset 57: 1=verified(G0..G4), 0=unverified */
    uint8_t  used_warm;     /* offset 58: 1=W-mode, 0=F-mode */
    uint8_t  status;        /* offset 59: 0=Healthy, 1=Degraded, 2=DegradedNeedsHeal */
    uint32_t err_code;      /* offset 60: 0=none, else 1..=57 (1-based index into ErrCode::ALL) */
} SbEvalMeta; /* sizeof == 64, alignof == 8, zero padding */

typedef struct { char pad; SbEvalMeta m; } sb_align_probe_;
typedef char sb_check_meta_size[(sizeof(SbEvalMeta) == 64) ? 1 : -1];
typedef char sb_check_meta_align[(offsetof(sb_align_probe_, m) == 8) ? 1 : -1];
typedef char sb_check_off_outcome[(offsetof(SbEvalMeta, outcome_kind) == 0) ? 1 : -1];
typedef char sb_check_off_slot_ret[(offsetof(SbEvalMeta, slot_ret) == 4) ? 1 : -1];
typedef char sb_check_off_out_len[(offsetof(SbEvalMeta, out_len) == 8) ? 1 : -1];
typedef char sb_check_off_trap_kind[(offsetof(SbEvalMeta, trap_kind) == 12) ? 1 : -1];
typedef char sb_check_off_fuel_used[(offsetof(SbEvalMeta, fuel_used) == 16) ? 1 : -1];
typedef char sb_check_off_fuel_budget[(offsetof(SbEvalMeta, fuel_budget) == 24) ? 1 : -1];
typedef char sb_check_off_elapsed_ns[(offsetof(SbEvalMeta, elapsed_ns) == 32) ? 1 : -1];
typedef char sb_check_off_gen[(offsetof(SbEvalMeta, gen) == 40) ? 1 : -1];
typedef char sb_check_off_ledger_seq[(offsetof(SbEvalMeta, ledger_seq) == 48) ? 1 : -1];
typedef char sb_check_off_bank_pos[(offsetof(SbEvalMeta, bank_pos) == 56) ? 1 : -1];
typedef char sb_check_off_verified[(offsetof(SbEvalMeta, verified) == 57) ? 1 : -1];
typedef char sb_check_off_used_warm[(offsetof(SbEvalMeta, used_warm) == 58) ? 1 : -1];
typedef char sb_check_off_status[(offsetof(SbEvalMeta, status) == 59) ? 1 : -1];
typedef char sb_check_off_err_code[(offsetof(SbEvalMeta, err_code) == 60) ? 1 : -1];
/* END_BLOCK_TYPES */

/* START_BLOCK_EXPORTS
 * Memory & Concurrency Contract:
 *   - All input and output buffers are caller-owned. Every non-empty input slice (ptr, len > 0)
 *     must point to a valid, initialized, readable allocation of at least len bytes that remains
 *     live and unmodified by any other thread during the call (zero-length inputs may pass NULL).
 *   - Every required out-scalar pointer and every non-zero-capacity output buffer (ptr, cap > 0)
 *     must point to a valid, properly aligned, writable allocation of at least its required size,
 *     not concurrently read or written by any other thread during the call (zero-capacity size
 *     probes may pass NULL with cap == 0). Runtime null, alignment, overflow, and overlap checks
 *     cannot prove caller pointer liveness, allocation bounds, or cross-thread synchronization.
 *   - Writable output pointers (e.g., out_buf, written_out, meta_out) MUST NOT overlap each other
 *     (rejected with SB_RC_BAD_ARG). All input bytes (pilot, in_ptr, batch_in) are fully read and
 *     consumed into Rust memory before writing any output buffer or scalar, so caller-owned
 *     in-place buffer reuse on the calling thread (e.g., in_ptr == out_buf or batch_in == batch_out)
 *     is safe after input consumption; concurrent external mutation of inputs remains UB.
 *   - sb_handle_t is safe for concurrent sb_eval/sb_eval_batch/sb_reload/sb_status_json calls
 *     from multiple threads (internally synchronized). Do not race sb_close(h) against callers
 *     expecting h to remain valid; concurrent new lookups after sb_close return SB_RC_INVALID_HANDLE.
 *   - sb_last_error reads thread-local storage for the calling OS thread.
 */
SB_API uint32_t    SB_CALL sb_embed_abi_version(void);

SB_API sb_handle_t SB_CALL sb_open(const uint8_t *root, size_t root_len,
                                   const uint8_t *state, size_t state_len,
                                   const uint8_t *pilots_dir, size_t pilots_dir_len);

SB_API int32_t     SB_CALL sb_eval(sb_handle_t h, const uint8_t *pilot, size_t pilot_len,
                                   const uint8_t *in_ptr, size_t in_len,
                                   uint8_t *out_buf, uint32_t out_cap, uint32_t flags,
                                   uint32_t *written_out, SbEvalMeta *meta_out);

SB_API int32_t     SB_CALL sb_eval_batch(sb_handle_t h, const uint8_t *pilot, size_t pilot_len,
                                         const uint8_t *batch_in, size_t batch_in_len, uint32_t flags,
                                         uint8_t *batch_out, uint32_t batch_out_cap, uint32_t *written_out);

SB_API int32_t     SB_CALL sb_reload(sb_handle_t h, const uint8_t *pilot, size_t pilot_len,
                                     uint32_t force, uint64_t *new_gen_out, uint64_t *new_seq_out,
                                     uint8_t *bank_pos_out, uint8_t *verified_out);

SB_API int32_t     SB_CALL sb_status_json(sb_handle_t h, const uint8_t *pilot, size_t pilot_len,
                                          uint8_t *out_buf, uint32_t out_cap, uint32_t *written_out);

SB_API int32_t     SB_CALL sb_last_error(uint8_t *buf, uint32_t cap,
                                         uint32_t *written_out, uint32_t *err_code_out);

SB_API int32_t     SB_CALL sb_close(sb_handle_t h);
/* END_BLOCK_EXPORTS */

#ifdef __cplusplus
}
#endif

#endif /* SPECBANK_EMBED_H */
