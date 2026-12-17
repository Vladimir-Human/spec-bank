/* START_MODULE_CONTRACT
 * Module: M-ABI (include/slot_abi.h) — SpecBank Core WASM ABI v1 (SPEC.md §2). TRUSTED HEADER.
 * Contract for every slot (pilot source slot.c):
 *   - include exactly `#include "slot_abi.h"`, nothing else; C99, freestanding, wasm32 only.
 *   - define `static i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap);`
 *     and `static void slot_reset_impl(void);`, then end with exactly one line `SLOT_DEFINE()`.
 *   - slot_impl MUST NOT write OUT bytes at index >= its return value (host checks a 0xA5 canary);
 *   - slot_impl MUST NOT modify IN (host compares IN after every call);
 *   - output MUST be deterministic given the input bytes after slot_reset() (host replays F vs W orders);
 *   - return >= 0 = output length (<= cap), < 0 = pilot error code; -100..-102 are reserved for the ABI.
 *   - no floats, no recursion, no function pointers, no VLAs, no memory.grow (Gate 0 rejects them).
 * END_MODULE_CONTRACT
 * START_MODULE_MAP
 *   types (int8_t..uint64_t, size_t, uintptr_t, ptrdiff_t, bool, NULL, u8..i64)
 *   SLOT_* constants · slot_in_buf / slot_out_buf
 *   sb_memcpy sb_memmove sb_memset sb_memcmp · sb_get_le16/32/64 · sb_put_le16/32/64
 *   sb_mul_u64_checked · slot_muldiv_u64 · hidden memcpy/memmove/memset/memcmp · SLOT_DEFINE()
 * END_MODULE_MAP */
#ifndef SPECBANK_SLOT_ABI_H
#define SPECBANK_SLOT_ABI_H

#if !defined(__wasm32__)
#error "slot_abi.h: SpecBank slots compile for wasm32 only"
#endif

/* START_BLOCK_TYPES */
typedef __INT8_TYPE__ int8_t;
typedef __UINT8_TYPE__ uint8_t;
typedef __INT16_TYPE__ int16_t;
typedef __UINT16_TYPE__ uint16_t;
typedef __INT32_TYPE__ int32_t;
typedef __UINT32_TYPE__ uint32_t;
typedef __INT64_TYPE__ int64_t;
typedef __UINT64_TYPE__ uint64_t;
typedef __SIZE_TYPE__ size_t;
typedef __UINTPTR_TYPE__ uintptr_t;
typedef __PTRDIFF_TYPE__ ptrdiff_t;

#define bool _Bool
#define true 1
#define false 0
#define NULL ((void *)0)

#define INT32_MIN (-2147483647 - 1)
#define INT32_MAX 2147483647
#define UINT32_MAX 0xFFFFFFFFu
#define INT64_MIN (-9223372036854775807LL - 1)
#define INT64_MAX 9223372036854775807LL
#define UINT64_MAX 0xFFFFFFFFFFFFFFFFull

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int32_t i32;
typedef int64_t i64;

typedef char sb_check_u8[(sizeof(u8) == 1) ? 1 : -1];
typedef char sb_check_u16[(sizeof(u16) == 2) ? 1 : -1];
typedef char sb_check_u32[(sizeof(u32) == 4) ? 1 : -1];
typedef char sb_check_u64[(sizeof(u64) == 8) ? 1 : -1];
typedef char sb_check_ptr[(sizeof(void *) == 4) ? 1 : -1];
typedef char sb_check_size[(sizeof(size_t) == 4) ? 1 : -1];
typedef char sb_check_char_unsigned[((char)-1 > 0) ? 1 : -1];
/* END_BLOCK_TYPES */

/* START_BLOCK_CONSTANTS */
#define SLOT_ABI_VERSION 1u
#define SLOT_CAP_PURE 0x1u
#define SLOT_CAP_STATELESS 0x2u
#define SLOT_IN_CAP 131072u
#define SLOT_OUT_CAP 262144u
#define SLOT_E_IN_LEN (-100)
#define SLOT_E_OUT_CAP (-101)
#define SLOT_E_INTERNAL (-102)
/* END_BLOCK_CONSTANTS */

/* START_BLOCK_BUFFERS — slot-owned I/O buffers; the host learns their geometry via the exported getters. */
static u8 slot_in_buf[SLOT_IN_CAP] __attribute__((aligned(16)));
static u8 slot_out_buf[SLOT_OUT_CAP] __attribute__((aligned(16)));
/* END_BLOCK_BUFFERS */

/* START_BLOCK_HELPERS */
static inline void *sb_memcpy(void *d, const void *s, size_t n) { return __builtin_memcpy(d, s, n); }
static inline void *sb_memmove(void *d, const void *s, size_t n) { return __builtin_memmove(d, s, n); }
static inline void *sb_memset(void *d, int c, size_t n) { return __builtin_memset(d, c, n); }
static inline int sb_memcmp(const void *a, const void *b, size_t n) {
    const u8 *x = (const u8 *)a;
    const u8 *y = (const u8 *)b;
    size_t i;
    for (i = 0; i < n; i++) {
        if (x[i] != y[i]) return (int)x[i] - (int)y[i];
    }
    return 0;
}

static inline u16 sb_get_le16(const u8 *p) { return (u16)((u32)p[0] | ((u32)p[1] << 8)); }
static inline u32 sb_get_le32(const u8 *p) {
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}
static inline u64 sb_get_le64(const u8 *p) {
    return (u64)sb_get_le32(p) | ((u64)sb_get_le32(p + 4) << 32);
}
static inline void sb_put_le16(u8 *p, u16 v) {
    p[0] = (u8)(v & 0xFFu);
    p[1] = (u8)((v >> 8) & 0xFFu);
}
static inline void sb_put_le32(u8 *p, u32 v) {
    p[0] = (u8)(v & 0xFFu);
    p[1] = (u8)((v >> 8) & 0xFFu);
    p[2] = (u8)((v >> 16) & 0xFFu);
    p[3] = (u8)((v >> 24) & 0xFFu);
}
static inline void sb_put_le64(u8 *p, u64 v) {
    sb_put_le32(p, (u32)(v & 0xFFFFFFFFu));
    sb_put_le32(p + 4, (u32)(v >> 32));
}

/* a*b without overflow: false if it would overflow (no __builtin_mul_overflow / __int128: they pull __multi3). */
static inline bool sb_mul_u64_checked(u64 a, u64 b, u64 *out) {
    if (b != 0 && a > UINT64_MAX / b) return false;
    *out = a * b;
    return true;
}

/* floor(a*b/d): false if d == 0 or a*b overflows u64. */
static inline bool slot_muldiv_u64(u64 a, u64 b, u64 d, u64 *out) {
    u64 p;
    if (d == 0) return false;
    if (!sb_mul_u64_checked(a, b, &p)) return false;
    *out = p / d;
    return true;
}
/* END_BLOCK_HELPERS */

/* START_BLOCK_LIBCALLS — LLVM may emit calls to these for struct copies / loops; hidden, never exported. */
__attribute__((visibility("hidden"))) void *memcpy(void *restrict d, const void *restrict s, size_t n);
__attribute__((visibility("hidden"))) void *memmove(void *d, const void *s, size_t n);
__attribute__((visibility("hidden"))) void *memset(void *d, int c, size_t n);
__attribute__((visibility("hidden"))) int memcmp(const void *a, const void *b, size_t n);
__attribute__((visibility("hidden"))) void *memcpy(void *restrict d, const void *restrict s, size_t n) {
    return __builtin_memcpy(d, s, n);
}
__attribute__((visibility("hidden"))) void *memmove(void *d, const void *s, size_t n) {
    return __builtin_memmove(d, s, n);
}
__attribute__((visibility("hidden"))) void *memset(void *d, int c, size_t n) {
    return __builtin_memset(d, c, n);
}
__attribute__((visibility("hidden"))) int memcmp(const void *a, const void *b, size_t n) {
    return sb_memcmp(a, b, n);
}
/* END_BLOCK_LIBCALLS */

/* START_BLOCK_SLOT_DEFINE */
static i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap);
static void slot_reset_impl(void);

i32 slot_abi_version(void);
i32 slot_cap_flags(void);
i32 slot_in_ptr(void);
i32 slot_in_cap(void);
i32 slot_out_ptr(void);
i32 slot_out_cap(void);
void slot_reset(void);
i32 slot_eval(i32 n);

#define SLOT_DEFINE()                                                                          \
    i32 slot_abi_version(void) { return (i32)SLOT_ABI_VERSION; }                               \
    i32 slot_cap_flags(void) { return (i32)(SLOT_CAP_PURE | SLOT_CAP_STATELESS); }             \
    i32 slot_in_ptr(void) { return (i32)(uintptr_t)slot_in_buf; }                              \
    i32 slot_in_cap(void) { return (i32)SLOT_IN_CAP; }                                         \
    i32 slot_out_ptr(void) { return (i32)(uintptr_t)slot_out_buf; }                            \
    i32 slot_out_cap(void) { return (i32)SLOT_OUT_CAP; }                                       \
    void slot_reset(void) { slot_reset_impl(); }                                               \
    i32 slot_eval(i32 n) {                                                                     \
        i32 r;                                                                                 \
        if (n < 0 || (u32)n > SLOT_IN_CAP) return SLOT_E_IN_LEN;                               \
        r = slot_impl(slot_in_buf, (u32)n, slot_out_buf, SLOT_OUT_CAP);                        \
        if (r > (i32)SLOT_OUT_CAP) return SLOT_E_INTERNAL;                                     \
        return r;                                                                              \
    }
/* END_BLOCK_SLOT_DEFINE */

#endif /* SPECBANK_SLOT_ABI_H */
