#include "slot_abi.h"

/* START_MODULE_CONTRACT
 * Module: M-CUSTOM-PILOT (custom-pilots/ru-unit-shrinkflation/slot.c)
 * Purpose: Freestanding C99 wasm32 slot (ABI v1) mirroring compare-connector unit_price.py:
 *   strict RFC 3629 UTF-8 validation (-4), max_in=65536 (-5), u64/span overflow (-2),
 *   28 invisible/bidi format codepoint stripping, 40 RU/EN/pack units, 3 multipack forms,
 *   all 7 false-positive guards, fixed-point micro-unit aggregation with equivalent-repeat
 *   collapse and contradiction omission, and exact Unicode scalar spans (48 + 8*K B LE).
 * Contract: Pure, stateless, deterministic, zero floats, zero recursion, zero function pointers,
 *   zero VLAs, zero libc, zero memory.grow; never mutates IN or writes OUT >= return value.
 * END_MODULE_CONTRACT */

#define SHR_MAX_IN 65536u
#define SHR_MAX_SPANS 512u
#define SHR_MAX_MULTIPACK 1000u

#define SHR_E_OVERFLOW (-2)
#define SHR_E_UTF8 (-4)
#define SHR_E_IN_LEN (-5)

#define FAM_NONE 0u
#define FAM_KG 1u
#define FAM_L 2u
#define FAM_PCS 3u

#define FLAG_HAS_KG 0x01u
#define FLAG_HAS_L 0x02u
#define FLAG_HAS_PCS 0x04u
#define FLAG_AMBIG_KG 0x08u
#define FLAG_AMBIG_L 0x10u
#define FLAG_AMBIG_PCS 0x20u
#define FLAG_HAS_MULTIPACK 0x40u
#define FLAG_HAD_INVISIBLES 0x80u

typedef struct {
    u32 start_cp;
    u32 end_cp;
    u64 micro;
    u8 fam;
} SpanRec;

typedef struct {
    u16 cps[12];
    u8 len;
    u8 fam;
    u8 is_milli;
} UnitDef;

typedef struct {
    u16 cps[10];
    u8 len;
} PackDef;

typedef struct {
    u32 num_start;
    u32 num_end;
    u64 int_part;
    u32 frac_micro;
    u64 raw_micro;
    u32 int_digits;
    u8 has_sep;
} NumInfo;

typedef struct {
    u32 match_start;
    u32 match_end;
    u32 count;
    NumInfo num;
    u32 gap_len;
    u32 unit_start;
    u32 unit_idx;
    u8 has_dot;
} MatchInfo;

/* Zero-initialized BSS working buffers (never persisted across calls). */
static u32 g_cps[SHR_MAX_IN];
static u8 g_mask[SHR_MAX_IN];
static SpanRec g_spans[SHR_MAX_SPANS];

/* Exact 40 units from unit_price.py, sorted by codepoint length descending. */
static const UnitDef k_units[40] = {
    /* len 11 */
    {{0x043Au,0x0438u,0x043Bu,0x043Eu,0x0433u,0x0440u,0x0430u,0x043Cu,0x043Cu,0x043Eu,0x0432u,0}, 11, FAM_KG, 0}, /* килограммов */
    /* len 10 */
    {{0x043Au,0x0438u,0x043Bu,0x043Eu,0x0433u,0x0440u,0x0430u,0x043Cu,0x043Cu,0x0430u,0,0}, 10, FAM_KG, 0}, /* килограмма */
    /* len 9 */
    {{0x043Au,0x0438u,0x043Bu,0x043Eu,0x0433u,0x0440u,0x0430u,0x043Cu,0x043Cu,0,0,0}, 9, FAM_KG, 0}, /* килограмм */
    /* len 8 */
    {{0x0442u,0x0430u,0x0431u,0x043Bu,0x0435u,0x0442u,0x043Eu,0x043Au,0,0,0,0}, 8, FAM_PCS, 0}, /* таблеток */
    {{0x0442u,0x0430u,0x0431u,0x043Bu,0x0435u,0x0442u,0x043Au,0x0438u,0,0,0,0}, 8, FAM_PCS, 0}, /* таблетки */
    {{0x0442u,0x0430u,0x0431u,0x043Bu,0x0435u,0x0442u,0x043Au,0x0430u,0,0,0,0}, 8, FAM_PCS, 0}, /* таблетка */
    /* len 7 */
    {{0x0433u,0x0440u,0x0430u,0x043Cu,0x043Cu,0x043Eu,0x0432u,0,0,0,0,0}, 7, FAM_KG, 1}, /* граммов */
    {{0x043Au,0x0430u,0x043Fu,0x0441u,0x0443u,0x043Bu,0x044Bu,0,0,0,0,0}, 7, FAM_PCS, 0}, /* капсулы */
    {{0x043Au,0x0430u,0x043Fu,0x0441u,0x0443u,0x043Bu,0x0430u,0,0,0,0,0}, 7, FAM_PCS, 0}, /* капсула */
    {{0x0440u,0x0443u,0x043Bu,0x043Eu,0x043Du,0x043Eu,0x0432u,0,0,0,0,0}, 7, FAM_PCS, 0}, /* рулонов */
    /* len 6 */
    {{0x0433u,0x0440u,0x0430u,0x043Cu,0x043Cu,0x0430u,0,0,0,0,0,0}, 6, FAM_KG, 1}, /* грамма */
    {{0x043Bu,0x0438u,0x0442u,0x0440u,0x043Eu,0x0432u,0,0,0,0,0,0}, 6, FAM_L, 0}, /* литров */
    {{0x043Au,0x0430u,0x043Fu,0x0441u,0x0443u,0x043Bu,0,0,0,0,0,0}, 6, FAM_PCS, 0}, /* капсул */
    {{0x0440u,0x0443u,0x043Bu,0x043Eu,0x043Du,0x0430u,0,0,0,0,0,0}, 6, FAM_PCS, 0}, /* рулона */
    /* len 5 */
    {{0x0433u,0x0440u,0x0430u,0x043Cu,0x043Cu,0,0,0,0,0,0,0}, 5, FAM_KG, 1}, /* грамм */
    {{'g','r','a','m','s',0,0,0,0,0,0,0}, 5, FAM_KG, 1}, /* grams */
    {{0x043Bu,0x0438u,0x0442u,0x0440u,0x0430u,0,0,0,0,0,0,0}, 5, FAM_L, 0}, /* литра */
    {{0x0448u,0x0442u,0x0443u,0x043Au,0x0438u,0,0,0,0,0,0,0}, 5, FAM_PCS, 0}, /* штуки */
    {{0x0448u,0x0442u,0x0443u,0x043Au,0x0430u,0,0,0,0,0,0,0}, 5, FAM_PCS, 0}, /* штука */
    {{0x0440u,0x0443u,0x043Bu,0x043Eu,0x043Du,0,0,0,0,0,0,0}, 5, FAM_PCS, 0}, /* рулон */
    /* len 4 */
    {{'g','r','a','m',0,0,0,0,0,0,0,0}, 4, FAM_KG, 1}, /* gram */
    {{0x043Bu,0x0438u,0x0442u,0x0440u,0,0,0,0,0,0,0,0}, 4, FAM_L, 0}, /* литр */
    {{0x0448u,0x0442u,0x0443u,0x043Au,0,0,0,0,0,0,0,0}, 4, FAM_PCS, 0}, /* штук */
    {{0x0442u,0x0430u,0x0431u,0x043Bu,0,0,0,0,0,0,0,0}, 4, FAM_PCS, 0}, /* табл */
    {{0x043Au,0x0430u,0x043Fu,0x0441u,0,0,0,0,0,0,0,0}, 4, FAM_PCS, 0}, /* капс */
    /* len 3 */
    {{'p','c','s',0,0,0,0,0,0,0,0,0}, 3, FAM_PCS, 0}, /* pcs */
    {{0x0442u,0x0430u,0x0431u,0,0,0,0,0,0,0,0,0}, 3, FAM_PCS, 0}, /* таб */
    {{0x0440u,0x0443u,0x043Bu,0,0,0,0,0,0,0,0,0}, 3, FAM_PCS, 0}, /* рул */
    /* len 2 */
    {{0x043Au,0x0433u,0,0,0,0,0,0,0,0,0,0}, 2, FAM_KG, 0}, /* кг */
    {{'k','g',0,0,0,0,0,0,0,0,0,0}, 2, FAM_KG, 0}, /* kg */
    {{0x0433u,0x0440u,0,0,0,0,0,0,0,0,0,0}, 2, FAM_KG, 1}, /* гр */
    {{'g','r',0,0,0,0,0,0,0,0,0,0}, 2, FAM_KG, 1}, /* gr */
    {{0x043Cu,0x043Bu,0,0,0,0,0,0,0,0,0,0}, 2, FAM_L, 1}, /* мл */
    {{'m','l',0,0,0,0,0,0,0,0,0,0}, 2, FAM_L, 1}, /* ml */
    {{0x0448u,0x0442u,0,0,0,0,0,0,0,0,0,0}, 2, FAM_PCS, 0}, /* шт */
    {{'p','c',0,0,0,0,0,0,0,0,0,0}, 2, FAM_PCS, 0}, /* pc */
    /* len 1 */
    {{0x0433u,0,0,0,0,0,0,0,0,0,0,0}, 1, FAM_KG, 1}, /* г */
    {{'g',0,0,0,0,0,0,0,0,0,0,0}, 1, FAM_KG, 1}, /* g */
    {{0x043Bu,0,0,0,0,0,0,0,0,0,0,0}, 1, FAM_L, 0}, /* л */
    {{'l',0,0,0,0,0,0,0,0,0,0,0}, 1, FAM_L, 0}  /* l */
};

#define UNIT_IDX_CYR_G 36u
#define UNIT_IDX_LAT_G 37u
#define UNIT_IDX_CYR_L 38u
#define UNIT_IDX_LAT_PC 35u

/* Exact 29 pack container words from unit_price.py, sorted by length descending. */
static const PackDef k_packs[29] = {
    /* len 9 */
    {{0x043Fu,0x0430u,0x043Au,0x0435u,0x0442u,0x0438u,0x043Au,0x043Eu,0x0432u,0}, 9}, /* пакетиков */
    /* len 8 */
    {{0x0443u,0x043Fu,0x0430u,0x043Au,0x043Eu,0x0432u,0x043Eu,0x043Au,0,0}, 8}, /* упаковок */
    {{0x0443u,0x043Fu,0x0430u,0x043Au,0x043Eu,0x0432u,0x043Au,0x0438u,0,0}, 8}, /* упаковки */
    {{0x0443u,0x043Fu,0x0430u,0x043Au,0x043Eu,0x0432u,0x043Au,0x0430u,0,0}, 8}, /* упаковка */
    {{0x043Fu,0x0430u,0x043Au,0x0435u,0x0442u,0x0438u,0x043Au,0x0438u,0,0}, 8}, /* пакетики */
    {{0x043Fu,0x0430u,0x043Au,0x0435u,0x0442u,0x0438u,0x043Au,0x0430u,0,0}, 8}, /* пакетика */
    /* len 7 */
    {{0x043Fu,0x0430u,0x043Au,0x0435u,0x0442u,0x0438u,0x043Au,0,0,0}, 7}, /* пакетик */
    {{0x043Fu,0x0430u,0x043Au,0x0435u,0x0442u,0x043Eu,0x0432u,0,0,0}, 7}, /* пакетов */
    {{0x0431u,0x0443u,0x0442u,0x044Bu,0x043Bu,0x043Eu,0x043Au,0,0,0}, 7}, /* бутылок */
    {{0x0431u,0x0443u,0x0442u,0x044Bu,0x043Bu,0x043Au,0x0438u,0,0,0}, 7}, /* бутылки */
    {{0x0431u,0x0443u,0x0442u,0x044Bu,0x043Bu,0x043Au,0x0430u,0,0,0}, 7}, /* бутылка */
    {{0x0440u,0x0443u,0x043Bu,0x043Eu,0x043Du,0x043Eu,0x0432u,0,0,0}, 7}, /* рулонов */
    /* len 6 */
    {{0x043Fu,0x0430u,0x043Au,0x0435u,0x0442u,0x0430u,0,0,0,0}, 6}, /* пакета */
    {{0x0440u,0x0443u,0x043Bu,0x043Eu,0x043Du,0x0430u,0,0,0,0}, 6}, /* рулона */
    /* len 5 */
    {{0x043Fu,0x0430u,0x0447u,0x0435u,0x043Au,0,0,0,0,0}, 5}, /* пачек */
    {{0x043Fu,0x0430u,0x0447u,0x043Au,0x0438u,0,0,0,0,0}, 5}, /* пачки */
    {{0x043Fu,0x0430u,0x0447u,0x043Au,0x0430u,0,0,0,0,0}, 5}, /* пачка */
    {{0x043Fu,0x0430u,0x043Au,0x0435u,0x0442u,0,0,0,0,0}, 5}, /* пакет */
    {{0x0431u,0x0430u,0x043Du,0x043Eu,0x043Au,0,0,0,0,0}, 5}, /* банок */
    {{0x0431u,0x0430u,0x043Du,0x043Au,0x0438u,0,0,0,0,0}, 5}, /* банки */
    {{0x0431u,0x0430u,0x043Du,0x043Au,0x0430u,0,0,0,0,0}, 5}, /* банка */
    {{0x0440u,0x0443u,0x043Bu,0x043Eu,0x043Du,0,0,0,0,0}, 5}, /* рулон */
    /* len 4 */
    {{0x0443u,0x043Fu,0x0430u,0x043Au,0,0,0,0,0,0}, 4}, /* упак */
    /* len 3 */
    {{0x043Fu,0x0430u,0x0447u,0,0,0,0,0,0,0}, 3}, /* пач */
    {{0x0431u,0x0443u,0x0442u,0,0,0,0,0,0,0}, 3}, /* бут */
    {{0x0431u,0x0430u,0x043Du,0,0,0,0,0,0,0}, 3}, /* бан */
    {{0x0440u,0x0443u,0x043Bu,0,0,0,0,0,0,0}, 3}, /* рул */
    /* len 2 */
    {{0x0448u,0x0442u,0,0,0,0,0,0,0,0}, 2}, /* шт */
    {{0x0443u,0x043Fu,0,0,0,0,0,0,0,0}, 2}  /* уп */
};

static void slot_reset_impl(void) {
    /* Pure and stateless: every call initializes its active slice. */
}

/* START_BLOCK_UTF8_AND_CHAR_CLASSES */
static bool utf8_next(const u8 *s, u32 n, u32 pos, u32 *cp_out, u32 *len_out) {
    u8 b0, b1, b2, b3;
    if (pos >= n) return false;
    b0 = s[pos];
    if (b0 < 0x80u) {
        *cp_out = (u32)b0;
        *len_out = 1u;
        return true;
    }
    if (b0 >= 0xC2u && b0 <= 0xDFu) {
        if (pos + 2u > n) return false;
        b1 = s[pos + 1u];
        if ((b1 & 0xC0u) != 0x80u) return false;
        *cp_out = (((u32)(b0 & 0x1Fu)) << 6) | (u32)(b1 & 0x3Fu);
        *len_out = 2u;
        return true;
    }
    if (b0 >= 0xE0u && b0 <= 0xEFu) {
        if (pos + 3u > n) return false;
        b1 = s[pos + 1u];
        b2 = s[pos + 2u];
        if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u) return false;
        if (b0 == 0xE0u && b1 < 0xA0u) return false;
        if (b0 == 0xEDu && b1 > 0x9Fu) return false;
        *cp_out = (((u32)(b0 & 0x0Fu)) << 12) | (((u32)(b1 & 0x3Fu)) << 6) | (u32)(b2 & 0x3Fu);
        *len_out = 3u;
        return true;
    }
    if (b0 >= 0xF0u && b0 <= 0xF4u) {
        if (pos + 4u > n) return false;
        b1 = s[pos + 1u];
        b2 = s[pos + 2u];
        b3 = s[pos + 3u];
        if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u || (b3 & 0xC0u) != 0x80u) return false;
        if (b0 == 0xF0u && b1 < 0x90u) return false;
        if (b0 == 0xF4u && b1 > 0x8Fu) return false;
        *cp_out = (((u32)(b0 & 0x07u)) << 18) | (((u32)(b1 & 0x3Fu)) << 12) |
                  (((u32)(b2 & 0x3Fu)) << 6) | (u32)(b3 & 0x3Fu);
        *len_out = 4u;
        return true;
    }
    return false;
}

static bool is_invisible_format(u32 cp) {
    return cp == 0x00ADu
        || (cp >= 0x200Bu && cp <= 0x200Fu)
        || (cp >= 0x202Au && cp <= 0x202Eu)
        || (cp >= 0x2060u && cp <= 0x206Fu)
        || cp == 0xFEFFu;
}

static bool is_py_space(u32 cp) {
    if (cp == 0x20u) return true;
    if (cp >= 0x09u && cp <= 0x0Du) return true;
    if (cp >= 0x1Cu && cp <= 0x1Fu) return true;
    if (cp == 0x85u || cp == 0xA0u || cp == 0x1680u) return true;
    if (cp >= 0x2000u && cp <= 0x200Au) return true;
    return cp == 0x2028u || cp == 0x2029u || cp == 0x202Fu || cp == 0x205Fu || cp == 0x3000u;
}

static bool is_digit(u32 cp) {
    return cp >= (u32)'0' && cp <= (u32)'9';
}

static u32 cp_lower(u32 cp) {
    if (cp >= (u32)'A' && cp <= (u32)'Z') return cp + 0x20u;
    if (cp >= 0x0410u && cp <= 0x042Fu) return cp + 0x20u;
    if (cp == 0x0401u) return 0x0451u;
    return cp;
}

static bool is_edge_alpha(u32 cp) {
    return (cp >= (u32)'a' && cp <= (u32)'z')
        || (cp >= (u32)'A' && cp <= (u32)'Z')
        || (cp >= 0x0410u && cp <= 0x044Fu)
        || cp == 0x0401u
        || cp == 0x0451u;
}

static bool is_edge(u32 cp) {
    return is_digit(cp) || is_edge_alpha(cp);
}

static bool is_word_cp(u32 cp) {
    return is_edge(cp)
        || cp == (u32)'_'
        || (cp >= 0x0400u && cp <= 0x0481u)
        || (cp >= 0x048Au && cp <= 0x04FFu)
        || (cp >= 0x00C0u && cp <= 0x00D6u)
        || (cp >= 0x00D8u && cp <= 0x00F6u)
        || (cp >= 0x00F8u && cp <= 0x00FFu);
}

/* Pinned Unicode 15.1.0 islower() table (190 runs, exact match to Python 3.13 str.islower). */
/* Encoding: (lo << 9) | (step2_bit << 8) | (hi - lo), sorted & disjoint. */
static const u32 k_lower_ranges[190] = {
    0x0000C219u, 0x00015400u, 0x00016A00u, 0x00017400u, 0x0001BE17u, 0x0001F007u, 0x00020336u, 0x00027110u,
    0x0002932Eu, 0x0002F504u, 0x0002FE01u, 0x00030702u, 0x00031000u, 0x00031801u, 0x00032400u, 0x00032A00u,
    0x00033202u, 0x00033C00u, 0x00034304u, 0x00035102u, 0x00035702u, 0x00036000u, 0x00036902u, 0x00037201u,
    0x00037A02u, 0x00038C00u, 0x00039200u, 0x00039910u, 0x0003BB12u, 0x0003E000u, 0x0003E702u, 0x0003F33Au,
    0x00046805u, 0x00047800u, 0x00047E01u, 0x00048400u, 0x00048F08u, 0x0004A043u, 0x00052A23u, 0x00058001u,
    0x0005C004u, 0x00068A00u, 0x0006E302u, 0x0006EE00u, 0x0006F403u, 0x00072000u, 0x00075822u, 0x0007A001u,
    0x0007AA02u, 0x0007B316u, 0x0007E003u, 0x0007EA00u, 0x0007F000u, 0x0007F601u, 0x0008602Fu, 0x0008C320u,
    0x00091734u, 0x0009850Cu, 0x00099F60u, 0x000AC028u, 0x0021A02Au, 0x0021F803u, 0x0027F005u, 0x00390008u,
    0x003A00BFu, 0x003C0394u, 0x003D2C07u, 0x003D3F60u, 0x003E0007u, 0x003E2005u, 0x003E4007u, 0x003E6007u,
    0x003E8005u, 0x003EA007u, 0x003EC007u, 0x003EE00Du, 0x003F0007u, 0x003F2007u, 0x003F4007u, 0x003F6004u,
    0x003F6C01u, 0x003F7C00u, 0x003F8402u, 0x003F8C01u, 0x003FA003u, 0x003FAC01u, 0x003FC007u, 0x003FE402u,
    0x003FEC01u, 0x0040E200u, 0x0040FE00u, 0x0041200Cu, 0x00421400u, 0x00421C01u, 0x00422600u, 0x00425E00u,
    0x00426800u, 0x00427200u, 0x00427801u, 0x00428C03u, 0x00429C00u, 0x0042E00Fu, 0x00430800u, 0x0049A019u,
    0x0058602Fu, 0x0058C200u, 0x0058CA01u, 0x0058D104u, 0x0058E302u, 0x0058E902u, 0x0058EE06u, 0x00590362u,
    0x0059C800u, 0x0059D902u, 0x0059E600u, 0x005A0025u, 0x005A4E00u, 0x005A5A00u, 0x014C832Cu, 0x014D031Au,
    0x014D3801u, 0x014E470Cu, 0x014E6001u, 0x014E673Cu, 0x014EE008u, 0x014EF502u, 0x014EFF08u, 0x014F1902u,
    0x014F2302u, 0x014F2801u, 0x014F2F12u, 0x014F5E00u, 0x014F6B0Eu, 0x014F9102u, 0x014FA308u, 0x014FE402u,
    0x014FED02u, 0x014FF201u, 0x0156602Au, 0x0156B80Du, 0x0156E04Fu, 0x01F60006u, 0x01F62604u, 0x01FE8219u,
    0x02085027u, 0x0209B023u, 0x020B2E0Au, 0x020B460Eu, 0x020B6606u, 0x020B7601u, 0x020F0000u, 0x020F0602u,
    0x020F0E29u, 0x020F6408u, 0x02198032u, 0x0231801Fu, 0x02DCC01Fu, 0x03A83419u, 0x03A89C06u, 0x03A8AC11u,
    0x03A90419u, 0x03A96C03u, 0x03A97702u, 0x03A97C05u, 0x03A98A0Au, 0x03A9D419u, 0x03AA3C19u, 0x03AAA419u,
    0x03AB0C19u, 0x03AB7419u, 0x03ABDC19u, 0x03AC4419u, 0x03ACAC19u, 0x03AD141Bu, 0x03AD8418u, 0x03ADB805u,
    0x03ADF818u, 0x03AE2C05u, 0x03AE6C18u, 0x03AEA005u, 0x03AEE018u, 0x03AF1405u, 0x03AF5418u, 0x03AF8805u,
    0x03AF9600u, 0x03BE0009u, 0x03BE1613u, 0x03BE4A05u, 0x03C0603Du, 0x03D24421u
};

static bool is_lower_cp(u32 cp) {
    u32 lo = 0u;
    u32 hi = (u32)(sizeof(k_lower_ranges) / sizeof(k_lower_ranges[0]));
    if (cp < 0x80u) return cp >= 0x61u && cp <= 0x7Au;
    if (cp >= 0x0430u && cp <= 0x045Fu) return true;
    while (lo < hi) {
        u32 mid = lo + ((hi - lo) >> 1);
        u32 ent = k_lower_ranges[mid];
        u32 r_lo = ent >> 9;
        u32 r_hi = r_lo + (ent & 0xFFu);
        if (cp < r_lo) {
            hi = mid;
        } else if (cp > r_hi) {
            lo = mid + 1u;
        } else {
            return ((ent & 0x100u) == 0u) || (((cp - r_lo) & 1u) == 0u);
        }
    }
    return false;
}

static bool is_mul_sep(u32 cp) {
    return cp == (u32)'x' || cp == (u32)'X' || cp == 0x00D7u
        || cp == 0x0445u || cp == 0x0425u || cp == (u32)'*';
}

static bool is_dash(u32 cp) {
    return cp == (u32)'-' || cp == 0x2013u || cp == 0x2014u;
}

static u32 cur_cp(u32 idx) {
    return (g_mask[idx] & 1u) ? (u32)' ' : g_cps[idx];
}

static bool match_lit_raw(u32 pos, u32 limit, const u16 *lit, u32 len) {
    u32 i;
    if (pos + len > limit) return false;
    for (i = 0u; i < len; i++) {
        if (cp_lower(g_cps[pos + i]) != (u32)lit[i]) return false;
    }
    return true;
}

static bool match_lit_masked(u32 pos, u32 limit, const u16 *lit, u32 len) {
    u32 i;
    if (pos + len > limit) return false;
    for (i = 0u; i < len; i++) {
        if (cp_lower(cur_cp(pos + i)) != (u32)lit[i]) return false;
    }
    return true;
}
/* END_BLOCK_UTF8_AND_CHAR_CLASSES */

/* START_BLOCK_NUMBER_AND_MATH */
static bool parse_num_masked(u32 pos, u32 limit, NumInfo *out) {
    u32 p = pos;
    u32 idig = 0u;
    u64 ipart = 0u;
    u32 fmicro = 0u;
    u8 has_sep = 0u;

    while (p < limit && idig < 12u && is_digit(cur_cp(p))) {
        ipart = ipart * 10u + (u64)(cur_cp(p) - (u32)'0');
        p++;
        idig++;
    }
    if (idig == 0u) return false;

    if (p + 1u < limit && (cur_cp(p) == (u32)'.' || cur_cp(p) == (u32)',') && is_digit(cur_cp(p + 1u))) {
        u32 fp = p + 1u;
        u32 fdig = 0u;
        u32 mult = 100000u;
        while (fp < limit && fdig < 6u && is_digit(cur_cp(fp))) {
            fmicro += (cur_cp(fp) - (u32)'0') * mult;
            mult /= 10u;
            fp++;
            fdig++;
        }
        has_sep = 1u;
        p = fp;
    }

    out->num_start = pos;
    out->num_end = p;
    out->int_part = ipart;
    out->frac_micro = fmicro;
    out->raw_micro = ipart * 1000000u + (u64)fmicro;
    out->int_digits = idig;
    out->has_sep = has_sep;
    return true;
}

static bool skip_num_raw(u32 pos, u32 limit, u32 *end_out) {
    u32 p = pos;
    u32 idig = 0u;
    while (p < limit && idig < 12u && is_digit(g_cps[p])) {
        p++;
        idig++;
    }
    if (idig == 0u) return false;
    if (p + 1u < limit && (g_cps[p] == (u32)'.' || g_cps[p] == (u32)',') && is_digit(g_cps[p + 1u])) {
        u32 fdig = 0u;
        p++;
        while (p < limit && fdig < 6u && is_digit(g_cps[p])) {
            p++;
            fdig++;
        }
    }
    *end_out = p;
    return true;
}

static bool parse_int_masked(u32 pos, u32 limit, u32 *val_out, u32 *end_out) {
    u32 c0;
    u32 p;
    u32 v;
    u32 d = 1u;
    if (pos >= limit) return false;
    c0 = cur_cp(pos);
    if (c0 < (u32)'1' || c0 > (u32)'9') return false;
    v = c0 - (u32)'0';
    p = pos + 1u;
    while (p < limit && d < 4u && is_digit(cur_cp(p))) {
        v = v * 10u + (cur_cp(p) - (u32)'0');
        p++;
        d++;
    }
    *val_out = v;
    *end_out = p;
    return true;
}

static bool mul_u64_u32_checked(u64 a, u32 b, u64 *out) {
    u64 lo = (a & 0xFFFFFFFFu) * (u64)b;
    u64 hi = (a >> 32) * (u64)b + (lo >> 32);
    if (hi > 0xFFFFFFFFu) return false;
    *out = (hi << 32) | (lo & 0xFFFFFFFFu);
    return true;
}

static bool scale_total_micro(u32 count, const NumInfo *ni, u8 is_milli, u64 *out_micro) {
    if (!is_milli) {
        return mul_u64_u32_checked(ni->raw_micro, count, out_micro);
    }
    {
        u64 q = ni->int_part * 1000u + (u64)(ni->frac_micro / 1000u);
        u32 r = ni->frac_micro % 1000u;
        u64 cq = (u64)count * q;
        u32 cr = count * r;
        u64 total = cq + (u64)(cr / 1000u);
        u32 rem = cr % 1000u;
        if (rem > 500u || (rem == 500u && (total & 1u) != 0u)) {
            if (total == UINT64_MAX) return false;
            total += 1u;
        }
        *out_micro = total;
        return true;
    }
}

static bool is_close_micro(u64 v, u64 first) {
    u64 diff = (v >= first) ? (v - first) : (first - v);
    u64 hi = (v >= first) ? v : first;
    if (diff <= 1u) return true;
    return diff <= (hi / 1000u);
}
/* END_BLOCK_NUMBER_AND_MATH */

/* START_BLOCK_FALSE_POSITIVE_GUARDS */
static bool check_range_before(u32 b_start, u32 start) {
    u32 p = start;
    while (p > b_start && is_py_space(g_cps[p - 1u])) p--;
    if (p == b_start || !is_dash(g_cps[p - 1u])) return false;
    p--;
    while (p > b_start && is_py_space(g_cps[p - 1u])) p--;
    return p > b_start && is_digit(g_cps[p - 1u]);
}

static bool is_unit_start(u32 lc) {
    return lc == 0x043Au || lc == 0x0433u || lc == 0x043Bu || lc == 0x043Cu
        || lc == 0x0448u || lc == 0x0442u || lc == 0x0440u
        || lc == (u32)'k' || lc == (u32)'g' || lc == (u32)'l' || lc == (u32)'m' || lc == (u32)'p';
}

static bool is_pack_start(u32 lc) {
    return lc == 0x043Fu || lc == 0x0443u || lc == 0x0431u || lc == 0x0440u || lc == 0x0448u;
}

static bool check_capacity_before(u32 b_start, u32 start) {
    static const u16 kw_do[2] = {0x0434u, 0x043Eu}; /* до */
    static const u16 kw_ot[2] = {0x043Eu, 0x0442u}; /* от */
    static const u16 kw_maks[4] = {0x043Cu, 0x0430u, 0x043Au, 0x0441u}; /* макс */
    static const u16 kw_maksimaln[10] = {
        0x043Cu,0x0430u,0x043Au,0x0441u,0x0438u,0x043Cu,0x0430u,0x043Bu,0x044Cu,0x043Du
    }; /* максимальн */
    static const u16 kw_nagruzk[7] = {
        0x043Du,0x0430u,0x0433u,0x0440u,0x0443u,0x0437u,0x043Au
    }; /* нагрузк */
    static const u16 kw_vyderzhiva[9] = {
        0x0432u,0x044Bu,0x0434u,0x0435u,0x0440u,0x0436u,0x0438u,0x0432u,0x0430u
    }; /* выдержива */
    static const u16 kw_zagruzk[7] = {
        0x0437u,0x0430u,0x0433u,0x0440u,0x0443u,0x0437u,0x043Au
    }; /* загрузк */
    static const u16 kw_gruzopod[8] = {
        0x0433u,0x0440u,0x0443u,0x0437u,0x043Eu,0x043Fu,0x043Eu,0x0434u
    }; /* грузопод */
    static const u16 kw_mnost[5] = {
        0x043Cu,0x043Du,0x043Eu,0x0441u,0x0442u
    }; /* мност */

    u32 w_end = start;
    u32 w_start;
    u32 p;

    if (w_end == b_start || !is_py_space(g_cps[w_end - 1u])) return false;
    while (w_end > b_start && is_py_space(g_cps[w_end - 1u])) w_end--;
    if (w_end == b_start || !is_word_cp(g_cps[w_end - 1u])) return false;

    /* Find maximal word ending at w_end in O(word_len) */
    w_start = w_end;
    while (w_start > b_start && is_word_cp(g_cps[w_start - 1u])) w_start--;

    /* Exact keywords ending at w_end ("до" also covers "весом\s+до") */
    if (w_end - w_start >= 2u && match_lit_raw(w_end - 2u, w_end, kw_do, 2u)) {
        u32 do_pos = w_end - 2u;
        if (do_pos == b_start || !is_edge(g_cps[do_pos - 1u])) return true;
    }
    if (w_end - w_start >= 2u && match_lit_raw(w_end - 2u, w_end, kw_ot, 2u)) {
        u32 op = w_end - 2u;
        if (op == b_start || !is_edge(g_cps[op - 1u])) return true;
    }
    if (w_end - w_start >= 4u && match_lit_raw(w_end - 4u, w_end, kw_maks, 4u)) {
        u32 mp = w_end - 4u;
        if (mp == b_start || !is_edge(g_cps[mp - 1u])) return true;
    }

    /* Prefix + \w* words ending at w_end (all chars in w_start..w_end are already word_cp!) */
    for (p = w_start; p < w_end; p++) {
        u32 lc;
        if (p > b_start && is_edge(g_cps[p - 1u])) continue;
        lc = cp_lower(g_cps[p]);
        if (lc == 0x043Cu && w_end - p >= 10u && match_lit_raw(p, w_end, kw_maksimaln, 10u)) {
            return true;
        }
        if (lc == 0x043Du && w_end - p >= 7u && match_lit_raw(p, w_end, kw_nagruzk, 7u)) {
            return true;
        }
        if (lc == 0x0432u && w_end - p >= 9u && match_lit_raw(p, w_end, kw_vyderzhiva, 9u)) {
            return true;
        }
        if (lc == 0x0437u && w_end - p >= 7u && match_lit_raw(p, w_end, kw_zagruzk, 7u)) {
            return true;
        }
        if (lc == 0x0433u && w_end - p >= 15u && match_lit_raw(p, w_end, kw_gruzopod, 8u)) {
            u32 c8 = cp_lower(g_cps[p + 8u]);
            u32 c9 = cp_lower(g_cps[p + 9u]);
            if ((c8 == 0x044Au || c8 == 0x044Cu) && (c9 == 0x0435u || c9 == 0x0451u)
                && match_lit_raw(p + 10u, w_end, kw_mnost, 5u)) {
                return true;
            }
        }
    }
    return false;
}

static bool check_range_after(u32 end, u32 a_end) {
    u32 p = end;
    u32 num_end;
    u32 u;
    u32 fc;
    while (p < a_end && is_py_space(g_cps[p])) p++;
    if (p >= a_end || !is_dash(g_cps[p])) return false;
    p++;
    while (p < a_end && is_py_space(g_cps[p])) p++;
    if (!skip_num_raw(p, a_end, &num_end)) return false;
    p = num_end;
    while (p < a_end && is_py_space(g_cps[p])) p++;
    if (p >= a_end) return false;
    fc = cp_lower(g_cps[p]);
    if (!is_unit_start(fc)) return false;
    for (u = 0u; u < 40u; u++) {
        u32 ulen = (u32)k_units[u].len;
        if ((u32)k_units[u].cps[0] != fc) continue;
        if (match_lit_raw(p, a_end, k_units[u].cps, ulen)) {
            u32 after_u = p + ulen;
            if (after_u == a_end || !is_edge(g_cps[after_u])) return true;
        }
    }
    return false;
}

static bool check_compound_denom_after(u32 end, u32 a_end) {
    static const u16 kw_as[2] = {0x0430u, 0x0441u}; /* ас */
    static const u16 kw_min[3] = {0x043Cu, 0x0438u, 0x043Du}; /* мин */
    static const u16 kw_sek[3] = {0x0441u, 0x0435u, 0x043Au}; /* сек */
    static const u16 kw_sut[3] = {0x0441u, 0x0443u, 0x0442u}; /* сут */
    static const u16 kw_dn[2] = {0x0434u, 0x043Du}; /* дн */
    static const u16 kw_km[2] = {0x043Au, 0x043Cu}; /* км */
    static const u16 kw_sm[2] = {0x0441u, 0x043Cu}; /* см */

    u32 p = end;
    u32 num_end;
    u32 q;

    while (p < a_end && is_py_space(g_cps[p])) p++;
    if (p >= a_end || g_cps[p] != (u32)'/') return false;
    p++;
    while (p < a_end && is_py_space(g_cps[p])) p++;
    if (p >= a_end) return false;
    if (is_edge_alpha(g_cps[p])) return true;

    if (!skip_num_raw(p, a_end, &num_end)) return false;
    p = num_end;
    while (p < a_end && is_py_space(g_cps[p])) p++;
    if (p >= a_end) return false;

    /* ч(?:ас\w*)? */
    if (cp_lower(g_cps[p]) == 0x0447u) {
        q = p + 1u;
        if (match_lit_raw(q, a_end, kw_as, 2u)) {
            q += 2u;
            while (q < a_end && is_word_cp(g_cps[q])) q++;
            if (q == a_end || !is_edge(g_cps[q])) return true;
        }
        q = p + 1u;
        if (q == a_end || !is_edge(g_cps[q])) return true;
    }
    /* мин\w* */
    if (match_lit_raw(p, a_end, kw_min, 3u)) {
        q = p + 3u;
        while (q < a_end && is_word_cp(g_cps[q])) q++;
        if (q == a_end || !is_edge(g_cps[q])) return true;
    }
    /* сек\w* */
    if (match_lit_raw(p, a_end, kw_sek, 3u)) {
        q = p + 3u;
        while (q < a_end && is_word_cp(g_cps[q])) q++;
        if (q == a_end || !is_edge(g_cps[q])) return true;
    }
    /* сут\w* */
    if (match_lit_raw(p, a_end, kw_sut, 3u)) {
        q = p + 3u;
        while (q < a_end && is_word_cp(g_cps[q])) q++;
        if (q == a_end || !is_edge(g_cps[q])) return true;
    }
    /* дн\w* */
    if (match_lit_raw(p, a_end, kw_dn, 2u)) {
        q = p + 2u;
        while (q < a_end && is_word_cp(g_cps[q])) q++;
        if (q == a_end || !is_edge(g_cps[q])) return true;
    }
    /* км */
    if (match_lit_raw(p, a_end, kw_km, 2u)) {
        q = p + 2u;
        if (q == a_end || !is_edge(g_cps[q])) return true;
    }
    /* м[23]? */
    if (cp_lower(g_cps[p]) == 0x043Cu) {
        q = p + 1u;
        if (q < a_end && (g_cps[q] == (u32)'2' || g_cps[q] == (u32)'3')) q++;
        if (q == a_end || !is_edge(g_cps[q])) return true;
    }
    /* см[23]? */
    if (match_lit_raw(p, a_end, kw_sm, 2u)) {
        q = p + 2u;
        if (q < a_end && (g_cps[q] == (u32)'2' || g_cps[q] == (u32)'3')) q++;
        if (q == a_end || !is_edge(g_cps[q])) return true;
    }
    return false;
}

static bool check_horsepower_after(u32 end, u32 a_end) {
    u32 p = end;
    if (p < a_end && g_cps[p] == (u32)'.') p++;
    while (p < a_end && is_py_space(g_cps[p])) p++;
    if (p >= a_end || cp_lower(g_cps[p]) != 0x0441u) return false; /* с */
    p++;
    return p == a_end || g_cps[p] == (u32)'.' || !is_edge(g_cps[p]);
}

static bool check_year_v_after(u32 end, u32 a_end) {
    u32 p = end;
    if (p < a_end && g_cps[p] == (u32)'.') p++;
    while (p < a_end && is_py_space(g_cps[p])) p++;
    if (p >= a_end || cp_lower(g_cps[p]) != 0x0432u) return false; /* в */
    p++;
    return p == a_end || !is_edge(g_cps[p]);
}

static bool is_tech_attached_g_num(const NumInfo *ni) {
    u32 len = ni->num_end - ni->num_start;
    if (!ni->has_sep) {
        if (len == 1u) {
            u32 c0 = g_cps[ni->num_start];
            return c0 == (u32)'2' || c0 == (u32)'3' || c0 == (u32)'4'
                || c0 == (u32)'5' || c0 == (u32)'6' || c0 == (u32)'8';
        }
        if (len == 2u) {
            u32 v = (g_cps[ni->num_start] - (u32)'0') * 10u + (g_cps[ni->num_start + 1u] - (u32)'0');
            if (g_cps[ni->num_start] == (u32)'0') return false;
            return v == 12u || v == 16u || v == 24u || v == 32u || v == 48u || v == 64u || v == 96u;
        }
        if (len == 3u) {
            u32 v = (g_cps[ni->num_start] - (u32)'0') * 100u
                  + (g_cps[ni->num_start + 1u] - (u32)'0') * 10u
                  + (g_cps[ni->num_start + 2u] - (u32)'0');
            if (g_cps[ni->num_start] == (u32)'0') return false;
            return v == 128u || v == 256u || v == 512u;
        }
        return false;
    }
    if (len == 3u) {
        u32 c0 = g_cps[ni->num_start];
        u32 c2 = g_cps[ni->num_start + 2u];
        return (c0 == (u32)'2' && c2 == (u32)'4') || (c0 == (u32)'5' && c2 == (u32)'8');
    }
    return false;
}

static bool is_false_positive(u32 cp_len, bool has_lower, const MatchInfo *m) {
    u32 b_start = (m->match_start > 64u) ? (m->match_start - 64u) : 0u;
    u32 a_end = (m->match_end + 48u <= cp_len) ? (m->match_end + 48u) : cp_len;

    if (check_range_before(b_start, m->match_start)
        || check_capacity_before(b_start, m->match_start)
        || check_range_after(m->match_end, a_end)
        || check_compound_denom_after(m->match_end, a_end)) {
        return true;
    }

    /* Horsepower ("3.5 л.с.", "7 л. с.") */
    if (m->unit_idx == UNIT_IDX_CYR_L
        && (m->has_dot || (m->match_end < a_end && g_cps[m->match_end] == (u32)'.'))
        && check_horsepower_after(m->match_end, a_end)) {
        return true;
    }

    /* Attached single-letter Latin 'g'/'G' */
    if (m->unit_idx == UNIT_IDX_LAT_G && m->gap_len == 0u) {
        if (is_tech_attached_g_num(&m->num)) return true;
        if (g_cps[m->unit_start] == (u32)'G') {
            if (has_lower) return true;
            if (!m->num.has_sep && m->num.int_digits <= 9u && m->num.int_part >= 2000u) {
                return true;
            }
        }
    }

    /* Attached uppercase 'PC' */
    if (m->unit_idx == UNIT_IDX_LAT_PC && m->gap_len == 0u
        && g_cps[m->unit_start] == (u32)'P' && g_cps[m->unit_start + 1u] == (u32)'C') {
        return true;
    }

    /* Years like "2024 г.", "2025 г", "2000 г.в." */
    if (m->unit_idx == UNIT_IDX_CYR_G && !m->num.has_sep && m->num.int_digits == 4u) {
        u64 year = m->num.int_part;
        if (year >= 1950u && year <= 2099u
            && (year != 2000u || m->has_dot || check_year_v_after(m->match_end, a_end))) {
            return true;
        }
    }

    return false;
}
/* END_BLOCK_FALSE_POSITIVE_GUARDS */

/* START_BLOCK_PASS_MATCHERS */
static bool match_num_unit_tail(u32 pos, u32 cp_len, MatchInfo *out) {
    NumInfo ni;
    u32 p;
    u32 gap = 0u;
    u32 u;
    u32 fc;

    if (!parse_num_masked(pos, cp_len, &ni)) return false;
    p = ni.num_end;
    while (p < cp_len && gap < 4u && is_py_space(cur_cp(p))) {
        p++;
        gap++;
    }
    if (p >= cp_len) return false;
    fc = cp_lower(cur_cp(p));
    if (!is_unit_start(fc)) return false;
    for (u = 0u; u < 40u; u++) {
        u32 ulen = (u32)k_units[u].len;
        if ((u32)k_units[u].cps[0] != fc) continue;
        if (match_lit_masked(p, cp_len, k_units[u].cps, ulen)) {
            u32 u_end = p + ulen;
            u32 end = u_end;
            u8 has_dot = 0u;
            if (u_end < cp_len && cur_cp(u_end) == (u32)'.'
                && (u_end + 1u == cp_len || !is_edge(cur_cp(u_end + 1u)))) {
                has_dot = 1u;
                end = u_end + 1u;
            }
            if (end == cp_len || !is_edge(cur_cp(end))) {
                out->num = ni;
                out->gap_len = gap;
                out->unit_start = p;
                out->unit_idx = u;
                out->has_dot = has_dot;
                out->match_end = end;
                return true;
            }
        }
    }
    return false;
}

static bool try_mul_sep_and_tail(u32 after_pack, u32 cp_len, MatchInfo *out) {
    u32 p = after_pack;
    u32 ws = 0u;
    while (p < cp_len && ws < 4u && is_py_space(cur_cp(p))) { p++; ws++; }
    if (p >= cp_len || !is_mul_sep(cur_cp(p))) return false;
    p++;
    ws = 0u;
    while (p < cp_len && ws < 4u && is_py_space(cur_cp(p))) { p++; ws++; }
    return match_num_unit_tail(p, cp_len, out);
}

static bool match_multipack_count_first(u32 start, u32 cp_len, MatchInfo *out) {
    u32 count;
    u32 c_end;
    u32 p;
    u32 ws = 0u;
    u32 k;

    if (!parse_int_masked(start, cp_len, &count, &c_end)) return false;
    out->match_start = start;
    out->count = count;

    /* Try with optional (?:\s{0,4}PACK\.?) first (O(1) first-char skip) */
    p = c_end;
    while (p < cp_len && ws < 4u && is_py_space(cur_cp(p))) { p++; ws++; }
    if (p < cp_len) {
        u32 fc = cp_lower(cur_cp(p));
        if (is_pack_start(fc)) {
            for (k = 0u; k < 29u; k++) {
                u32 plen = (u32)k_packs[k].len;
                if ((u32)k_packs[k].cps[0] != fc) continue;
                if (match_lit_masked(p, cp_len, k_packs[k].cps, plen)) {
                    u32 pe = p + plen;
                    if (pe < cp_len && cur_cp(pe) == (u32)'.') {
                        if (try_mul_sep_and_tail(pe + 1u, cp_len, out)) return true;
                    }
                    if (try_mul_sep_and_tail(pe, cp_len, out)) return true;
                }
            }
        }
    }
    /* Fallback without PACK container */
    return try_mul_sep_and_tail(c_end, cp_len, out);
}

static bool try_po_and_tail(u32 after_pack, u32 cp_len, MatchInfo *out) {
    u32 p = after_pack;
    u32 ws = 0u;
    while (p < cp_len && ws < 4u && is_py_space(cur_cp(p))) { p++; ws++; }
    if (ws == 0u || p + 2u > cp_len) return false;
    if (cp_lower(cur_cp(p)) != 0x043Fu || cp_lower(cur_cp(p + 1u)) != 0x043Eu) return false; /* по */
    p += 2u;
    ws = 0u;
    while (p < cp_len && ws < 4u && is_py_space(cur_cp(p))) { p++; ws++; }
    if (ws == 0u) return false;
    return match_num_unit_tail(p, cp_len, out);
}

static bool match_multipack_po(u32 start, u32 cp_len, MatchInfo *out) {
    u32 count;
    u32 c_end;
    u32 p;
    u32 ws = 0u;
    u32 k;

    if (!parse_int_masked(start, cp_len, &count, &c_end)) return false;
    out->match_start = start;
    out->count = count;

    p = c_end;
    while (p < cp_len && ws < 4u && is_py_space(cur_cp(p))) { p++; ws++; }
    if (p < cp_len) {
        u32 fc = cp_lower(cur_cp(p));
        if (is_pack_start(fc)) {
            for (k = 0u; k < 29u; k++) {
                u32 plen = (u32)k_packs[k].len;
                if ((u32)k_packs[k].cps[0] != fc) continue;
                if (match_lit_masked(p, cp_len, k_packs[k].cps, plen)) {
                    u32 pe = p + plen;
                    if (pe < cp_len && cur_cp(pe) == (u32)'.') {
                        if (try_po_and_tail(pe + 1u, cp_len, out)) return true;
                    }
                    if (try_po_and_tail(pe, cp_len, out)) return true;
                }
            }
        }
    }
    return try_po_and_tail(c_end, cp_len, out);
}

static bool match_multipack_unit_first(u32 start, u32 cp_len, MatchInfo *out) {
    NumInfo ni;
    u32 p;
    u32 gap = 0u;
    u32 u;
    u32 fc;

    if (!parse_num_masked(start, cp_len, &ni)) return false;
    p = ni.num_end;
    while (p < cp_len && gap < 4u && is_py_space(cur_cp(p))) { p++; gap++; }
    if (p >= cp_len) return false;
    fc = cp_lower(cur_cp(p));
    if (!is_unit_start(fc)) return false;

    for (u = 0u; u < 40u; u++) {
        u32 ulen = (u32)k_units[u].len;
        if ((u32)k_units[u].cps[0] != fc) continue;
        if (!match_lit_masked(p, cp_len, k_units[u].cps, ulen)) continue;
        {
            u32 u_end = p + ulen;
            u32 q = u_end;
            u8 has_dot = 0u;
            u32 ws = 0u;
            u32 count;
            u32 c_end;
            u32 pk;
            u32 k;

            if (q < cp_len && cur_cp(q) == (u32)'.'
                && (q + 1u == cp_len || is_mul_sep(cur_cp(q + 1u)) || !is_edge(cur_cp(q + 1u)))) {
                has_dot = 1u;
                q++;
            }
            while (q < cp_len && ws < 4u && is_py_space(cur_cp(q))) { q++; ws++; }
            if (q >= cp_len || !is_mul_sep(cur_cp(q))) continue;
            q++;
            ws = 0u;
            while (q < cp_len && ws < 4u && is_py_space(cur_cp(q))) { q++; ws++; }
            if (!parse_int_masked(q, cp_len, &count, &c_end)) continue;

            /* Optional trailing (?:\s{0,4}PACK\.?)?(?![_EDGE]) */
            pk = c_end;
            ws = 0u;
            while (pk < cp_len && ws < 4u && is_py_space(cur_cp(pk))) { pk++; ws++; }
            if (pk < cp_len) {
                u32 pfc = cp_lower(cur_cp(pk));
                if (is_pack_start(pfc)) {
                    for (k = 0u; k < 29u; k++) {
                        u32 plen = (u32)k_packs[k].len;
                        if ((u32)k_packs[k].cps[0] != pfc) continue;
                        if (match_lit_masked(pk, cp_len, k_packs[k].cps, plen)) {
                            u32 pe = pk + plen;
                            if (pe < cp_len && cur_cp(pe) == (u32)'.'
                                && (pe + 1u == cp_len || !is_edge(cur_cp(pe + 1u)))) {
                                out->match_start = start;
                                out->match_end = pe + 1u;
                                out->count = count;
                                out->num = ni;
                                out->gap_len = gap;
                                out->unit_start = p;
                                out->unit_idx = u;
                                out->has_dot = has_dot;
                                return true;
                            }
                            if (pe == cp_len || !is_edge(cur_cp(pe))) {
                                out->match_start = start;
                                out->match_end = pe;
                                out->count = count;
                                out->num = ni;
                                out->gap_len = gap;
                                out->unit_start = p;
                                out->unit_idx = u;
                                out->has_dot = has_dot;
                                return true;
                            }
                        }
                    }
                }
            }
            if (c_end == cp_len || !is_edge(cur_cp(c_end))) {
                out->match_start = start;
                out->match_end = c_end;
                out->count = count;
                out->num = ni;
                out->gap_len = gap;
                out->unit_start = p;
                out->unit_idx = u;
                out->has_dot = has_dot;
                return true;
            }
        }
    }
    return false;
}

static bool match_single_qty(u32 start, u32 cp_len, MatchInfo *out) {
    out->match_start = start;
    out->count = 1u;
    return match_num_unit_tail(start, cp_len, out);
}
/* END_BLOCK_PASS_MATCHERS */

/* START_BLOCK_SLOT_IMPL */
static i32 slot_impl(const u8 *in, u32 n, u8 *out, u32 cap) {
    u32 byte_pos = 0u;
    u32 cp_len = 0u;
    u32 invis_count = 0u;
    bool has_lower = false;
    bool has_digit = false;
    bool has_mul_sep = false;
    bool has_po_letter = false;
    u32 span_count = 0u;
    u8 has_multipack = 0u;
    u32 pass;

    if (n > SHR_MAX_IN) return SHR_E_IN_LEN;

    while (byte_pos < n) {
        u32 cp = 0u;
        u32 clen = 0u;
        if (!utf8_next(in, n, byte_pos, &cp, &clen)) return SHR_E_UTF8;
        byte_pos += clen;
        if (is_invisible_format(cp)) {
            invis_count++;
        } else {
            g_cps[cp_len] = cp;
            if (!has_lower && is_lower_cp(cp)) has_lower = true;
            if (!has_digit && is_digit(cp)) has_digit = true;
            if (!has_mul_sep && is_mul_sep(cp)) has_mul_sep = true;
            if (!has_po_letter && (cp == 0x043Fu || cp == 0x041Fu)) has_po_letter = true;
            cp_len++;
        }
    }

    if (has_digit) sb_memset(g_mask, 0, cp_len);

    for (pass = 0u; pass < 4u; pass++) {
        u32 pass_span_start = span_count;
        u32 pos = 0u;
        if (!has_digit) break;
        if ((pass == 0u || pass == 2u) && !has_mul_sep) continue;
        if (pass == 1u && !has_po_letter) continue;
        while (pos < cp_len) {
            MatchInfo mi;
            bool matched = false;

            if (!is_digit(g_cps[pos]) || (g_mask[pos] & 1u)) {
                pos++;
                continue;
            }
            if (pos > 0u && is_edge(cur_cp(pos - 1u))) {
                pos++;
                continue;
            }

            if (pass == 0u) {
                matched = match_multipack_count_first(pos, cp_len, &mi);
            } else if (pass == 1u) {
                matched = match_multipack_po(pos, cp_len, &mi);
            } else if (pass == 2u) {
                matched = match_multipack_unit_first(pos, cp_len, &mi);
            } else {
                matched = match_single_qty(pos, cp_len, &mi);
            }

            if (!matched) {
                do {
                    pos++;
                } while (pos < cp_len && is_digit(g_cps[pos]) && !g_mask[pos]);
                continue;
            }

            /* Advance past regex match just like re.finditer, even if rejected below */
            pos = mi.match_end;

            if (pass < 3u && (mi.count < 1u || mi.count > SHR_MAX_MULTIPACK)) continue;
            if (mi.num.raw_micro == 0u) continue;
            if (is_false_positive(cp_len, has_lower, &mi)) continue;

            {
                u64 total_micro = 0u;
                u8 fam = k_units[mi.unit_idx].fam;
                u8 is_milli = k_units[mi.unit_idx].is_milli;
                if (!scale_total_micro(mi.count, &mi.num, is_milli, &total_micro)) {
                    return SHR_E_OVERFLOW;
                }
                if (total_micro > 0u) {
                    if (span_count >= SHR_MAX_SPANS) return SHR_E_OVERFLOW;
                    g_spans[span_count].start_cp = mi.match_start;
                    g_spans[span_count].end_cp = mi.match_end;
                    g_spans[span_count].micro = total_micro;
                    g_spans[span_count].fam = fam;
                    span_count++;
                    if (pass < 3u) has_multipack = 1u;
                }
            }
        }

        /* Apply blanks from this multipack pass before the next pass runs */
        if (pass < 3u) {
            u32 s_idx;
            for (s_idx = pass_span_start; s_idx < span_count; s_idx++) {
                u32 k;
                for (k = g_spans[s_idx].start_cp; k < g_spans[s_idx].end_cp; k++) {
                    g_mask[k] = 1u;
                }
            }
        }
    }

    /* Group by family in first-seen order; collapse equivalent repeats, omit conflicts */
    {
        u64 fam_first[4] = {0u, 0u, 0u, 0u};
        u8 fam_seen[4] = {0u, 0u, 0u, 0u};
        u8 fam_ambig[4] = {0u, 0u, 0u, 0u};
        u8 seen_order[3] = {0u, 0u, 0u};
        u32 seen_count = 0u;
        u32 i;
        u8 flags = 0u;
        u8 family_order = 0u;
        u32 resolved_ord_idx = 0u;
        u8 primary_family = FAM_NONE;
        u64 primary_qty_micro = 0u;
        u64 kg_micro = 0u;
        u64 l_micro = 0u;
        u64 pcs_micro = 0u;
        u32 out_len = 48u + span_count * 8u;

        if (out_len > cap) return SLOT_E_OUT_CAP;

        for (i = 0u; i < span_count; i++) {
            u8 f = g_spans[i].fam;
            u64 v = g_spans[i].micro;
            if (!fam_seen[f]) {
                fam_seen[f] = 1u;
                fam_first[f] = v;
                seen_order[seen_count++] = f;
            } else if (!fam_ambig[f]) {
                if (!is_close_micro(v, fam_first[f])) {
                    fam_ambig[f] = 1u;
                }
            }
        }

        for (i = 0u; i < seen_count; i++) {
            u8 f = seen_order[i];
            if (!fam_ambig[f]) {
                family_order |= (u8)((f & 3u) << (resolved_ord_idx * 2u));
                resolved_ord_idx++;
            }
        }

        if (fam_seen[FAM_KG]) {
            if (!fam_ambig[FAM_KG]) { flags |= FLAG_HAS_KG; kg_micro = fam_first[FAM_KG]; }
            else { flags |= FLAG_AMBIG_KG; }
        }
        if (fam_seen[FAM_L]) {
            if (!fam_ambig[FAM_L]) { flags |= FLAG_HAS_L; l_micro = fam_first[FAM_L]; }
            else { flags |= FLAG_AMBIG_L; }
        }
        if (fam_seen[FAM_PCS]) {
            if (!fam_ambig[FAM_PCS]) { flags |= FLAG_HAS_PCS; pcs_micro = fam_first[FAM_PCS]; }
            else { flags |= FLAG_AMBIG_PCS; }
        }
        if (has_multipack) flags |= FLAG_HAS_MULTIPACK;
        if (invis_count > 0u) flags |= FLAG_HAD_INVISIBLES;

        if (flags & FLAG_HAS_KG) {
            primary_family = FAM_KG;
            primary_qty_micro = kg_micro;
        } else if (flags & FLAG_HAS_L) {
            primary_family = FAM_L;
            primary_qty_micro = l_micro;
        } else if (flags & FLAG_HAS_PCS) {
            primary_family = FAM_PCS;
            primary_qty_micro = pcs_micro;
        }

        out[0] = 1u;
        out[1] = flags;
        out[2] = primary_family;
        out[3] = family_order;
        sb_put_le16(out + 4, (u16)span_count);
        sb_put_le16(out + 6, 0u);
        sb_put_le32(out + 8, cp_len);
        sb_put_le32(out + 12, invis_count);
        sb_put_le64(out + 16, kg_micro);
        sb_put_le64(out + 24, l_micro);
        sb_put_le64(out + 32, pcs_micro);
        sb_put_le64(out + 40, primary_qty_micro);

        for (i = 0u; i < span_count; i++) {
            sb_put_le32(out + 48u + i * 8u, g_spans[i].start_cp);
            sb_put_le32(out + 48u + i * 8u + 4u, g_spans[i].end_cp);
        }

        return (i32)out_len;
    }
}
/* END_BLOCK_SLOT_IMPL */

SLOT_DEFINE()
