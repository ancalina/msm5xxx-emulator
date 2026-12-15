#include <string.h>
#include "msm5xxx-poc-blocks.h"

MSM5xxxPOCBlock *msm5xxx_poc_blocks;

void msm5xxx_poc_block_register(MSM5xxxPOCBlock *block)
{
    MSM5xxxPOCBlock **p = &msm5xxx_poc_blocks;

    /* Constructor order is link order; sort so hooks run the same everywhere. */
    while (*p && strcmp((*p)->name, block->name) < 0) {
        p = &(*p)->next;
    }
    block->next = *p;
    *p = block;
}

bool msm5xxx_poc_bank_ranges_overlap(uint32_t off_a, uint32_t size_a,
                                     uint32_t off_b, uint32_t size_b)
{
    uint64_t end_a = (uint64_t)off_a + size_a;
    uint64_t end_b = (uint64_t)off_b + size_b;

    if (!size_a || !size_b) {
        return false;
    }
    return (uint64_t)off_a < end_b && (uint64_t)off_b < end_a;
}

const char *msm5xxx_poc_bank_validate_desc(const MSM5xxxPOCBankRangeDesc *desc,
                                           uint32_t window_size)
{
    if (!desc) {
        return "register range descriptor is null";
    }
    if (!desc->name || !*desc->name) {
        return "register range name must be non-empty";
    }
    if (desc->size == 0) {
        return "register range size must be non-zero";
    }
    /* shortcut: direct per-offset stats array up to 64 KiB; upgrade to sparse map if a block needs a wider window */
    if (desc->size > MSM5XXX_POC_BANK_MAX_RANGE_SIZE) {
        return "register range size exceeds bank limit";
    }
    if (desc->offset >= window_size || desc->size > window_size - desc->offset) {
        return "register range exceeds chip window";
    }
    return NULL;
}

void msm5xxx_poc_bank_stat_record(MSM5xxxPOCBankRegStat *stat, bool is_write,
                                  uint64_t value, uint64_t now_ns)
{
    if (!stat->accessed) {
        stat->accessed = true;
        stat->first_access_ns = now_ns;
    }
    if (is_write) {
        stat->writes++;
    } else {
        stat->reads++;
    }
    stat->last_value = value;
}

static bool valid_layout_token(const char *text, size_t len, size_t max_len)
{
    if (len == 0 || len >= max_len) {
        return false;
    }
    if (len == 7 && memcmp(text, "unknown", 7) == 0) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)text[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '-' || c == '_';
        if (!ok) {
            return false;
        }
    }
    return true;
}

static bool parse_hex_u32(const char *text, uint32_t *out)
{
    if (!text || !*text) {
        return false;
    }
    if (text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
        text += 2;
        if (!*text) {
            return false;
        }
    }
    uint64_t value = 0;
    size_t digits = 0;
    for (const char *p = text; *p; p++) {
        unsigned digit;
        if (*p >= '0' && *p <= '9') {
            digit = (unsigned)(*p - '0');
        } else if (*p >= 'a' && *p <= 'f') {
            digit = 10u + (unsigned)(*p - 'a');
        } else if (*p >= 'A' && *p <= 'F') {
            digit = 10u + (unsigned)(*p - 'A');
        } else {
            return false;
        }
        if (++digits > 8) {
            return false;
        }
        value = (value << 4) | digit;
    }
    *out = (uint32_t)value;
    return true;
}

const char *msm5xxx_poc_chip_layout_parse_family(const char *value,
                                                 MSM5xxxPOCChipLayout *out)
{
    if (!value || !*value) {
        out->has_family = false;
        out->family[0] = '\0';
        return NULL;
    }
    size_t len = strlen(value);
    if (!valid_layout_token(value, len, sizeof(out->family))) {
        return "expected a known chip family token (1..31 chars of [A-Za-z0-9_-])";
    }
    memcpy(out->family, value, len + 1);
    out->has_family = true;
    return NULL;
}

const char *msm5xxx_poc_chip_layout_parse_block(const char *value,
                                                MSM5xxxPOCBlockLayout *out)
{
    if (!value || !*value) {
        memset(out, 0, sizeof(*out));
        return NULL;
    }
    const char *colon = strchr(value, ':');
    size_t variant_len = colon ? (size_t)(colon - value) : strlen(value);
    if (!valid_layout_token(value, variant_len, sizeof(out->variant))) {
        return "expected <variant> or <variant>:<hex-base> with a known variant token";
    }
    MSM5xxxPOCBlockLayout parsed;
    memset(&parsed, 0, sizeof(parsed));
    memcpy(parsed.variant, value, variant_len);
    parsed.variant[variant_len] = '\0';
    parsed.present = true;
    if (colon) {
        if (!parse_hex_u32(colon + 1, &parsed.base)) {
            return "expected a 32-bit hexadecimal base address after ':'";
        }
        parsed.has_base = true;
    }
    *out = parsed;
    return NULL;
}
