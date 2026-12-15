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
