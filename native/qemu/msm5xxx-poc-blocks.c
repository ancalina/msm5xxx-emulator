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
