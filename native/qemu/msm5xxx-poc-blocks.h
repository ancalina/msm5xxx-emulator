#ifndef MSM5XXX_POC_BLOCKS_H
#define MSM5XXX_POC_BLOCKS_H

/*
 * Chip-block models register themselves, so adding one touches only its own
 * msm5xxx-poc-<block>.c/.h files. Hooks run after the machine's own init,
 * reset and property registration, in block-name order; finalization also
 * runs in block-name order.
 */
struct ObjectClass;
struct MSM5xxxPOCMachineState;

typedef struct MSM5xxxPOCBlock MSM5xxxPOCBlock;
struct MSM5xxxPOCBlock {
    const char *name;
    void (*class_init)(struct ObjectClass *oc);
    void (*init)(struct MSM5xxxPOCMachineState *s);
    void (*reset)(struct MSM5xxxPOCMachineState *s);
    void (*finalize)(struct MSM5xxxPOCMachineState *s);
    MSM5xxxPOCBlock *next;
};

extern MSM5xxxPOCBlock *msm5xxx_poc_blocks;
void msm5xxx_poc_block_register(MSM5xxxPOCBlock *block);

#define MSM5XXX_POC_BLOCK(block)                                           \
    static void __attribute__((constructor)) block##_register(void)        \
    {                                                                      \
        msm5xxx_poc_block_register(&(block));                              \
    }

#define MSM5XXX_POC_FOR_EACH_BLOCK(b)                                      \
    for (MSM5xxxPOCBlock *b = msm5xxx_poc_blocks; b; b = b->next)

#endif
