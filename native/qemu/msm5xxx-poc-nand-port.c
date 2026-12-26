#include "msm5xxx-poc-internal.h"

/* The upper IRQ bank has separate command and program/erase completions. */
#define NAND_COMMAND_DONE 4u
#define NAND_BOTH_DONE 12u

static struct {
    MemoryRegion window, pending;
    MSM5xxxBootNand controller;
} nand_port;

static uint64_t nand_port_read(void *opaque, hwaddr offset, unsigned size)
{
    uint64_t value = 0;
    msm5xxx_boot_nand_read(&nand_port.controller, offset, size, &value);
    return value;
}

static void nand_port_write(void *opaque, hwaddr offset, uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    MSM5xxxBootNand *nand = &nand_port.controller;

    if (msm5xxx_boot_nand_write(nand, offset, size, value) && nand->pending) {
        /* Latch completion independently of status and later commands. */
        s->a80_irq.pending[1] |= nand->pending;
        msm5xxx_boot_nand_irq_ack(nand, nand->pending);
        if (s->a80_timer_enabled) {
            msm5xxx_poc_a80_sync(s);
        }
    }
}

static uint64_t nand_pending_read(void *opaque, hwaddr offset, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    return (msm5xxx_poc_bank_ram_read(s, 0xa84, 1) & ~NAND_BOTH_DONE) |
           (s->a80_irq.pending[1] & NAND_BOTH_DONE);
}

static void nand_pending_write(void *opaque, hwaddr offset, uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    s->a80_irq.pending[1] &= ~(value & NAND_BOTH_DONE);
    msm5xxx_poc_bank_ram_write(s, 0xa84, value & ~NAND_BOTH_DONE, 1);
}

static const MemoryRegionOps nand_port_ops = {
    .read = nand_port_read,
    .write = nand_port_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
};

static const MemoryRegionOps nand_pending_ops = {
    .read = nand_pending_read,
    .write = nand_pending_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 1,
};

static void nand_port_init(MSM5xxxPOCMachineState *s)
{
    const MSM5xxxPOCChipLayout *layout = s->chip_layout;
    if (!layout || !layout->uart.has_base || layout->uart.base != 0x03000b0c ||
        !layout->irq.has_base || layout->irq.base != 0x03000a80) {
        return;
    }
    MemoryRegionSection existing = memory_region_find(get_system_memory(),
                                                       0x0c000000, 0x330);
    if (existing.mr) {
        memory_region_unref(existing.mr);
        return;
    }
    /* shortcut: no media on this bus until a detected backing store is
     * available. Page operations complete with the controller's error bit. */
    nand_port.controller.completion_mask = NAND_BOTH_DONE;
    nand_port.controller.read_complete_mask = NAND_COMMAND_DONE;
    memory_region_init_io(&nand_port.window, OBJECT(s), &nand_port_ops, s,
                          "chip-nand", 0x330);
    memory_region_add_subregion(get_system_memory(), 0x0c000000, &nand_port.window);
    if (!s->a80_timer_enabled) {
        memory_region_init_io(&nand_port.pending, OBJECT(s), &nand_pending_ops, s,
                              "chip-nand.pending", 1);
        memory_region_add_subregion_overlap(get_system_memory(), 0x03000a84,
                                            &nand_port.pending, 1);
    }
}

static void nand_port_reset(MSM5xxxPOCMachineState *s)
{
    if (nand_port.controller.completion_mask) {
        msm5xxx_boot_nand_reset(&nand_port.controller);
        s->a80_irq.pending[1] &= ~NAND_BOTH_DONE;
    }
}

static MSM5xxxPOCBlock nand_port_block = {
    .name = "chip-nand",
    .init = nand_port_init,
    .reset = nand_port_reset,
};
MSM5XXX_POC_BLOCK(nand_port_block)
