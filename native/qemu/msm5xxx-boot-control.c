/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qemu/error-report.h"
#include "system/address-spaces.h"
#include "system/reset.h"
#include "msm5xxx-boot-control.h"

/* Reset-linked 600-bus configuration registers, independent of NAND media.
 * shortcut: 0xd4 bit 0 follows 0xd0 bit 0; refine when the control block is identified.
 */
static MemTxResult boot_control_read(void *opaque, hwaddr offset,
                                    uint64_t *value, unsigned size,
                                    MemTxAttrs attrs)
{
    MSM5xxxBootControlRegister *reg = opaque;

    if (!reg->readable || offset || size != reg->width) {
        return MEMTX_DECODE_ERROR;
    }
    *value = reg->status_source ? (*reg->status_source & 1u) : reg->value;
    return MEMTX_OK;
}

static MemTxResult boot_control_write(void *opaque, hwaddr offset,
                                     uint64_t value, unsigned size,
                                     MemTxAttrs attrs)
{
    MSM5xxxBootControlRegister *reg = opaque;

    if (offset || (size != reg->width && !(reg->byte_write && size == 1))) {
        return MEMTX_DECODE_ERROR;
    }
    if (size == 1 && reg->width == 4) {
        reg->value = (reg->value & ~0xffu) | (uint8_t)value;
    } else {
        reg->value = value;
    }
    return MEMTX_OK;
}

static const MemoryRegionOps boot_control_ops = {
    .read_with_attrs = boot_control_read,
    .write_with_attrs = boot_control_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

static void boot_control_reset(void *opaque)
{
    MSM5xxxBootControl *control = opaque;
    unsigned i;

    for (i = 0; i < ARRAY_SIZE(control->registers); i++) {
        control->registers[i].value = 0;
    }
}

void msm5xxx_boot_control_init(MSM5xxxBootControl *control, Object *owner)
{
    static const uint32_t offsets[] = {
        0x80, 0x84, 0x88, 0xa0, 0xa8, 0xac, 0xb0, 0xb4, 0xb8, 0xbc,
        0xc0, 0xc4, 0xc8, 0xcc, 0xd0, 0xd4,
    };
    unsigned i;

    for (i = 0; i < ARRAY_SIZE(offsets); i++) {
        MSM5xxxBootControlRegister *reg = &control->registers[i];
        hwaddr address = 0x60000000 + offsets[i];
        MemoryRegionSection section;
        bool conflict;

        reg->width = offsets[i] >= 0xd0 ||
                     (offsets[i] >= 0xb0 && (offsets[i] & 4)) ? 1 : 4;
        reg->readable = offsets[i] == 0xa0 || offsets[i] == 0xd4;
        reg->byte_write = offsets[i] == 0xa8;
        reg->status_source = offsets[i] == 0xd4 ?
                             &control->registers[14].value : NULL;
        section = memory_region_find(get_system_memory(), address, reg->width);
        conflict = section.mr != NULL;
        memory_region_unref(section.mr);
        if (conflict) {
            error_report("reset configuration output overlaps an existing route");
            exit(EXIT_FAILURE);
        }
        memory_region_init_io(&reg->region, owner, &boot_control_ops, reg,
                              "boot-control-config", reg->width);
        memory_region_add_subregion(get_system_memory(), address, &reg->region);
    }
    qemu_register_reset(boot_control_reset, control);
}

void msm5xxx_boot_control_cleanup(MSM5xxxBootControl *control)
{
    qemu_unregister_reset(boot_control_reset, control);
}
