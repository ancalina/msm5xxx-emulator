/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "hw/sysbus.h"
#include "qapi/error.h"
#include "qemu/error-report.h"
#include "system/address-spaces.h"
#include "migration/vmstate.h"
#include "qemu/module.h"
#include "msm5xxx-rf-synth.h"
#include "msm5xxx-rf-synth-device.h"

#define TYPE_RF_SYNTH "msm5xxx-rf-synth"
OBJECT_DECLARE_SIMPLE_TYPE(RFSynthDevice, RF_SYNTH)

struct RFSynthDevice {
    SysBusDevice parent;
    MemoryRegion lines, status;
    uint8_t *gpio, *msm;
    MSM5xxxRFSynth core;
};

static uint64_t rf_lines_read(void *opaque, hwaddr offset, unsigned size)
{
    RFSynthDevice *s = opaque;
    uint64_t value = 0;
    for (unsigned i = 0; i < size; i++) {
        value |= (uint64_t)s->gpio[offset + i] << (8 * i);
    }
    return value;
}

static void rf_lines_write(void *opaque, hwaddr offset, uint64_t value,
                           unsigned size)
{
    RFSynthDevice *s = opaque;
    for (unsigned i = 0; i < size; i++) {
        s->gpio[offset + i] = value >> (8 * i);
    }
    if ((rf_lines_read(s, 0, 4) & 0x700) == 0x700) {
        msm5xxx_rf_synth_lines(&s->core, rf_lines_read(s, 8, 4));
    } else {
        /* Losing output direction aborts a serial frame, not a tuned PLL. */
        s->core.clocks = 0;
        s->core.shift = 0;
        s->core.selected = false;
        s->core.clock = false;
    }
}

static uint64_t rf_status_read(void *opaque, hwaddr offset, unsigned size)
{
    RFSynthDevice *s = opaque;
    uint64_t value = 0;
    for (unsigned i = 0; i < size; i++) {
        value |= (uint64_t)s->msm[0x730 + offset + i] << (8 * i);
    }
    return offset ? value : (value & ~1u) | s->core.locked;
}

static void rf_status_write(void *opaque, hwaddr offset, uint64_t value,
                            unsigned size)
{
    RFSynthDevice *s = opaque;
    for (unsigned i = 0; i < size; i++) {
        unsigned byte = 0x730 + offset + i;
        s->msm[byte] = byte == 0x730 ? value & ~1u : value;
        value >>= 8;
    }
}

static const MemoryRegionOps rf_lines_ops = {
    .read = rf_lines_read, .write = rf_lines_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};
static const MemoryRegionOps rf_status_ops = {
    .read = rf_status_read, .write = rf_status_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2 },
    .impl = { .min_access_size = 1, .max_access_size = 2 },
};

static void rf_reset(DeviceState *dev)
{
    msm5xxx_rf_synth_reset(&RF_SYNTH(dev)->core);
}

static const VMStateDescription rf_vmstate = {
    .name = TYPE_RF_SYNTH, .version_id = 1, .minimum_version_id = 1,
    .fields = (const VMStateField[]) {
        VMSTATE_UINT32(core.shift, RFSynthDevice),
        VMSTATE_UINT32(core.divider, RFSynthDevice),
        VMSTATE_UINT8(core.clocks, RFSynthDevice),
        VMSTATE_UINT8(core.fields, RFSynthDevice),
        VMSTATE_UINT8(core.control, RFSynthDevice),
        VMSTATE_BOOL(core.selected, RFSynthDevice),
        VMSTATE_BOOL(core.clock, RFSynthDevice),
        VMSTATE_BOOL(core.locked, RFSynthDevice),
        VMSTATE_END_OF_LIST()
    },
};

static void rf_init(Object *obj)
{
    RFSynthDevice *s = RF_SYNTH(obj);
    memory_region_init_io(&s->lines, obj, &rf_lines_ops, s, TYPE_RF_SYNTH ".lines", 12);
    memory_region_init_io(&s->status, obj, &rf_status_ops, s, TYPE_RF_SYNTH ".lock", 2);
    sysbus_init_mmio(SYS_BUS_DEVICE(s), &s->lines);
    sysbus_init_mmio(SYS_BUS_DEVICE(s), &s->status);
}

static void rf_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    device_class_set_legacy_reset(dc, rf_reset);
    dc->vmsd = &rf_vmstate;
    dc->user_creatable = false;
}

static const TypeInfo rf_type = {
    .name = TYPE_RF_SYNTH, .parent = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(RFSynthDevice), .instance_init = rf_init,
    .class_init = rf_class_init,
};
static void rf_register_types(void)
{
    type_register_static(&rf_type);
}
type_init(rf_register_types)

void msm5xxx_rf_synth_create(MemoryRegion *msm, MemoryRegion *gpio)
{
    MemoryRegionSection control = memory_region_find(get_system_memory(),
                                                      0x09000000, 12);
    MemoryRegionSection status = memory_region_find(get_system_memory(),
                                                     0x03000730, 2);
    bool valid = control.mr == gpio && control.offset_within_region == 0 &&
        int128_eq(control.size, int128_make64(12)) && status.mr == msm &&
        status.offset_within_region == 0x730 &&
        int128_eq(status.size, int128_make64(2));
    if (control.mr) {
        memory_region_unref(control.mr);
    }
    if (status.mr) {
        memory_region_unref(status.mr);
    }
    if (!valid) {
        error_report("serial RF synthesizer conflicts with an MMIO owner");
        exit(EXIT_FAILURE);
    }
    DeviceState *dev = qdev_new(TYPE_RF_SYNTH);
    RFSynthDevice *s = RF_SYNTH(dev);
    s->gpio = memory_region_get_ram_ptr(gpio);
    s->msm = memory_region_get_ram_ptr(msm);
    sysbus_realize_and_unref(SYS_BUS_DEVICE(dev), &error_fatal);
    sysbus_mmio_map_overlap(SYS_BUS_DEVICE(dev), 0, 0x09000000, 1);
    sysbus_mmio_map_overlap(SYS_BUS_DEVICE(dev), 1, 0x03000730, 1);
}
