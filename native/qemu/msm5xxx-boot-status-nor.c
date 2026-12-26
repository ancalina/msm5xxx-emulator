/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Independent instance of the existing protected x16 protocol, backed only by
 * the caller's private, supplied boot-sector image. No identification mode.
 * shortcut: one source-linked 64 KiB boot sector; expand only with further
 * consumer and geometry evidence. */
#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qemu/error-report.h"
#include "qemu/module.h"
#include "qemu/timer.h"
#include "hw/qdev-properties.h"
#include "hw/qdev-properties-system.h"
#include "hw/sysbus.h"
#include "migration/vmstate.h"
#include "system/address-spaces.h"
#include "system/block-backend.h"
#include "msm5xxx-boot-status-nor.h"
#include "msm5xxx-protected-nor.h"

#define TYPE_BOOT_STATUS_NOR "msm5xxx-boot-status-nor"
#define BOOT_SIZE 0x10000
OBJECT_DECLARE_SIMPLE_TYPE(BootStatusNOR, BOOT_STATUS_NOR)

struct BootStatusNOR {
    SysBusDevice parent;
    MemoryRegion region;
    BlockBackend *blk;
    MSM5xxxProtectedNOR core;
    int64_t clock;
    uint32_t base;
    bool six_bit;
};

static void boot_status_persist(BootStatusNOR *s, uint64_t programs, uint64_t erases)
{
    MSM5xxxProtectedNOR *p = &s->core;
    uint32_t at, length;
    int ret;

    if (programs != p->programs) {
        at = p->target - s->base;
        length = p->staged_length;
    } else if (erases != p->erases) {
        at = 0;
        length = BOOT_SIZE;
    } else {
        return;
    }
    ret = blk_pwrite(s->blk, at, length, p->image + at, 0);
    if (ret < 0) {
        error_report("primary boot NOR private-state write failed: %s", strerror(-ret));
        exit(EXIT_FAILURE);
    }
}

static void boot_status_sync(BootStatusNOR *s)
{
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    uint64_t erases = s->core.erases;

    if (now > s->clock) {
        msm5xxx_protected_nor_advance(&s->core, now - s->clock);
    }
    s->clock = now;
    boot_status_persist(s, s->core.programs, erases);
}

static uint64_t boot_status_read(void *opaque, hwaddr offset, unsigned size)
{
    BootStatusNOR *s = opaque;
    uint16_t half;
    uint64_t value = 0;
    unsigned i;

    boot_status_sync(s);
    if (size == 2 && !(offset & 1) &&
        s->core.phase == MSM5XXX_PROTECTED_NOR_STATUS &&
        !s->core.array_selected && s->core.target == s->base + offset &&
        msm5xxx_protected_nor_read(&s->core, s->base + offset, size, &half)) {
        return half;
    }
    /* Unowned reads retain array bytes without consuming a command cycle.
     * Debugger peeks must not abort erase or discard staged program data. */
    for (i = 0; i < size; i++) {
        value |= (uint64_t)s->core.image[offset + i] << (8 * i);
    }
    return value;
}

static void boot_status_write(void *opaque, hwaddr offset, uint64_t value, unsigned size)
{
    BootStatusNOR *s = opaque;
    uint64_t programs, erases;

    boot_status_sync(s);
    programs = s->core.programs;
    erases = s->core.erases;
    if (value > UINT32_MAX) {
        msm5xxx_protected_nor_reject(&s->core, MSM5XXX_PROTECTED_NOR_REJECT_WIDTH);
    } else {
        msm5xxx_protected_nor_write(&s->core, s->base + offset, size, value);
    }
    boot_status_persist(s, programs, erases);
}

static bool boot_status_accepts(void *opaque, hwaddr offset, unsigned size,
                                bool is_write, MemTxAttrs attrs)
{
    return size > 0 && size <= 8 && offset <= BOOT_SIZE - size;
}

static const MemoryRegionOps boot_status_ops = {
    .read = boot_status_read,
    .write = boot_status_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 8, .unaligned = true,
               .accepts = boot_status_accepts },
    .impl = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
};

static void boot_status_reset(DeviceState *dev)
{
    BootStatusNOR *s = BOOT_STATUS_NOR(dev);

    boot_status_sync(s);
    msm5xxx_protected_nor_reset(&s->core);
}

static void boot_status_realize(DeviceState *dev, Error **errp)
{
    BootStatusNOR *s = BOOT_STATUS_NOR(dev);
    g_autofree uint8_t *seed = g_malloc(BOOT_SIZE);
    const uint32_t sector = BOOT_SIZE;
    int ret;

    if ((s->base & (BOOT_SIZE - 1)) ||
        !s->blk || !blk_supports_write_perm(s->blk) ||
        blk_getlength(s->blk) != BOOT_SIZE) {
        error_setg(errp, "primary boot NOR requires a private writable 64 KiB backend");
        return;
    }
    ret = blk_set_perm(s->blk, BLK_PERM_CONSISTENT_READ | BLK_PERM_WRITE, 0, errp);
    if (ret < 0) {
        return;
    }
    ret = blk_pread(s->blk, 0, BOOT_SIZE, seed, 0);
    if (ret < 0) {
        error_setg_errno(errp, -ret, "primary boot NOR seed read failed");
        return;
    }
    s->core.image = g_malloc(BOOT_SIZE);
    if (!msm5xxx_protected_nor_init(&s->core, seed, s->core.image,
            BOOT_SIZE, s->base, &sector, 1, 1000000)) {
        error_setg(errp, "primary boot NOR geometry initialization failed");
        return;
    }
    s->core.sector_mask = s->six_bit ? 0x3f : 0x7f;
    s->core.idle_status_reads = true;
    s->clock = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    memory_region_init_io(&s->region, OBJECT(dev), &boot_status_ops, s,
                         TYPE_BOOT_STATUS_NOR, BOOT_SIZE);
    sysbus_init_mmio(SYS_BUS_DEVICE(dev), &s->region);
}

static const Property boot_status_properties[] = {
    DEFINE_PROP_DRIVE("drive", BootStatusNOR, blk),
    DEFINE_PROP_UINT32("base", BootStatusNOR, base, 0),
    DEFINE_PROP_BOOL("six-bit", BootStatusNOR, six_bit, false),
};

/* shortcut: migration is disabled; serialize media, staging and remaining
 * virtual erase time before enabling it. */
static const VMStateDescription boot_status_vmstate = {
    .name = TYPE_BOOT_STATUS_NOR,
    .unmigratable = true,
};

static void boot_status_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->user_creatable = false;
    dc->realize = boot_status_realize;
    device_class_set_legacy_reset(dc, boot_status_reset);
    device_class_set_props(dc, boot_status_properties);
    dc->vmsd = &boot_status_vmstate;
}

static void boot_status_finalize(Object *obj)
{
    g_free(BOOT_STATUS_NOR(obj)->core.image);
}

static const TypeInfo boot_status_type = {
    .name = TYPE_BOOT_STATUS_NOR,
    .parent = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(BootStatusNOR),
    .instance_finalize = boot_status_finalize,
    .class_init = boot_status_class_init,
};

static void boot_status_register_types(void)
{
    type_register_static(&boot_status_type);
}
type_init(boot_status_register_types)

void msm5xxx_boot_status_nor_create(MemoryRegion *primary, uint32_t base,
                                   bool six_bit)
{
    MemoryRegionSection section;
    BlockBackend *blk = blk_by_name("msm5xxx-boot-status-nor-state");
    bool owned;
    DeviceState *dev;

    if (!base) {
        base = 0x7f0000;
    }
    section = memory_region_find(get_system_memory(), base, BOOT_SIZE);
    owned = section.mr == primary && int128_ge(section.size, int128_make64(BOOT_SIZE));
    if (section.mr) {
        memory_region_unref(section.mr);
    }
    if (!owned || !blk) {
        error_report("primary boot NOR requires its supplied ROM aperture and named private backend");
        exit(EXIT_FAILURE);
    }
    dev = qdev_new(TYPE_BOOT_STATUS_NOR);
    qdev_prop_set_drive(dev, "drive", blk);
    qdev_prop_set_uint32(dev, "base", base);
    qdev_prop_set_bit(dev, "six-bit", six_bit);
    sysbus_realize_and_unref(SYS_BUS_DEVICE(dev), &error_fatal);
    sysbus_mmio_map_overlap(SYS_BUS_DEVICE(dev), 0, base, 2);
}
