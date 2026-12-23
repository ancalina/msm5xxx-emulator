/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "msm5xxx-poc-internal.h"

/*
 * Byte-wide port of a second indexed LCD controller on its own chip select:
 * index bytes at +0, data bytes at +0x80. Pixels are decoded from the trace.
 */
#define TYPE_MSM5XXX_SUB_LCD "msm5xxx-sub-lcd-state"
#define SUB_LCD_SIZE 0x100

typedef struct MSM5xxxSubLcd {
    Object parent;
    MSM5xxxPOCMachineState *machine;
    MemoryRegion port;
    uint8_t backing[SUB_LCD_SIZE];
    uint32_t base;
} MSM5xxxSubLcd;

static MSM5xxxSubLcd *sub_lcd_state(Object *obj, bool create)
{
    Object *child = object_resolve_path_component(obj, "sub-lcd-state");

    if (!child && create) {
        child = object_new(TYPE_MSM5XXX_SUB_LCD);
        object_property_add_child(obj, "sub-lcd-state", child);
        object_unref(child);
    }
    return (MSM5xxxSubLcd *)child;
}

static uint64_t sub_lcd_read(void *opaque, hwaddr offset, unsigned size)
{
    MSM5xxxSubLcd *lcd = opaque;

    return lcd->backing[offset];
}

static void sub_lcd_write(void *opaque, hwaddr offset, uint64_t value,
                          unsigned size)
{
    MSM5xxxSubLcd *lcd = opaque;

    lcd->backing[offset] = value;
    msm5xxx_poc_lcd_trace_write(lcd->machine, lcd->base + offset, value, size);
}

static const MemoryRegionOps sub_lcd_ops = {
    .read = sub_lcd_read,
    .write = sub_lcd_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 1 },
    .impl = { .min_access_size = 1, .max_access_size = 1 },
};

static char *sub_lcd_get(Object *obj, Error **errp)
{
    MSM5xxxSubLcd *lcd = sub_lcd_state(obj, false);

    return lcd && lcd->base ? g_strdup_printf("%x", lcd->base) : g_strdup("");
}

static void sub_lcd_set(Object *obj, const char *value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    MSM5xxxSubLcd *lcd;
    uint64_t base = 0;
    const char *end;

    if (s->cpu) {
        error_setg(errp, "sub-lcd is immutable after initialization");
        return;
    }
    if (!value || !g_ascii_isxdigit(value[0]) ||
        qemu_strtou64(value, &end, 16, &base) < 0 || *end ||
        base < MSM5XXX_POC_LCD_APERTURE_BASE || base >= 0x03000000 ||
        (base & 0xfff)) {
        error_setg(errp, "sub-lcd must be a 4 KiB aligned external bus address");
        return;
    }
    lcd = sub_lcd_state(obj, true);
    lcd->base = base;
}

static void sub_lcd_init(MSM5xxxPOCMachineState *s)
{
    MSM5xxxSubLcd *lcd = sub_lcd_state(OBJECT(s), false);
    MemoryRegionSection section;
    bool claimed;

    if (!lcd || !lcd->base) {
        return;
    }
    section = memory_region_find(get_system_memory(), lcd->base, SUB_LCD_SIZE);
    claimed = section.mr != NULL;
    memory_region_unref(section.mr);
    if (claimed) {
        error_report("sub-lcd overlaps an existing memory region");
        exit(EXIT_FAILURE);
    }
    lcd->machine = s;
    memory_region_init_io(&lcd->port, OBJECT(lcd), &sub_lcd_ops, lcd,
                          "msm5xxx-poc.sub-lcd", SUB_LCD_SIZE);
    memory_region_add_subregion(get_system_memory(), lcd->base, &lcd->port);
}

static void sub_lcd_reset(MSM5xxxPOCMachineState *s)
{
    MSM5xxxSubLcd *lcd = sub_lcd_state(OBJECT(s), false);

    if (lcd) {
        memset(lcd->backing, 0, sizeof(lcd->backing));
    }
}

static void sub_lcd_class_init(ObjectClass *oc)
{
    object_class_property_add_str(oc, "sub-lcd", sub_lcd_get, sub_lcd_set);
    object_class_property_set_description(
        oc, "sub-lcd", "Byte port address of a second indexed LCD controller");
}

static const TypeInfo sub_lcd_type = {
    .name = TYPE_MSM5XXX_SUB_LCD,
    .parent = TYPE_OBJECT,
    .instance_size = sizeof(MSM5xxxSubLcd),
};

static void sub_lcd_register_types(void)
{
    type_register_static(&sub_lcd_type);
}
type_init(sub_lcd_register_types)

static MSM5xxxPOCBlock sub_lcd_block = {
    .name = "sub-lcd",
    .class_init = sub_lcd_class_init,
    .init = sub_lcd_init,
    .reset = sub_lcd_reset,
};
MSM5XXX_POC_BLOCK(sub_lcd_block)
