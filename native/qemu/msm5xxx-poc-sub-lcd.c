/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "msm5xxx-poc-internal.h"

/*
 * Ports of LCD controllers on their own chip selects. Pixels are decoded from
 * the trace; reads return the last value written.
 */
#define TYPE_MSM5XXX_SUB_LCD "msm5xxx-sub-lcd-state"
#define SUB_LCD_SIZE 0x100
#define SUB_LCD_PORTS 2

typedef struct MSM5xxxSubLcdPort {
    MSM5xxxPOCMachineState *machine;
    MemoryRegion region;
    uint8_t backing[SUB_LCD_SIZE];
    uint32_t base;
} MSM5xxxSubLcdPort;

typedef struct MSM5xxxSubLcd {
    Object parent;
    MSM5xxxSubLcdPort port[SUB_LCD_PORTS];
    unsigned count;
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
    MSM5xxxSubLcdPort *port = opaque;

    return msm5xxx_poc_backing_read(port->backing, offset, size);
}

static void sub_lcd_write(void *opaque, hwaddr offset, uint64_t value,
                          unsigned size)
{
    MSM5xxxSubLcdPort *port = opaque;

    msm5xxx_poc_backing_write(port->backing, offset, value, size);
    msm5xxx_poc_lcd_trace_write(port->machine, port->base + offset, value,
                                size);
}

static const MemoryRegionOps sub_lcd_ops = {
    .read = sub_lcd_read,
    .write = sub_lcd_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2 },
    .impl = { .min_access_size = 1, .max_access_size = 2 },
};

static char *sub_lcd_get(Object *obj, Error **errp)
{
    MSM5xxxSubLcd *lcd = sub_lcd_state(obj, false);
    GString *value = g_string_new(NULL);
    unsigned i;

    for (i = 0; lcd && i < lcd->count; i++) {
        g_string_append_printf(value, "%s%x", i ? "+" : "",
                               lcd->port[i].base);
    }
    return g_string_free(value, false);
}

static void sub_lcd_set(Object *obj, const char *value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    g_auto(GStrv) fields = g_strsplit(value ? value : "", "+", -1);
    unsigned count = g_strv_length(fields);
    uint64_t base[SUB_LCD_PORTS];
    MSM5xxxSubLcd *lcd;
    const char *end;
    unsigned i;

    if (s->cpu) {
        error_setg(errp, "sub-lcd is immutable after initialization");
        return;
    }
    if (!count || count > SUB_LCD_PORTS) {
        error_setg(errp, "sub-lcd requires one or two ports");
        return;
    }
    for (i = 0; i < count; i++) {
        if (!g_ascii_isxdigit(fields[i][0]) ||
            qemu_strtou64(fields[i], &end, 16, &base[i]) < 0 || *end ||
            base[i] < MSM5XXX_POC_LCD_APERTURE_BASE || base[i] >= 0x03000000 ||
            (base[i] & 0xfff)) {
            error_setg(errp, "sub-lcd must be 4 KiB aligned external bus "
                       "addresses");
            return;
        }
    }
    lcd = sub_lcd_state(obj, true);
    lcd->count = count;
    for (i = 0; i < count; i++) {
        lcd->port[i].base = base[i];
    }
}

static void sub_lcd_init(MSM5xxxPOCMachineState *s)
{
    MSM5xxxSubLcd *lcd = sub_lcd_state(OBJECT(s), false);
    MemoryRegionSection section;
    bool claimed;
    unsigned i;

    for (i = 0; lcd && i < lcd->count; i++) {
        MSM5xxxSubLcdPort *port = &lcd->port[i];

        section = memory_region_find(get_system_memory(), port->base,
                                     SUB_LCD_SIZE);
        claimed = section.mr != NULL;
        memory_region_unref(section.mr);
        if (claimed) {
            error_report("sub-lcd overlaps an existing memory region");
            exit(EXIT_FAILURE);
        }
        port->machine = s;
        memory_region_init_io(&port->region, OBJECT(lcd), &sub_lcd_ops, port,
                              "msm5xxx-poc.sub-lcd", SUB_LCD_SIZE);
        memory_region_add_subregion(get_system_memory(), port->base,
                                    &port->region);
    }
}

static void sub_lcd_reset(MSM5xxxPOCMachineState *s)
{
    MSM5xxxSubLcd *lcd = sub_lcd_state(OBJECT(s), false);
    unsigned i;

    for (i = 0; lcd && i < lcd->count; i++) {
        memset(lcd->port[i].backing, 0, SUB_LCD_SIZE);
    }
}

static void sub_lcd_class_init(ObjectClass *oc)
{
    object_class_property_add_str(oc, "sub-lcd", sub_lcd_get, sub_lcd_set);
    object_class_property_set_description(
        oc, "sub-lcd", "PORT[+PORT] addresses of LCD controllers on "
        "their own chip selects");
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
