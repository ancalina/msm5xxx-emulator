/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "msm5xxx-poc-internal.h"

/*
 * Outside panel on three GPIO outputs: an active-low chip select on port
 * 0x728 and a data and clock pair on port 0x720. Bits are shifted in on the
 * rising clock edge. Writes still reach the port's own model; the panel only
 * watches the driven levels. The trace marks the first and the last bit of a
 * selection, so one bit is held until its successor or the deselect is known.
 */
#define TYPE_MSM5XXX_GPIO_SERIAL_RASTER "msm5xxx-gpio-serial-raster-state"

typedef struct GpioSerialPort {
    struct GpioSerialRaster *raster;
    MemoryRegion region;
    MemoryRegion *source;
    hwaddr source_offset;
    uint16_t latch;
} GpioSerialPort;

typedef struct GpioSerialRaster {
    Object parent;
    MSM5xxxPOCMachineState *machine;
    GpioSerialPort port[2];
    uint16_t select, clock, data;
    uint16_t held;
    bool holding, first;
} GpioSerialRaster;

static GpioSerialRaster *raster_state(Object *obj, bool create)
{
    Object *child = object_resolve_path_component(obj, "gpio-serial-raster-state");

    if (!child && create) {
        child = object_new(TYPE_MSM5XXX_GPIO_SERIAL_RASTER);
        object_property_add_child(obj, "gpio-serial-raster-state", child);
        object_unref(child);
    }
    return (GpioSerialRaster *)child;
}

static void raster_emit(GpioSerialRaster *r, uint16_t mark)
{
    if (r->holding) {
        msm5xxx_poc_lcd_trace_write(r->machine, 0x03000728, r->held | mark, 2);
        r->holding = false;
    }
}

static void raster_lines(GpioSerialRaster *r, uint16_t old_wire,
                         uint16_t old_select)
{
    uint16_t wire = r->port[0].latch, select = r->port[1].latch;

    if ((old_select ^ select) & r->select) {
        if (select & r->select) {
            raster_emit(r, 0x4000);
        }
        r->holding = false;
        r->first = true;
    }
    if (!(select & r->select) && !(old_wire & r->clock) && (wire & r->clock)) {
        raster_emit(r, 0);
        r->held = (wire & r->data ? 1 : 0) | (r->first ? 0x8000 : 0);
        r->holding = true;
        r->first = false;
    }
}

static MemTxResult raster_read(void *opaque, hwaddr offset, uint64_t *value,
                               unsigned size, MemTxAttrs attrs)
{
    GpioSerialPort *port = opaque;

    if (memory_region_is_ram(port->source)) {
        *value = msm5xxx_poc_backing_read(
            memory_region_get_ram_ptr(port->source),
            port->source_offset + offset, size);
        return MEMTX_OK;
    }
    return memory_region_dispatch_read(port->source,
        port->source_offset + offset, value, size_memop(size) | MO_LE, attrs);
}

static MemTxResult raster_write(void *opaque, hwaddr offset, uint64_t value,
                                unsigned size, MemTxAttrs attrs)
{
    GpioSerialPort *port = opaque;
    GpioSerialRaster *r = port->raster;
    uint16_t old_wire = r->port[0].latch, old_select = r->port[1].latch;
    uint16_t mask = (size == 1 ? 0xff : 0xffff) << (offset * 8);

    port->latch = (port->latch & ~mask) | ((value << (offset * 8)) & mask);
    raster_lines(r, old_wire, old_select);
    if (memory_region_is_ram(port->source)) {
        msm5xxx_poc_backing_write(memory_region_get_ram_ptr(port->source),
                                  port->source_offset + offset, value, size);
        memory_region_set_dirty(port->source, port->source_offset + offset,
                                size);
        return MEMTX_OK;
    }
    return memory_region_dispatch_write(port->source,
        port->source_offset + offset, value, size_memop(size) | MO_LE, attrs);
}

static const MemoryRegionOps raster_ops = {
    .read_with_attrs = raster_read,
    .write_with_attrs = raster_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2 },
    .impl = { .min_access_size = 1, .max_access_size = 2 },
};

static char *raster_get(Object *obj, Error **errp)
{
    GpioSerialRaster *r = raster_state(obj, false);

    return r ? g_strdup_printf("%x:%x:%x", r->select, r->clock, r->data)
             : g_strdup("");
}

static void raster_set(Object *obj, const char *value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    g_auto(GStrv) fields = g_strsplit(value ? value : "", ":", -1);
    uint64_t pin[3];
    GpioSerialRaster *r;
    const char *end;

    if (s->cpu) {
        error_setg(errp, "gpio-serial-raster is immutable after "
                   "initialization");
        return;
    }
    for (unsigned i = 0; i < 3; i++) {
        if (g_strv_length(fields) != 3 || !g_ascii_isxdigit(fields[i][0]) ||
            qemu_strtou64(fields[i], &end, 16, &pin[i]) < 0 || *end ||
            pin[i] > 0x8000 || !is_power_of_2(pin[i])) {
            error_setg(errp, "gpio-serial-raster requires three pin masks");
            return;
        }
    }
    if (pin[1] == pin[2]) {
        error_setg(errp, "gpio-serial-raster clock and data share a pin");
        return;
    }
    r = raster_state(obj, true);
    r->select = pin[0];
    r->clock = pin[1];
    r->data = pin[2];
}

static void raster_reset(MSM5xxxPOCMachineState *s)
{
    GpioSerialRaster *r = raster_state(OBJECT(s), false);

    if (r) {
        r->port[0].latch = 0;
        r->port[1].latch = r->select;
        r->holding = false;
        r->first = true;
    }
}

static void raster_init(MSM5xxxPOCMachineState *s)
{
    static const hwaddr address[2] = { 0x03000720, 0x03000728 };
    GpioSerialRaster *r = raster_state(OBJECT(s), false);

    if (!r) {
        return;
    }
    r->machine = s;
    for (unsigned i = 0; i < 2; i++) {
        GpioSerialPort *port = &r->port[i];
        MemoryRegionSection section =
            memory_region_find(get_system_memory(), address[i], 2);

        if (!section.mr || !int128_eq(section.size, int128_make64(2))) {
            error_report("gpio-serial-raster requires whole GPIO ports");
            exit(EXIT_FAILURE);
        }
        /* The port's region lives as long as the machine. */
        port->raster = r;
        port->source = section.mr;
        port->source_offset = section.offset_within_region;
        memory_region_init_io(&port->region, OBJECT(r), &raster_ops, port,
                              "msm5xxx-poc.gpio-serial-raster", 2);
        memory_region_add_subregion_overlap(get_system_memory(), address[i],
                                            &port->region, 100);
    }
    raster_reset(s);
}

static void raster_class_init(ObjectClass *oc)
{
    object_class_property_add_str(oc, "gpio-serial-raster", raster_get,
                                  raster_set);
    object_class_property_set_description(
        oc, "gpio-serial-raster", "SELECT:CLOCK:DATA pin masks of an outside "
        "panel; the select is on 0x03000728, the others on 0x03000720");
}

static const TypeInfo raster_type = {
    .name = TYPE_MSM5XXX_GPIO_SERIAL_RASTER,
    .parent = TYPE_OBJECT,
    .instance_size = sizeof(GpioSerialRaster),
};

static void raster_register_types(void)
{
    type_register_static(&raster_type);
}
type_init(raster_register_types)

static MSM5xxxPOCBlock gpio_serial_raster_block = {
    .name = "gpio-serial-raster",
    .class_init = raster_class_init,
    .init = raster_init,
    .reset = raster_reset,
};
MSM5XXX_POC_BLOCK(gpio_serial_raster_block)
