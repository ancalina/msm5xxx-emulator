#include "msm5xxx-poc-internal.h"

/*
 * shortcut: one policy per direction for all unclaimed chip selects until board
 * evidence distinguishes bus windows. Mapped devices keep their own errors.
 */
static struct {
    MemoryRegion region;
    bool store;
    bool load;
} open_bus;

static bool open_bus_get_store(Object *obj, Error **errp)
{
    return open_bus.store;
}

static void open_bus_set_store(Object *obj, bool value, Error **errp)
{
    if (MSM5XXX_POC_MACHINE(obj)->cpu) {
        error_setg(errp, "open-bus-store is immutable after initialization");
        return;
    }
    open_bus.store = value;
}

static bool open_bus_get_load(Object *obj, Error **errp)
{
    return open_bus.load;
}

static void open_bus_set_load(Object *obj, bool value, Error **errp)
{
    if (MSM5XXX_POC_MACHINE(obj)->cpu) {
        error_setg(errp, "open-bus-load is immutable after initialization");
        return;
    }
    open_bus.load = value;
}

static MemTxResult open_bus_read(void *opaque, hwaddr offset, uint64_t *value,
                                 unsigned size, MemTxAttrs attrs)
{
    /* shortcut: zero until a board measurement gives the undriven bus value. */
    *value = 0;
    return open_bus.load ? MEMTX_OK : MEMTX_DECODE_ERROR;
}

static MemTxResult open_bus_write(void *opaque, hwaddr offset, uint64_t value,
                                  unsigned size, MemTxAttrs attrs)
{
    return open_bus.store ? MEMTX_OK : MEMTX_DECODE_ERROR;
}

static const MemoryRegionOps open_bus_ops = {
    .read_with_attrs = open_bus_read,
    .write_with_attrs = open_bus_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

static void open_bus_class_init(ObjectClass *oc)
{
    object_class_property_add_bool(oc, "open-bus-store", open_bus_get_store,
                                  open_bus_set_store);
    object_class_property_add_bool(oc, "open-bus-load", open_bus_get_load,
                                  open_bus_set_load);
}

static void open_bus_init(MSM5xxxPOCMachineState *s)
{
    if (!open_bus.store && !open_bus.load) {
        return;
    }
    memory_region_init_io(&open_bus.region, OBJECT(s), &open_bus_ops, NULL,
                          "msm5xxx-poc.open-bus", UINT64_C(1) << 32);
    memory_region_add_subregion_overlap(get_system_memory(), 0,
                                        &open_bus.region, -1000);
}

static void open_bus_finalize(MSM5xxxPOCMachineState *s)
{
    memset(&open_bus, 0, sizeof(open_bus));
}

static MSM5xxxPOCBlock open_bus_block = {
    .name = "open-bus",
    .class_init = open_bus_class_init,
    .init = open_bus_init,
    .finalize = open_bus_finalize,
};
MSM5XXX_POC_BLOCK(open_bus_block)
