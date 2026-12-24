#include "msm5xxx-poc-internal.h"

/*
 * A store that no chip select decodes is lost on these buses; it does not
 * abort.  Only the detected store instructions are allowed to do that here.
 */
#define OPEN_BUS_STORES 4

static struct {
    MSM5xxxPOCMachineState *machine;
    MemoryRegion region;
    uint32_t store[OPEN_BUS_STORES];
    unsigned count;
} open_bus;

static char *open_bus_get_store(Object *obj, Error **errp)
{
    char text[OPEN_BUS_STORES * 9 + 1] = "";
    size_t used = 0;

    for (unsigned i = 0; i < open_bus.count; i++) {
        used += snprintf(text + used, sizeof(text) - used, "%s%x",
                         i ? "/" : "", open_bus.store[i]);
    }
    return g_strdup(text);
}

static void open_bus_set_store(Object *obj, const char *value, Error **errp)
{
    uint32_t store[OPEN_BUS_STORES];
    unsigned count = 0;
    const char *at = value;

    if (MSM5XXX_POC_MACHINE(obj)->cpu) {
        error_setg(errp, "open-bus-store must be set before realization");
        return;
    }
    while (at && count < OPEN_BUS_STORES) {
        size_t digits = strspn(at, "0123456789abcdef");

        if (!digits || digits > 8 || (at[digits] && at[digits] != '/')) {
            break;
        }
        store[count] = strtoul(at, NULL, 16);
        if (!store[count] || (store[count] & 1)) {
            break;
        }
        count++;
        if (!at[digits]) {
            memcpy(open_bus.store, store, count * sizeof(store[0]));
            open_bus.count = count;
            return;
        }
        at += digits + 1;
    }
    error_setg(errp, "open-bus-store must be ADDRESS[/ADDRESS...]");
}

static bool open_bus_at_store(void)
{
    CPUState *cpu = current_cpu;

    if (!qemu_in_vcpu_thread() || cpu != CPU(open_bus.machine->cpu) ||
        !cpu->running || !cpu->neg.can_do_io) {
        return false;
    }
    for (unsigned i = 0; i < open_bus.count; i++) {
        if ((CPU_GET_CLASS(cpu)->get_pc(cpu) & ~1U) == open_bus.store[i]) {
            return true;
        }
    }
    return false;
}

static MemTxResult open_bus_read(void *opaque, hwaddr offset, uint64_t *value,
                                 unsigned size, MemTxAttrs attrs)
{
    *value = 0;
    return MEMTX_DECODE_ERROR;
}

static MemTxResult open_bus_write(void *opaque, hwaddr offset, uint64_t value,
                                  unsigned size, MemTxAttrs attrs)
{
    return open_bus_at_store() ? MEMTX_OK : MEMTX_DECODE_ERROR;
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
    object_class_property_add_str(oc, "open-bus-store", open_bus_get_store,
                                  open_bus_set_store);
}

static void open_bus_init(MSM5xxxPOCMachineState *s)
{
    if (!open_bus.count) {
        return;
    }
    open_bus.machine = s;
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
