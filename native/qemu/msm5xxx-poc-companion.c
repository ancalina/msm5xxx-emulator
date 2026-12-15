#include "msm5xxx-poc-internal.h"

/*
 * Chip-select windows of a companion chip found by external_bus/companion.py.
 * The chip's protocol is not modelled: no device drives the data lines, so
 * reads float high and writes are dropped.
 */
typedef struct MSM5xxxPOCCompanionBus {
    uint32_t window[4][2];
    unsigned count;
    MemoryRegion region[4];
} MSM5xxxPOCCompanionBus;

static MSM5xxxPOCCompanionBus msm5xxx_poc_companion_bus;

static uint64_t msm5xxx_poc_companion_bus_read(void *opaque, hwaddr offset,
                                               unsigned size)
{
    (void)opaque;
    (void)offset;
    return (1ULL << (size * 8)) - 1;
}

static void msm5xxx_poc_companion_bus_write(void *opaque, hwaddr offset,
                                            uint64_t value, unsigned size)
{
    (void)opaque;
    (void)offset;
    (void)value;
    (void)size;
}

static const MemoryRegionOps msm5xxx_poc_companion_bus_ops = {
    .read = msm5xxx_poc_companion_bus_read,
    .write = msm5xxx_poc_companion_bus_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
};

static char *msm5xxx_poc_get_companion_bus(Object *obj, Error **errp)
{
    MSM5xxxPOCCompanionBus *c = &msm5xxx_poc_companion_bus;
    GString *text = g_string_new("");

    (void)obj;
    (void)errp;
    for (unsigned i = 0; i < c->count; i++) {
        g_string_append_printf(text, "%s%x:%x", i ? ";" : "",
                               c->window[i][0], c->window[i][1]);
    }
    return g_string_free(text, false);
}

static void msm5xxx_poc_set_companion_bus(Object *obj, const char *value,
                                          Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    MSM5xxxPOCCompanionBus *c = &msm5xxx_poc_companion_bus;
    uint32_t windows[4][2];
    unsigned count = 0;
    const char *part = value, *end;
    unsigned long parsed;

    if (s->cpu || c->count || !part || !*part) {
        goto malformed;
    }
    while (*part) {
        if (count == 4) {
            goto malformed;
        }
        for (unsigned j = 0; j < 2; j++) {
            if (!g_ascii_isxdigit(*part) ||
                qemu_strtoul(part, &end, 16, &parsed) ||
                parsed > UINT32_MAX ||
                (j == 0 ? *end != ':' : (*end != ';' && *end != '\0'))) {
                goto malformed;
            }
            windows[count][j] = parsed;
            if (j == 1 && *end == ';' && !end[1]) {
                goto malformed;
            }
            part = *end ? end + 1 : end;
        }
        /* External chip selects only, page aligned and non-overlapping. */
        if (!windows[count][1] || windows[count][0] & 0xfff ||
            windows[count][1] & 0xfff || windows[count][0] < 0x02000000 ||
            windows[count][0] >= 0x03000000 ||
            windows[count][1] > 0x03000000 - windows[count][0]) {
            goto malformed;
        }
        for (unsigned i = 0; i < count; i++) {
            if (windows[count][0] < windows[i][0] + windows[i][1] &&
                windows[i][0] < windows[count][0] + windows[count][1]) {
                goto malformed;
            }
        }
        count++;
    }
    memcpy(c->window, windows, sizeof(windows));
    c->count = count;
    return;
malformed:
    error_setg(errp, "companion-open-bus requires up to four disjoint BASE:SIZE "
               "page windows inside the external chip selects");
}

static void msm5xxx_poc_companion_bus_class_init(ObjectClass *oc)
{
    object_class_property_add_str(oc, "companion-open-bus",
                                  msm5xxx_poc_get_companion_bus,
                                  msm5xxx_poc_set_companion_bus);
    object_class_property_set_description(
        oc, "companion-open-bus",
        "Chip-select windows of an unmodelled companion chip (floating bus)");
}

static void msm5xxx_poc_companion_bus_init(MSM5xxxPOCMachineState *s)
{
    MSM5xxxPOCCompanionBus *c = &msm5xxx_poc_companion_bus;

    for (unsigned i = 0; i < c->count; i++) {
        memory_region_init_io(&c->region[i], OBJECT(s),
                              &msm5xxx_poc_companion_bus_ops, c,
                              "msm5xxx-poc.companion-open-bus",
                              c->window[i][1]);
        /* Any detected owner of the same addresses keeps priority. */
        memory_region_add_subregion_overlap(get_system_memory(),
                                            c->window[i][0], &c->region[i],
                                            -2);
    }
}

static MSM5xxxPOCBlock msm5xxx_poc_companion_bus_block = {
    .name = "companion-bus",
    .class_init = msm5xxx_poc_companion_bus_class_init,
    .init = msm5xxx_poc_companion_bus_init,
};
MSM5XXX_POC_BLOCK(msm5xxx_poc_companion_bus_block)
