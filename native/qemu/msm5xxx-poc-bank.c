#include "msm5xxx-poc-internal.h"

typedef struct MSM5xxxPOCBankRange MSM5xxxPOCBankRange;

struct MSM5xxxPOCBankRange {
    uint32_t offset;
    uint32_t size;
    char *name;
    MSM5xxxPOCBankReadFn read;
    MSM5xxxPOCBankWriteFn write;
    void *opaque;
    MemoryRegion *backing;
    uint32_t base;
    MemoryRegion mr;
    MSM5xxxPOCBankRegStat *stats;
    struct MSM5xxxPOCBankRange *next;
};

static uint64_t bank_region_read(MemoryRegion *ram,
                                 uint32_t offset, unsigned size)
{
    uint8_t *bytes = memory_region_get_ram_ptr(ram);
    uint64_t value = 0;

    if (!bytes || size > 8 || (uint64_t)offset + size > memory_region_size(ram)) {
        return 0;
    }
    for (unsigned i = 0; i < size; i++) {
        value |= (uint64_t)bytes[offset + i] << (i * 8);
    }
    return value;
}

static void bank_region_write(MemoryRegion *ram, uint32_t offset,
                              uint64_t value, unsigned size)
{
    uint8_t *bytes = memory_region_get_ram_ptr(ram);

    if (!bytes || size > 8 || (uint64_t)offset + size > memory_region_size(ram)) {
        return;
    }
    for (unsigned i = 0; i < size; i++) {
        bytes[offset + i] = (uint8_t)(value >> (i * 8));
    }
    memory_region_set_dirty(ram, offset, size);
}

uint64_t msm5xxx_poc_bank_ram_read(MSM5xxxPOCMachineState *s,
                                   uint32_t chip_offset, unsigned size)
{
    return bank_region_read(&s->msm, chip_offset, size);
}

void msm5xxx_poc_bank_ram_write(MSM5xxxPOCMachineState *s,
                                uint32_t chip_offset, uint64_t value,
                                unsigned size)
{
    bank_region_write(&s->msm, chip_offset, value, size);
}

static uint64_t msm5xxx_poc_bank_mmio_read(void *opaque, hwaddr offset,
                                           unsigned size)
{
    MSM5xxxPOCBankRange *range = opaque;
    uint32_t reg_offset = (uint32_t)offset;
    uint64_t value;

    if (range->read) {
        value = range->read(range->opaque, reg_offset, size);
    } else {
        value = bank_region_read(range->backing,
                                 range->offset + reg_offset, size);
    }
    if (offset < range->size) {
        msm5xxx_poc_bank_stat_record(
            &range->stats[reg_offset], false, value,
            (uint64_t)qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL));
    }
    return value;
}

static void msm5xxx_poc_bank_mmio_write(void *opaque, hwaddr offset,
                                        uint64_t value, unsigned size)
{
    MSM5xxxPOCBankRange *range = opaque;
    uint32_t reg_offset = (uint32_t)offset;

    if (offset < range->size) {
        msm5xxx_poc_bank_stat_record(
            &range->stats[reg_offset], true, value,
            (uint64_t)qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL));
    }
    if (range->write) {
        range->write(range->opaque, reg_offset, value, size);
    } else {
        bank_region_write(range->backing, range->offset + reg_offset,
                          value, size);
    }
}

static const MemoryRegionOps msm5xxx_poc_bank_ops = {
    .read = msm5xxx_poc_bank_mmio_read,
    .write = msm5xxx_poc_bank_mmio_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = {
        .min_access_size = 1,
        .max_access_size = 4,
        .unaligned = true,
    },
    .impl = {
        .min_access_size = 1,
        .max_access_size = 4,
        .unaligned = true,
    },
};

void msm5xxx_poc_bank_register(MSM5xxxPOCMachineState *s,
                               const MSM5xxxPOCBankRangeDesc *desc)
{
    uint32_t window = desc && desc->window_base ? desc->window_base :
                      MSM5XXX_POC_MSM_BASE;
    MemoryRegion *backing = NULL;
    const char *err;

    if (s && window == MSM5XXX_POC_MSM_BASE) {
        backing = &s->msm;
    } else if (s && window == MSM5XXX_POC_BOOTSTRAP_BASE) {
        backing = &s->bootstrap;
    } else if (s && window == 0x0a000000 && s->external_cs0a_enabled) {
        backing = &s->external_cs0a;
    }
    if (!backing || !memory_region_get_ram_ptr(backing)) {
        error_report("chip register bank requires initialized window RAM");
        exit(EXIT_FAILURE);
    }
    err = msm5xxx_poc_bank_validate_desc(desc, memory_region_size(backing));
    if (err) {
        error_report("chip register bank invalid range '%s': %s",
                     (desc && desc->name) ? desc->name : "", err);
        exit(EXIT_FAILURE);
    }
    uint32_t base = window + desc->offset;
    for (MSM5xxxPOCBankRange *cur = s->bank_ranges_head; cur; cur = cur->next) {
        if (msm5xxx_poc_bank_ranges_overlap(cur->base, cur->size,
                                            base, desc->size)) {
            error_report("chip register bank range '%s' [0x%08x..0x%08x) "
                         "overlaps registered range '%s' [0x%08x..0x%08x)",
                         desc->name, base, base + desc->size,
                         cur->name, cur->base, cur->base + cur->size);
            exit(EXIT_FAILURE);
        }
    }

    MemoryRegionSection section = memory_region_find(get_system_memory(),
                                                     base, desc->size);
    bool owned = section.mr == backing &&
                 section.offset_within_address_space == base &&
                 section.offset_within_region == desc->offset &&
                 int128_eq(section.size, int128_make64(desc->size));
    if (!owned) {
        char *conflict_name = NULL;
        hwaddr conflict_addr = base;

        if (section.mr == backing &&
            int128_lt(section.size, int128_make64(desc->size))) {
            conflict_addr = base + int128_get64(section.size);
            MemoryRegionSection probe = memory_region_find(
                get_system_memory(), conflict_addr, 1);
            conflict_name = g_strdup(probe.mr ? memory_region_name(probe.mr)
                                              : "unmapped");
            if (probe.mr) {
                memory_region_unref(probe.mr);
            }
        } else {
            conflict_name = g_strdup(section.mr ? memory_region_name(section.mr)
                                                : "unmapped");
        }
        if (section.mr) {
            memory_region_unref(section.mr);
        }
        error_report("chip register bank range '%s' [0x%08x..0x%08x) "
                     "conflicts with existing region '%s' at 0x%08x",
                     desc->name, (unsigned)base,
                     (unsigned)(base + desc->size), conflict_name,
                     (unsigned)conflict_addr);
        g_free(conflict_name);
        exit(EXIT_FAILURE);
    }
    memory_region_unref(section.mr);

    MSM5xxxPOCBankRange *range = g_new0(MSM5xxxPOCBankRange, 1);
    range->offset = desc->offset;
    range->size = desc->size;
    range->name = g_strdup(desc->name);
    range->read = desc->read;
    range->write = desc->write;
    range->opaque = desc->opaque;
    range->backing = backing;
    range->base = base;
    range->stats = g_new0(MSM5xxxPOCBankRegStat, desc->size);

    memory_region_init_io(&range->mr, OBJECT(s), &msm5xxx_poc_bank_ops, range,
                          range->name, range->size);
    memory_region_add_subregion_overlap(get_system_memory(), base, &range->mr,
                                        MSM5XXX_POC_BANK_PRIORITY);

    if (s->bank_ranges_tail) {
        s->bank_ranges_tail->next = range;
    } else {
        s->bank_ranges_head = range;
    }
    s->bank_ranges_tail = range;
}

void msm5xxx_poc_bank_reset(MSM5xxxPOCMachineState *s)
{
    for (MSM5xxxPOCBankRange *cur = s->bank_ranges_head; cur; cur = cur->next) {
        memset(cur->stats, 0, cur->size * sizeof(*cur->stats));
    }
}

static void append_json_escaped(GString *out, const char *text)
{
    g_string_append_c(out, '"');
    for (const char *p = text; p && *p; p++) {
        if (*p == '"' || *p == '\\') {
            g_string_append_c(out, '\\');
        }
        g_string_append_c(out, *p);
    }
    g_string_append_c(out, '"');
}

static char *msm5xxx_poc_get_bank_access_summary(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (!s->bank_ranges_head) {
        return g_strdup("[]");
    }
    GString *out = g_string_new("[");
    bool first_range = true;
    for (MSM5xxxPOCBankRange *r = s->bank_ranges_head; r; r = r->next) {
        if (!first_range) {
            g_string_append_c(out, ',');
        }
        first_range = false;
        g_string_append(out, "{\"name\":");
        append_json_escaped(out, r->name);
        g_string_append_printf(out, ",\"base\":\"0x%08x\",\"offset\":\"0x%x\","
                               "\"size\":%u,\"registers\":[",
                               r->base,
                               r->offset, r->size);
        bool first_reg = true;
        for (uint32_t off = 0; off < r->size; off++) {
            const MSM5xxxPOCBankRegStat *st = &r->stats[off];
            if (!st->accessed) {
                continue;
            }
            if (!first_reg) {
                g_string_append_c(out, ',');
            }
            first_reg = false;
            g_string_append_printf(
                out,
                "{\"offset\":\"0x%x\",\"address\":\"0x%08x\","
                "\"reads\":%" PRIu64 ",\"writes\":%" PRIu64 ","
                "\"first_ns\":%" PRIu64 ",\"last_value\":\"0x%" PRIx64 "\"}",
                off, r->base + off,
                st->reads, st->writes, st->first_access_ns, st->last_value);
        }
        g_string_append(out, "]}");
    }
    g_string_append_c(out, ']');
    return g_string_free(out, FALSE);
}

void msm5xxx_poc_bank_class_init(ObjectClass *oc)
{
    object_class_property_add_str(oc, "chip-bank-access-summary",
                                  msm5xxx_poc_get_bank_access_summary, NULL);
    object_class_property_set_description(
        oc, "chip-bank-access-summary",
        "JSON summary of registered chip-bank register accesses");
}
