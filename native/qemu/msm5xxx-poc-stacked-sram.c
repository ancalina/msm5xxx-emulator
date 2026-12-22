/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "msm5xxx-poc-internal.h"

/*
 * SRAM die of a stacked flash/SRAM part. It shares the part's chip select
 * window with the flash die and ends where the board RAM begins.
 */
#define TYPE_MSM5XXX_STACKED_SRAM "msm5xxx-stacked-sram-state"

typedef struct MSM5xxxStackedSram {
    Object parent;
    MemoryRegion ram;
    uint32_t base;
    uint32_t size;
} MSM5xxxStackedSram;

static MSM5xxxStackedSram *stacked_sram_state(Object *obj, bool create)
{
    Object *child = object_resolve_path_component(obj, "stacked-sram-state");

    if (!child && create) {
        child = object_new(TYPE_MSM5XXX_STACKED_SRAM);
        object_property_add_child(obj, "stacked-sram-state", child);
        object_unref(child);
    }
    return (MSM5xxxStackedSram *)child;
}

static char *stacked_sram_get(Object *obj, Error **errp)
{
    MSM5xxxStackedSram *sram = stacked_sram_state(obj, false);

    return sram && sram->size ?
        g_strdup_printf("%x:%x", sram->base, sram->size) : g_strdup("");
}

static void stacked_sram_set(Object *obj, const char *value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    MSM5xxxStackedSram *sram;
    uint64_t base = 0;
    uint64_t size = 0;
    const char *end;

    if (s->cpu) {
        error_setg(errp, "stacked-sram is immutable after initialization");
        return;
    }
    if (value && *value &&
            (!g_ascii_isxdigit(value[0]) ||
             qemu_strtou64(value, &end, 16, &base) < 0 || *end != ':' ||
             !g_ascii_isxdigit(end[1]) ||
             qemu_strtou64(end + 1, &end, 16, &size) < 0 || *end ||
             !size || (base & 0xffff) || (size & 0xffff) ||
             base >= MSM5XXX_POC_LCD_APERTURE_BASE ||
             size > MSM5XXX_POC_LCD_APERTURE_BASE - base)) {
        error_setg(errp, "stacked-sram must be BASE:SIZE in 64 KiB units");
        return;
    }
    sram = stacked_sram_state(obj, value && *value);
    if (sram) {
        sram->base = base;
        sram->size = size;
    }
}

static void stacked_sram_init(MSM5xxxPOCMachineState *s)
{
    MSM5xxxStackedSram *sram = stacked_sram_state(OBJECT(s), false);
    uint64_t end;
    MemoryRegionSection section;
    bool claimed;

    if (!sram || !sram->size) {
        return;
    }
    end = (uint64_t)sram->base + sram->size;
    /* The die follows the primary ROM and its flash die, below board RAM. */
    if (sram->base < s->primary_nor_size || end > s->ram_base ||
            (s->intel_x16_nor_enabled &&
             sram->base < (uint64_t)s->intel_x16_nor_base + s->intel_x16_nor_size &&
             end > s->intel_x16_nor_base)) {
        error_report("stacked-sram must lie between the flash and board RAM");
        exit(EXIT_FAILURE);
    }
    section = memory_region_find(get_system_memory(), sram->base, sram->size);
    claimed = section.mr != NULL;
    memory_region_unref(section.mr);
    if (claimed) {
        error_report("stacked-sram overlaps an existing memory region");
        exit(EXIT_FAILURE);
    }
    memory_region_init_ram(&sram->ram, NULL, "stacked-sram",
                           sram->size, &error_fatal);
    memory_region_add_subregion(get_system_memory(), sram->base, &sram->ram);
}

static void stacked_sram_class_init(ObjectClass *oc)
{
    object_class_property_add_str(oc, "stacked-sram", stacked_sram_get,
                                  stacked_sram_set);
    object_class_property_set_description(
        oc, "stacked-sram",
        "SRAM die BASE:SIZE of a stacked flash/SRAM part below board RAM");
}

static const TypeInfo stacked_sram_type = {
    .name = TYPE_MSM5XXX_STACKED_SRAM,
    .parent = TYPE_OBJECT,
    .instance_size = sizeof(MSM5xxxStackedSram),
};

static void stacked_sram_register_types(void)
{
    type_register_static(&stacked_sram_type);
}
type_init(stacked_sram_register_types)

static MSM5xxxPOCBlock stacked_sram_block = {
    .name = "stacked-sram",
    .class_init = stacked_sram_class_init,
    .init = stacked_sram_init,
};
MSM5XXX_POC_BLOCK(stacked_sram_block)
