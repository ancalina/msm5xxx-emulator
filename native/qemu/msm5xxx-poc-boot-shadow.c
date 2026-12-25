/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "msm5xxx-poc-internal.h"

#define TYPE_MSM5XXX_BOOT_SHADOW "msm5xxx-boot-shadow-state"
#define BOOT_SHADOW_SIZE 0x3000
#define BOOT_SHADOW_EXTENDED 0x4000

typedef enum BootShadowMode {
    BOOT_SHADOW_OFF,
    BOOT_SHADOW_ROM,
    BOOT_SHADOW_RAM,
} BootShadowMode;

typedef struct MSM5xxxBootShadow {
    Object parent;
    MemoryRegion region;
    MemoryRegion low_ram;
    const uint8_t *boot_source;
    uint8_t data[BOOT_SHADOW_EXTENDED];
    uint8_t written[BOOT_SHADOW_EXTENDED];
    BootShadowMode mode;
    uint32_t size;
    uint32_t low_base;
    uint32_t low_size;
} MSM5xxxBootShadow;

static MSM5xxxBootShadow *boot_shadow_state(Object *obj, bool create)
{
    Object *child = object_resolve_path_component(obj, "boot-shadow-state");

    if (!child && create) {
        child = object_new(TYPE_MSM5XXX_BOOT_SHADOW);
        object_property_add_child(obj, "boot-shadow-state", child);
        object_unref(child);
    }
    return (MSM5xxxBootShadow *)child;
}

static char *boot_shadow_get(Object *obj, Error **errp)
{
    MSM5xxxBootShadow *shadow = boot_shadow_state(obj, false);

    if (!shadow || shadow->mode == BOOT_SHADOW_OFF) {
        return g_strdup("");
    }
    if (shadow->mode == BOOT_SHADOW_RAM) {
        return g_strdup(shadow->size == BOOT_SHADOW_EXTENDED ? "ram:4000" : "ram");
    }
    return shadow->low_size ? g_strdup_printf("rom:%x:%x", shadow->low_base,
                                               shadow->low_size) : g_strdup("rom");
}

static void boot_shadow_set(Object *obj, const char *value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    MSM5xxxBootShadow *shadow;
    BootShadowMode mode;
    uint64_t low_base = 0, low_size = 0;
    const char *end;

    if (s->cpu) {
        error_setg(errp, "boot-shadow is immutable after initialization");
        return;
    }
    if (!value || !*value) {
        mode = BOOT_SHADOW_OFF;
    } else if (!strcmp(value, "rom")) {
        mode = BOOT_SHADOW_ROM;
    } else if (g_str_has_prefix(value, "rom:")) {
        if (!g_ascii_isxdigit(value[4]) ||
                qemu_strtou64(value + 4, &end, 16, &low_base) < 0 || *end != ':' ||
                !g_ascii_isxdigit(end[1]) ||
                qemu_strtou64(end + 1, &end, 16, &low_size) < 0 || *end ||
                low_base < 0x10000 || low_base >= 0x10000000 ||
                (low_base & 0xfff) || !low_size ||
                (low_size & 0xfff) || low_size > 0x10000 ||
                low_size > 0x10000000 - low_base) {
            error_setg(errp, "boot-shadow low RAM requires bounded aligned rom:BASE:SIZE");
            return;
        }
        mode = BOOT_SHADOW_ROM;
    } else if (!strcmp(value, "ram") || !strcmp(value, "ram:4000")) {
        mode = BOOT_SHADOW_RAM;
    } else {
        error_setg(errp, "boot-shadow must be rom, ram or ram:4000");
        return;
    }
    shadow = boot_shadow_state(obj, mode != BOOT_SHADOW_OFF);
    if (shadow) {
        shadow->mode = mode;
        shadow->size = mode == BOOT_SHADOW_RAM && !strcmp(value, "ram:4000") ?
                       BOOT_SHADOW_EXTENDED : BOOT_SHADOW_SIZE;
        shadow->low_base = low_base;
        shadow->low_size = low_size;
    }
}

static MemTxResult boot_shadow_read(void *opaque, hwaddr offset,
                                    uint64_t *value, unsigned size,
                                    MemTxAttrs attrs)
{
    MSM5xxxBootShadow *shadow = opaque;
    uint64_t result = 0;
    unsigned i;

    if (!size || size > 4 || offset > shadow->size ||
        size > shadow->size - offset) {
        return MEMTX_DECODE_ERROR;
    }
    for (i = 0; i < size; i++) {
        uint8_t byte = shadow->written[offset + i] ? shadow->data[offset + i] :
                       shadow->boot_source[offset + i];

        result |= (uint64_t)byte << (8 * i);
    }
    *value = result;
    return MEMTX_OK;
}

static MemTxResult boot_shadow_write(void *opaque, hwaddr offset,
                                     uint64_t value, unsigned size,
                                     MemTxAttrs attrs)
{
    MSM5xxxBootShadow *shadow = opaque;
    unsigned i;

    if (!size || size > 4 || offset > shadow->size ||
        size > shadow->size - offset) {
        return MEMTX_DECODE_ERROR;
    }
    for (i = 0; i < size; i++) {
        shadow->data[offset + i] = value >> (8 * i);
        shadow->written[offset + i] = 1;
    }
    return MEMTX_OK;
}

static const MemoryRegionOps boot_shadow_ops = {
    .read_with_attrs = boot_shadow_read,
    .write_with_attrs = boot_shadow_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
};

static void boot_shadow_reset(MSM5xxxPOCMachineState *s)
{
    MSM5xxxBootShadow *shadow = boot_shadow_state(OBJECT(s), false);

    if (shadow && shadow->mode == BOOT_SHADOW_RAM) {
        memset(shadow->written, 0, sizeof(shadow->written));
    }
}

static void boot_shadow_init(MSM5xxxPOCMachineState *s)
{
    MSM5xxxBootShadow *shadow = boot_shadow_state(OBJECT(s), false);
    MemoryRegionSection source, high, low;
    bool valid;

    if (!shadow || shadow->mode == BOOT_SHADOW_OFF) {
        return;
    }
    source = memory_region_find(get_system_memory(), 0, shadow->size);
    valid = source.mr && memory_region_is_rom(source.mr) &&
            source.offset_within_address_space == 0 &&
            int128_ge(source.size, int128_make64(shadow->size));
    if (!valid) {
        memory_region_unref(source.mr);
        error_report("boot shadow requires a contiguous boot ROM");
        exit(EXIT_FAILURE);
    }
    if (shadow->low_size) {
        low = memory_region_find(get_system_memory(), shadow->low_base,
                                 shadow->low_size);
        valid = low.mr == source.mr &&
                low.offset_within_address_space == shadow->low_base &&
                int128_ge(low.size, int128_make64(shadow->low_size));
        memory_region_unref(low.mr);
        if (!valid) {
            memory_region_unref(source.mr);
            error_report("boot shadow low RAM requires unclaimed boot ROM backing");
            exit(EXIT_FAILURE);
        }
        memory_region_init_ram(&shadow->low_ram, NULL, "boot-shadow-low-ram",
                               shadow->low_size, &error_fatal);
        memory_region_add_subregion_overlap(get_system_memory(), shadow->low_base,
                                            &shadow->low_ram, 10);
    }
    high = memory_region_find(get_system_memory(), 0xffff0000, shadow->size);
    valid = high.mr == NULL;
    memory_region_unref(high.mr);
    if (!valid) {
        memory_region_unref(source.mr);
        error_report("boot shadow overlaps an existing high-memory route");
        exit(EXIT_FAILURE);
    }
    /* shortcut: map only the reset and copy pages; extend on further copy evidence. */
    if (shadow->mode == BOOT_SHADOW_RAM) {
        /* shortcut: unwritten shadow bytes read boot ROM; refine when initialization is known. */
        /* shortcut: writable shadow fetches use slow MMIO; use RAM when ROM reset ordering is known. */
        shadow->boot_source = (const uint8_t *)memory_region_get_ram_ptr(source.mr) +
                              source.offset_within_region;
        memory_region_init_io(&shadow->region, OBJECT(shadow), &boot_shadow_ops,
                              shadow, "boot-shadow-ram", shadow->size);
    } else {
        memory_region_init_alias(&shadow->region, OBJECT(shadow), "boot-shadow-rom",
                                 source.mr, source.offset_within_region,
                                 shadow->size);
    }
    memory_region_unref(source.mr);
    memory_region_add_subregion(get_system_memory(), 0xffff0000, &shadow->region);
}

static void boot_shadow_class_init(ObjectClass *oc)
{
    object_class_property_add_str(oc, "boot-shadow", boot_shadow_get,
                                  boot_shadow_set);
}

static const TypeInfo boot_shadow_type = {
    .name = TYPE_MSM5XXX_BOOT_SHADOW,
    .parent = TYPE_OBJECT,
    .instance_size = sizeof(MSM5xxxBootShadow),
};

static void boot_shadow_register_types(void)
{
    type_register_static(&boot_shadow_type);
}
type_init(boot_shadow_register_types)

static MSM5xxxPOCBlock boot_shadow_block = {
    .name = "boot-shadow",
    .class_init = boot_shadow_class_init,
    .init = boot_shadow_init,
    .reset = boot_shadow_reset,
};
MSM5XXX_POC_BLOCK(boot_shadow_block)
