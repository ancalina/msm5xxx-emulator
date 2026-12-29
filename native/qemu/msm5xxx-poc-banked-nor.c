/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "msm5xxx-poc-internal.h"

/*
 * x16 NOR chips that share their address space with the primary ROM.
 * The unlock cycles of a bank can fall inside the code area, so writes there
 * reach the chip while reads keep returning code: programming one bank does
 * not stop fetches from another.
 *
 * Chips take AMD commands, or Sharp commands when BLOCKS gives the position of
 * their 8 KiB parameter blocks: u(niform), b(ottom) or t(op).
 */
#define TYPE_MSM5XXX_BANKED_NOR "msm5xxx-banked-nor-state"
#define BANKED_NOR_CHIPS 4
#define BANKED_NOR_FIELDS 5
#define BANKED_NOR_SECTOR 0x10000
#define BANKED_NOR_PARAMETER 0x2000

typedef struct MSM5xxxBankedNorChip {
    uint32_t base;
    uint32_t size;
    uint32_t data;
    uint32_t id0;
    uint32_t id1;
    char blocks;
    uint32_t boot;
    AddressSpace commands;
    MemoryRegion code;
    MemoryRegion array;
} MSM5xxxBankedNorChip;

typedef struct MSM5xxxBankedNor {
    Object parent;
    MSM5xxxBankedNorChip chip[BANKED_NOR_CHIPS];
    unsigned count;
} MSM5xxxBankedNor;

static MSM5xxxBankedNor *banked_nor_state(Object *obj, bool create)
{
    Object *child = object_resolve_path_component(obj, "banked-nor-state");

    if (!child && create) {
        child = object_new(TYPE_MSM5XXX_BANKED_NOR);
        object_property_add_child(obj, "banked-nor-state", child);
        object_unref(child);
    }
    return (MSM5xxxBankedNor *)child;
}

static uint64_t banked_nor_code_read(void *opaque, hwaddr offset,
                                     unsigned size)
{
    /* Reads always hit the ROM contents directly. */
    g_assert_not_reached();
}

static void banked_nor_code_write(void *opaque, hwaddr offset, uint64_t value,
                                  unsigned size)
{
    MSM5xxxBankedNorChip *chip = opaque;
    uint8_t bytes[8];

    stn_le_p(bytes, size, value);
    address_space_write(&chip->commands, offset, MEMTXATTRS_UNSPECIFIED,
                        bytes, size);
}

static const MemoryRegionOps banked_nor_code_ops = {
    .read = banked_nor_code_read,
    .write = banked_nor_code_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

static char *banked_nor_get(Object *obj, Error **errp)
{
    MSM5xxxBankedNor *nor = banked_nor_state(obj, false);
    GString *value = g_string_new(NULL);
    unsigned i;

    for (i = 0; nor && i < nor->count; i++) {
        MSM5xxxBankedNorChip *chip = &nor->chip[i];

        g_string_append_printf(value, "%s%x:%x:%x:%x:%x", i ? "+" : "",
                               chip->base, chip->size, chip->data, chip->id0,
                               chip->id1);
        if (chip->blocks) {
            g_string_append_printf(value, ":%c", chip->blocks);
        } else if (chip->boot) {
            g_string_append_printf(value, ":%x", chip->boot);
        }
    }
    return g_string_free(value, false);
}

static bool banked_nor_parse(const char *text, MSM5xxxBankedNorChip *chip)
{
    g_auto(GStrv) fields = g_strsplit(text, ":", -1);
    uint64_t parsed[BANKED_NOR_FIELDS + 1] = { 0 };
    const char *end;
    unsigned count = g_strv_length(fields);
    unsigned i;

    if (count == BANKED_NOR_FIELDS + 1 && (!strcmp(fields[count - 1], "u") ||
        !strcmp(fields[count - 1], "b") || !strcmp(fields[count - 1], "t"))) {
        chip->blocks = fields[--count][0];
    } else if (count != BANKED_NOR_FIELDS && count != BANKED_NOR_FIELDS + 1) {
        return false;
    }
    for (i = 0; i < count; i++) {
        if (!g_ascii_isxdigit(fields[i][0]) ||
            qemu_strtou64(fields[i], &end, 16, &parsed[i]) < 0 || *end ||
            parsed[i] > UINT32_MAX) {
            return false;
        }
    }
    if (!is_power_of_2(parsed[1]) || parsed[1] < BANKED_NOR_SECTOR ||
        parsed[1] > 0x01000000 || parsed[0] % parsed[1] ||
        parsed[0] + parsed[1] > 0x03000000 || parsed[2] >= parsed[1] ||
        parsed[2] % BANKED_NOR_SECTOR || parsed[3] > UINT16_MAX ||
        parsed[4] > UINT16_MAX ||
        (count > BANKED_NOR_FIELDS &&
         (parsed[5] < 2 || parsed[5] > 16 || !is_power_of_2(parsed[5])))) {
        return false;
    }
    chip->base = parsed[0];
    chip->size = parsed[1];
    chip->data = parsed[2];
    chip->id0 = parsed[3];
    chip->id1 = parsed[4];
    chip->boot = parsed[5];
    return true;
}

static void banked_nor_set(Object *obj, const char *value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    g_auto(GStrv) chips = g_strsplit(value ? value : "", "+", -1);
    MSM5xxxBankedNorChip parsed[BANKED_NOR_CHIPS] = { 0 };
    MSM5xxxBankedNor *nor;
    unsigned count = g_strv_length(chips);
    unsigned i;

    if (s->cpu) {
        error_setg(errp, "banked-nor is immutable after initialization");
        return;
    }
    if (!count || count > BANKED_NOR_CHIPS) {
        error_setg(errp, "banked-nor requires one to four chips");
        return;
    }
    for (i = 0; i < count; i++) {
        if (!banked_nor_parse(chips[i], &parsed[i]) ||
            (i && parsed[i].base <
             (uint64_t)parsed[i - 1].base + parsed[i - 1].size)) {
            error_setg(errp, "banked-nor chips must be ascending "
                       "BASE:SIZE:DATA:ID0:ID1[:BLOCKS|:BOOT] fields in 64 KiB "
                       "sectors");
            return;
        }
    }
    nor = banked_nor_state(obj, true);
    memcpy(nor->chip, parsed, sizeof(parsed));
    nor->count = count;
}

static void banked_nor_map(MSM5xxxBankedNorChip *chip, DriveInfo *dinfo)
{
    g_autofree char *name = g_strdup_printf("msm5xxx-poc.banked-nor-%x",
                                            chip->base);
    DeviceState *dev = qdev_new(chip->blocks ? TYPE_PFLASH_CFI01 :
                                TYPE_PFLASH_CFI02);
    MemoryRegion *array;

    qdev_prop_set_drive(dev, "drive", blk_by_legacy_dinfo(dinfo));
    qdev_prop_set_uint8(dev, "width", 2);
    if (chip->blocks) {
        uint32_t sector = chip->blocks == 'u' ? BANKED_NOR_SECTOR :
                          BANKED_NOR_PARAMETER;

        qdev_prop_set_uint32(dev, "num-blocks", chip->size / sector);
        qdev_prop_set_uint64(dev, "sector-length", sector);
        qdev_prop_set_uint8(dev, "device-width", 2);
        qdev_prop_set_uint8(dev, "max-device-width", 2);
        qdev_prop_set_bit(dev, "big-endian", false);
        qdev_prop_set_bit(dev, "bottom-boot", chip->blocks == 'b');
        qdev_prop_set_bit(dev, "top-boot", chip->blocks == 't');
        qdev_prop_set_bit(dev, "defer-erase-confirm", true);
        qdev_prop_set_bit(dev, "sharp-pcr", true);
        qdev_prop_set_uint16(dev, "sharp-pcr-reset",
                             chip->blocks == 't' ? 0x0400 : 0x0100);
        qdev_prop_set_bit(dev, "sharp-locks", true);
        /* The drivers release WP# before every unlock, program and erase. */
        qdev_prop_set_bit(dev, "sharp-wp-high", true);
    } else {
        qdev_prop_set_uint32(dev, "num-blocks", chip->size / BANKED_NOR_SECTOR);
        qdev_prop_set_uint32(dev, "sector-length", BANKED_NOR_SECTOR);
        if (chip->boot) {
            /* The last sector is split into equal boot sectors. */
            qdev_prop_set_uint32(dev, "num-blocks0",
                                 chip->size / BANKED_NOR_SECTOR - 1);
            qdev_prop_set_uint32(dev, "sector-length0", BANKED_NOR_SECTOR);
            qdev_prop_set_uint32(dev, "num-blocks1", chip->boot);
            qdev_prop_set_uint32(dev, "sector-length1",
                                 BANKED_NOR_SECTOR / chip->boot);
        }
        qdev_prop_set_uint8(dev, "mappings", 1);
        qdev_prop_set_uint8(dev, "big-endian", 0);
        /* The drivers poll DQ7 after a suspend and resume only on a busy
         * status. */
        qdev_prop_set_bit(dev, "suspended-ready-dq7", true);
        qdev_prop_set_uint16(dev, "unlock-addr0", 0x555);
        qdev_prop_set_uint16(dev, "unlock-addr1", 0x2aa);
    }
    qdev_prop_set_uint16(dev, "id0", chip->id0);
    qdev_prop_set_uint16(dev, "id1", chip->id1);
    qdev_prop_set_uint16(dev, "id2", 0);
    qdev_prop_set_uint16(dev, "id3", 0);
    qdev_prop_set_string(dev, "name", name);
    sysbus_realize_and_unref(SYS_BUS_DEVICE(dev), &error_fatal);
    array = sysbus_mmio_get_region(SYS_BUS_DEVICE(dev), 0);
    memory_region_init_alias(&chip->array, NULL, "msm5xxx-poc.banked-nor-data",
                             array, chip->data, chip->size - chip->data);
    memory_region_add_subregion_overlap(get_system_memory(),
                                        chip->base + chip->data,
                                        &chip->array, 1);
    if (chip->data) {
        address_space_init(&chip->commands, array, "banked-nor-commands");
        memory_region_init_rom_device(&chip->code, NULL, &banked_nor_code_ops,
                                      chip, "msm5xxx-poc.banked-nor-code",
                                      chip->data, &error_fatal);
        memory_region_add_subregion_overlap(get_system_memory(), chip->base,
                                            &chip->code, 1);
    }
}

static void banked_nor_init(MSM5xxxPOCMachineState *s)
{
    MSM5xxxBankedNor *nor = banked_nor_state(OBJECT(s), false);
    uint64_t ram_end = (uint64_t)s->ram_base + MACHINE(s)->ram_size;
    unsigned i;

    if (!nor || !nor->count) {
        return;
    }
    if (s->primary_x16_nor_enabled || s->record_x16_nor_enabled ||
        s->mapped_primary_x16_nor_enabled || s->intel_x16_nor_enabled ||
        s->amd_x16_nor_enabled || s->fujitsu_x16_nor_enabled ||
        s->upper_x8_nor_enabled || s->upper_x16_nor_enabled ||
        s->protected_nor_enabled) {
        error_report("banked-nor conflicts with another NOR owner");
        exit(EXIT_FAILURE);
    }
    for (i = 0; i < nor->count; i++) {
        MSM5xxxBankedNorChip *chip = &nor->chip[i];
        DriveInfo *dinfo = drive_get(IF_PFLASH, 0, i);

        if (chip->base < ram_end &&
            (uint64_t)chip->base + chip->size > s->ram_base) {
            error_report("banked-nor overlaps board RAM");
            exit(EXIT_FAILURE);
        }
        if (!dinfo) {
            error_report("banked-nor requires one pflash drive per chip");
            exit(EXIT_FAILURE);
        }
        banked_nor_map(chip, dinfo);
    }
}

static void banked_nor_class_init(ObjectClass *oc)
{
    object_class_property_add_str(oc, "banked-nor", banked_nor_get,
                                  banked_nor_set);
    object_class_property_set_description(
        oc, "banked-nor",
        "x16 NOR chips BASE:SIZE:DATA:ID0:ID1[:BLOCKS|:BOOT][+...]; DATA is the "
        "first programmable offset, the primary ROM serves the code below it; "
        "BOOT splits an AMD chip's last sector into that many");
}

static const TypeInfo banked_nor_type = {
    .name = TYPE_MSM5XXX_BANKED_NOR,
    .parent = TYPE_OBJECT,
    .instance_size = sizeof(MSM5xxxBankedNor),
};

static void banked_nor_register_types(void)
{
    type_register_static(&banked_nor_type);
}
type_init(banked_nor_register_types)

static MSM5xxxPOCBlock banked_nor_block = {
    .name = "banked-nor",
    .class_init = banked_nor_class_init,
    .init = banked_nor_init,
};
MSM5XXX_POC_BLOCK(banked_nor_block)
