/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "msm5xxx-poc-internal.h"

#define TYPE_MSM5XXX_BOOT_BOARD "msm5xxx-boot-board-state"

typedef struct MSM5xxxBootBoard {
    Object parent;
    MemoryRegion region;
    uint32_t registers[0x80 / 4];
    bool enabled;
} MSM5xxxBootBoard;

static MSM5xxxBootBoard *boot_board_state(Object *obj, bool create)
{
    Object *child = object_resolve_path_component(obj, "boot-board-state");

    if (!child && create) {
        child = object_new(TYPE_MSM5XXX_BOOT_BOARD);
        object_property_add_child(obj, "boot-board-state", child);
        object_unref(child);
    }
    return (MSM5xxxBootBoard *)child;
}

static bool boot_board_get(Object *obj, Error **errp)
{
    MSM5xxxBootBoard *board = boot_board_state(obj, false);

    return board && board->enabled;
}

static void boot_board_set(Object *obj, bool value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    MSM5xxxBootBoard *board;

    if (s->cpu) {
        error_setg(errp, "boot-board-580 is immutable after initialization");
        return;
    }
    board = boot_board_state(obj, value);
    if (board) {
        board->enabled = value;
    }
}

static bool boot_board_valid(hwaddr offset, unsigned size)
{
    hwaddr reg = offset & ~3ull;

    if (size == 1) {
        return offset == 0x40 || offset == 0x44 || offset == 0x70;
    }
    if (size == 2 && offset >= 0x20 && offset <= 0x2c && !(offset & 3)) {
        return true;
    }
    return (size == 2 || size == 4) && !(offset & (size - 1)) &&
           (reg == 0 || reg == 4 || reg == 8 || reg == 0xc ||
            reg == 0x60 || reg == 0x64 || reg == 0x70);
}

static MemTxResult boot_board_read(void *opaque, hwaddr offset, uint64_t *value,
                                   unsigned size, MemTxAttrs attrs)
{
    MSM5xxxBootBoard *board = opaque;

    if (!boot_board_valid(offset, size)) {
        return MEMTX_DECODE_ERROR;
    }
    *value = board->registers[offset / 4] >> ((offset & 3) * 8);
    if (size < 4) {
        *value &= (1u << (size * 8)) - 1;
    }
    return MEMTX_OK;
}

static MemTxResult boot_board_write(void *opaque, hwaddr offset, uint64_t value,
                                    unsigned size, MemTxAttrs attrs)
{
    MSM5xxxBootBoard *board = opaque;
    unsigned shift = (offset & 3) * 8;
    uint32_t mask;

    if (!boot_board_valid(offset, size)) {
        return MEMTX_DECODE_ERROR;
    }
    /* The released board input is independent of output writes. */
    if ((offset & ~3ull) != 0x70) {
        uint32_t *reg = &board->registers[offset / 4];

        mask = size == 4 ? UINT32_MAX : ((1u << (size * 8)) - 1) << shift;
        *reg = (*reg & ~mask) | (((uint32_t)value << shift) & mask);
    }
    return MEMTX_OK;
}

static const MemoryRegionOps boot_board_ops = {
    .read_with_attrs = boot_board_read,
    .write_with_attrs = boot_board_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

static void boot_board_reset(MSM5xxxPOCMachineState *s)
{
    MSM5xxxBootBoard *board = boot_board_state(OBJECT(s), false);

    if (board && board->enabled) {
        memset(board->registers, 0, sizeof(board->registers));
        /* shortcut: only the reset-relevant released input is known; extend for traced pins. */
        board->registers[0x70 / 4] = 0x10;
    }
}

static void boot_board_init(MSM5xxxPOCMachineState *s)
{
    MSM5xxxBootBoard *board = boot_board_state(OBJECT(s), false);

    if (!board || !board->enabled) {
        return;
    }
    memory_region_init_io(&board->region, OBJECT(board), &boot_board_ops,
                          board, "boot-board-580", 0x80);
    /* Existing chip-select owners take precedence over the board fallback. */
    memory_region_add_subregion_overlap(get_system_memory(), 0x58000000,
                                        &board->region, -1);
}

static void boot_board_class_init(ObjectClass *oc)
{
    object_class_property_add_bool(oc, "boot-board-580", boot_board_get,
                                   boot_board_set);
}

static const TypeInfo boot_board_type = {
    .name = TYPE_MSM5XXX_BOOT_BOARD,
    .parent = TYPE_OBJECT,
    .instance_size = sizeof(MSM5xxxBootBoard),
};

static void boot_board_register_types(void)
{
    type_register_static(&boot_board_type);
}
type_init(boot_board_register_types)

static MSM5xxxPOCBlock boot_board_block = {
    .name = "boot-board-580",
    .class_init = boot_board_class_init,
    .init = boot_board_init,
    .reset = boot_board_reset,
};
MSM5XXX_POC_BLOCK(boot_board_block)
