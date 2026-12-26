/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "msm5xxx-poc-internal.h"

#define TYPE_MSM5XXX_BOOT_INPUTS "msm5xxx-boot-inputs-state"
#define BOOT_INPUT_GPIO 1
#define BOOT_INPUT_STRAP 2
#define BOOT_INPUT_STATUS 4
#define BOOT_INPUT_CONTROL 8
#define BOOT_BUS_OUTPUT 0x10
#define BOOT_PIN_OUTPUT 0x20
#define BOOT_STATIC_CONFIG 0x40
#define BOOT_PAGE_BUFFER 0x80
#define BOOT_BANK_TIMING 0x100
#define BOOT_DRAM_CONTROL 0x200
#define BOOT_PIN_MASKS 0x400

typedef struct MSM5xxxBootInputs MSM5xxxBootInputs;
typedef struct BootInputPort {
    MemoryRegion region;
    MSM5xxxBootInputs *inputs;
    unsigned kind;
} BootInputPort;

struct MSM5xxxBootInputs {
    Object parent;
    BootInputPort ports[12];
    MemoryRegion page_buffer;
    uint32_t gpio[3];
    uint32_t controller[12];
    uint32_t auxiliary[0x280 / 4];
    uint32_t bus_output;
    uint32_t pin_output[3];
    uint32_t timing[0x8c / 4];
    uint32_t bus_control[9];
    uint32_t pin_masks[4];
    uint32_t static_config;
    uint32_t bank_timing[12];
    uint32_t mode;
};

static MSM5xxxBootInputs *boot_inputs_state(Object *obj, bool create)
{
    Object *child = object_resolve_path_component(obj, "boot-inputs-state");

    if (!child && create) {
        child = object_new(TYPE_MSM5XXX_BOOT_INPUTS);
        object_property_add_child(obj, "boot-inputs-state", child);
        object_unref(child);
    }
    return (MSM5xxxBootInputs *)child;
}

static char *boot_inputs_get(Object *obj, Error **errp)
{
    MSM5xxxBootInputs *inputs = boot_inputs_state(obj, false);

    return g_strdup_printf("%x", inputs ? inputs->mode : 0);
}

static void boot_inputs_set(Object *obj, const char *value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    MSM5xxxBootInputs *inputs;
    uint64_t mode;
    const char *end;

    if (s->cpu) {
        error_setg(errp, "boot-inputs is immutable after initialization");
        return;
    }
    if (!value || !g_ascii_isxdigit(*value) ||
        qemu_strtou64(value, &end, 16, &mode) < 0 || *end || mode > 0x7ff ||
        ((mode & BOOT_PIN_MASKS) && !(mode & BOOT_STATIC_CONFIG)) ||
        ((mode & BOOT_INPUT_STRAP) && !(mode & BOOT_INPUT_GPIO))) {
        error_setg(errp, "boot-inputs requires a supported input-bank mask");
        return;
    }
    inputs = boot_inputs_state(obj, mode != 0);
    if (inputs) {
        inputs->mode = mode;
    }
}

/* shortcut: only reset-traced registers are exposed; extend when other pins are traced. */
static uint32_t *boot_inputs_register(BootInputPort *port, hwaddr offset,
                                      unsigned size, bool *writable, uint32_t *constant)
{
    MSM5xxxBootInputs *inputs = port->inputs;
    hwaddr reg = offset & ~3ull;

    *writable = false;
    *constant = 0;
    switch (port->kind) {
    case 0:
        if (reg <= 8) {
            *writable = true;
            return &inputs->gpio[reg / 4];
        }
        if (reg == 0x40 || reg == 0x44) {
            *constant = 0x200;
            return NULL;
        }
        if (reg == 0x50) {
            *constant = 0x1f;
            return NULL;
        }
        break;
    case 1:
        if (reg == 0) {
            return NULL;
        }
        break;
    case 2:
        if (reg == 0) {
            *constant = 0x10;
            return NULL;
        }
        break;
    case 3:
        if (reg == 0 || reg == 4 || reg == 0x2c) {
            *writable = true;
            return &inputs->controller[reg / 4];
        }
        break;
    case 4:
        /* Command, refresh, cycle counts and four bank pairs at 0x20 stride.
         * Static banks use the same stride with six words per bank. */
        if (reg == 0 || reg == 8 || (reg >= 0x20 && reg <= 0x28) ||
            (reg >= 0x30 && reg <= 0x58) ||
            (reg >= 0x100 && reg < 0x180 && (reg & 31) <= 4) ||
            (reg >= 0x200 && reg < 0x280 && (reg & 31) <= 0x14)) {
            *writable = true;
            return &inputs->auxiliary[reg / 4];
        }
        break;
    case 5:
        if (reg == 0) {
            *writable = true;
            return &inputs->bus_output;
        }
        break;
    case 6:
        if (reg == 0 || reg == 8) {
            *writable = true;
            return &inputs->pin_output[reg / 4];
        }
        break;
    case 7:
        /* Static timing base + 0x80. The adjacent byte controls are sparse. */
        if (reg <= 8 ||
            (size == 1 && (offset == 0xc || offset == 0x10 ||
                           offset == 0x28 || offset == 0x2c || offset == 0x60)) ||
            (size == 4 && (reg == 0x20 || reg == 0x84 || reg == 0x88))) {
            *writable = true;
            return &inputs->timing[reg / 4];
        }
        break;
    case 8:
        if (!offset && size == 2) {
            *writable = true;
            return &inputs->static_config;
        }
        break;
    case 9:
        if (reg < sizeof(inputs->bank_timing)) {
            *writable = true;
            return &inputs->bank_timing[reg / 4];
        }
        break;
    case 10:
        if ((size == 4 && (reg == 4 || reg == 8 || reg == 0x10 || reg == 0x14)) ||
            (size == 1 && (offset == 8 || offset == 0x14)) ||
            (size == 2 && offset == 0x20)) {
            *writable = true;
            return &inputs->bus_control[reg / 4];
        }
        break;
    case 11:
        if (size == 4 && reg < sizeof(inputs->pin_masks)) {
            *writable = true;
            return &inputs->pin_masks[reg / 4];
        }
        break;
    }
    *constant = UINT32_MAX;
    return NULL;
}

static MemTxResult boot_inputs_read(void *opaque, hwaddr offset, uint64_t *value,
                                    unsigned size, MemTxAttrs attrs)
{
    BootInputPort *port = opaque;
    uint32_t constant, *reg;
    bool writable;

    if ((size != 1 && size != 2 && size != 4) || (offset & (size - 1)) ||
        (offset & 3) + size > 4) {
        return MEMTX_DECODE_ERROR;
    }
    reg = boot_inputs_register(port, offset, size, &writable, &constant);
    if (!reg && constant == UINT32_MAX) {
        return MEMTX_DECODE_ERROR;
    }
    *value = (reg ? *reg : constant) >> ((offset & 3) * 8);
    if (size < 4) {
        *value &= (1u << (size * 8)) - 1;
    }
    return MEMTX_OK;
}

static MemTxResult boot_inputs_write(void *opaque, hwaddr offset, uint64_t value,
                                     unsigned size, MemTxAttrs attrs)
{
    BootInputPort *port = opaque;
    uint32_t constant, *reg, mask;
    unsigned shift = (offset & 3) * 8;
    bool writable;

    if ((size != 1 && size != 2 && size != 4) || (offset & (size - 1)) ||
        (offset & 3) + size > 4) {
        return MEMTX_DECODE_ERROR;
    }
    reg = boot_inputs_register(port, offset, size, &writable, &constant);
    if (!reg && constant == UINT32_MAX) {
        return MEMTX_DECODE_ERROR;
    }
    if (writable) {
        mask = size == 4 ? UINT32_MAX : ((1u << (size * 8)) - 1) << shift;
        *reg = (*reg & ~mask) | (((uint32_t)value << shift) & mask);
    }
    return MEMTX_OK;
}

static const MemoryRegionOps boot_inputs_ops = {
    .read_with_attrs = boot_inputs_read,
    .write_with_attrs = boot_inputs_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

static void boot_inputs_reset(MSM5xxxPOCMachineState *s)
{
    MSM5xxxBootInputs *inputs = boot_inputs_state(OBJECT(s), false);

    if (inputs) {
        memset(inputs->gpio, 0, sizeof(inputs->gpio));
        memset(inputs->controller, 0, sizeof(inputs->controller));
        memset(inputs->auxiliary, 0, sizeof(inputs->auxiliary));
        inputs->bus_output = 0;
        memset(inputs->pin_output, 0, sizeof(inputs->pin_output));
        memset(inputs->timing, 0, sizeof(inputs->timing));
        memset(inputs->bus_control, 0, sizeof(inputs->bus_control));
        memset(inputs->pin_masks, 0, sizeof(inputs->pin_masks));
        inputs->static_config = 0;
        memset(inputs->bank_timing, 0, sizeof(inputs->bank_timing));
    }
}

static void boot_inputs_init(MSM5xxxPOCMachineState *s)
{
    static const struct {
        hwaddr base;
        unsigned size;
        unsigned flags;
    } banks[] = {
        { 0x48000000, 0x54, BOOT_INPUT_GPIO },
        { 0x60000044, 4, BOOT_INPUT_STRAP },
        { 0x80005320, 4, BOOT_INPUT_STATUS },
        { 0x60000100, 0x30, BOOT_INPUT_CONTROL },
        { 0x63800000, 0x280, BOOT_INPUT_CONTROL | BOOT_DRAM_CONTROL },
        { 0x60000040, 4, BOOT_BUS_OUTPUT },
        { 0x84005700, 12, BOOT_PIN_OUTPUT },
        { 0x60000080, 0x8c, BOOT_STATIC_CONFIG },
        { 0x600001b0, 2, BOOT_STATIC_CONFIG },
        { 0x60000180, 0x30, BOOT_BANK_TIMING },
        { 0x60000000, 0x22, BOOT_STATIC_CONFIG },
        { 0x88008030, 16, BOOT_PIN_MASKS },
    };
    MSM5xxxBootInputs *inputs = boot_inputs_state(OBJECT(s), false);
    unsigned i;

    if (!inputs) {
        return;
    }
    QEMU_BUILD_BUG_ON(ARRAY_SIZE(banks) != ARRAY_SIZE(inputs->ports));
    if (inputs->mode & BOOT_PAGE_BUFFER) {
        /* The stack grows down from the end of the data + spare area.
         * No NAND command or media is implied by this scratch mapping. */
        memory_region_init_ram(&inputs->page_buffer, NULL, "boot-page-buffer",
                               512 + 16, &error_fatal);
        memory_region_add_subregion_overlap(get_system_memory(), 0x64000000,
                                            &inputs->page_buffer, -1);
    }
    for (i = 0; i < ARRAY_SIZE(banks); i++) {
        BootInputPort *port = &inputs->ports[i];

        if (!(inputs->mode & banks[i].flags)) {
            continue;
        }
        port->inputs = inputs;
        port->kind = i;
        memory_region_init_io(&port->region, OBJECT(inputs), &boot_inputs_ops,
                              port, "boot-input-bank", banks[i].size);
        memory_region_add_subregion_overlap(get_system_memory(), banks[i].base,
                                            &port->region, i == 2 ? 10 : -1);
    }
}

static void boot_inputs_class_init(ObjectClass *oc)
{
    object_class_property_add_str(oc, "boot-inputs", boot_inputs_get, boot_inputs_set);
}

static const TypeInfo boot_inputs_type = {
    .name = TYPE_MSM5XXX_BOOT_INPUTS,
    .parent = TYPE_OBJECT,
    .instance_size = sizeof(MSM5xxxBootInputs),
};

static void boot_inputs_register_types(void)
{
    type_register_static(&boot_inputs_type);
}
type_init(boot_inputs_register_types)

static MSM5xxxPOCBlock boot_inputs_block = {
    .name = "boot-inputs",
    .class_init = boot_inputs_class_init,
    .init = boot_inputs_init,
    .reset = boot_inputs_reset,
};
MSM5XXX_POC_BLOCK(boot_inputs_block)
