/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "msm5xxx-poc-internal.h"

#define TYPE_MSM5XXX_BOOT_INPUTS "msm5xxx-boot-inputs-state"
#define BOOT_INPUT_GPIO 1
#define BOOT_INPUT_STRAP 2
#define BOOT_INPUT_STATUS 4
#define BOOT_INPUT_CONTROL 8

typedef struct MSM5xxxBootInputs MSM5xxxBootInputs;
typedef struct BootInputPort {
    MemoryRegion region;
    MSM5xxxBootInputs *inputs;
    unsigned kind;
} BootInputPort;

struct MSM5xxxBootInputs {
    Object parent;
    BootInputPort ports[5];
    uint32_t gpio[3];
    uint32_t controller[12];
    uint32_t auxiliary[3];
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
        qemu_strtou64(value, &end, 16, &mode) < 0 || *end || mode > 15 ||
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
                                      bool *writable, uint32_t *constant)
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
        if (reg == 0 || reg == 8) {
            *writable = true;
            return &inputs->auxiliary[reg / 4];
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
    reg = boot_inputs_register(port, offset, &writable, &constant);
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
    reg = boot_inputs_register(port, offset, &writable, &constant);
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
    }
}

static void boot_inputs_init(MSM5xxxPOCMachineState *s)
{
    static const hwaddr bases[] = { 0x48000000, 0x60000044, 0x80005320,
                                    0x60000100, 0x63800000 };
    static const unsigned sizes[] = { 0x54, 4, 4, 0x30, 0xc };
    static const unsigned flags[] = { BOOT_INPUT_GPIO, BOOT_INPUT_STRAP,
                                      BOOT_INPUT_STATUS, BOOT_INPUT_CONTROL,
                                      BOOT_INPUT_CONTROL };
    MSM5xxxBootInputs *inputs = boot_inputs_state(OBJECT(s), false);
    unsigned i;

    if (!inputs) {
        return;
    }
    for (i = 0; i < ARRAY_SIZE(bases); i++) {
        BootInputPort *port = &inputs->ports[i];

        if (!(inputs->mode & flags[i])) {
            continue;
        }
        port->inputs = inputs;
        port->kind = i;
        memory_region_init_io(&port->region, OBJECT(inputs), &boot_inputs_ops,
                              port, "boot-input-bank", sizes[i]);
        memory_region_add_subregion_overlap(get_system_memory(), bases[i],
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
