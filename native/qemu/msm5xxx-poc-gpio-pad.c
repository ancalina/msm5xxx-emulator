#include "msm5xxx-poc-internal.h"

typedef struct {
    Object parent_obj;
    MemoryRegion pad_region;
    MemoryRegion direction_region;
    uint32_t pad_address;
    uint16_t input_mask;
    uint16_t input_level;
    uint16_t output;
    uint16_t direction;
    bool enabled;
    bool realized;
} PadGPIO;

static uint16_t pad_gpio_merge(uint16_t old, hwaddr offset, unsigned size,
                               uint64_t value)
{
    uint32_t mask = (size == 1 ? UINT32_C(0xff) : UINT32_C(0xffff)) << (offset * 8);
    return (old & ~mask) | ((value << (offset * 8)) & mask);
}

static uint64_t pad_gpio_read(void *opaque, hwaddr offset, unsigned size)
{
    PadGPIO *s = opaque;
    uint16_t inputs = s->input_level & s->input_mask;
    uint16_t pins = (s->output & s->direction) | (inputs & ~s->direction);
    return (pins >> (offset * 8)) & (size == 1 ? 0xff : 0xffff);
}

static void pad_gpio_write(void *opaque, hwaddr offset, uint64_t value,
                           unsigned size)
{
    PadGPIO *s = opaque;
    s->output = pad_gpio_merge(s->output, offset, size, value);
}

static uint64_t pad_gpio_direction_read(void *opaque, hwaddr offset,
                                        unsigned size)
{
    PadGPIO *s = opaque;
    return (s->direction >> (offset * 8)) & (size == 1 ? 0xff : 0xffff);
}

static void pad_gpio_direction_write(void *opaque, hwaddr offset,
                                     uint64_t value, unsigned size)
{
    PadGPIO *s = opaque;
    s->direction = pad_gpio_merge(s->direction, offset, size, value);
}

static const MemoryRegionOps pad_gpio_ops = {
    .read = pad_gpio_read,
    .write = pad_gpio_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
};

static const MemoryRegionOps pad_gpio_direction_ops = {
    .read = pad_gpio_direction_read,
    .write = pad_gpio_direction_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
};

static const TypeInfo pad_gpio_type = {
    .name = "msm5xxx-pad-gpio-state",
    .parent = TYPE_OBJECT,
    .instance_size = sizeof(PadGPIO),
};

static void pad_gpio_register_type(void)
{
    type_register_static(&pad_gpio_type);
}
type_init(pad_gpio_register_type)

static PadGPIO *pad_gpio_state(Object *machine)
{
    Object *child = object_resolve_path_component(machine, "pad-gpio-state");
    if (!child) {
        child = object_new("msm5xxx-pad-gpio-state");
        object_property_add_child(machine, "pad-gpio-state", child);
        object_unref(child);
    }
    return (PadGPIO *)child;
}

static char *pad_gpio_get(Object *obj, Error **errp)
{
    PadGPIO *s = pad_gpio_state(obj);
    if (!s->enabled) {
        return g_strdup("");
    }
    return g_strdup_printf("%x:%x:%x", s->pad_address,
                           s->input_mask, s->input_level);
}

static void pad_gpio_set(Object *obj, const char *value, Error **errp)
{
    PadGPIO *s = pad_gpio_state(obj);
    uint64_t address, mask, level;
    const char *end;
    if (s->realized || s->enabled || !value ||
        qemu_strtou64(value, &end, 16, &address) < 0 || *end != ':' ||
        qemu_strtou64(end + 1, &end, 16, &mask) < 0 || *end != ':' ||
        qemu_strtou64(end + 1, &end, 16, &level) < 0 || *end ||
        (address != 0x0300066c && address != 0x0300072c) ||
        !mask || mask > UINT16_MAX || level > UINT16_MAX || (level & ~mask)) {
        error_setg(errp, "gpio-pad-input requires PAD:MASK:LEVEL");
        return;
    }
    s->pad_address = address;
    s->input_mask = mask;
    s->input_level = level;
    s->enabled = true;
}

static void pad_gpio_class_init(ObjectClass *oc)
{
    object_class_property_add_str(oc, "gpio-pad-input", pad_gpio_get,
                                  pad_gpio_set);
}

static bool pad_gpio_available(MSM5xxxPOCMachineState *machine, hwaddr address)
{
    MemoryRegionSection section = memory_region_find(get_system_memory(), address, 4);
    bool available = section.mr == &machine->msm &&
                     section.offset_within_region == address - MSM5XXX_POC_MSM_BASE &&
                     int128_eq(section.size, int128_make64(4));
    if (section.mr) {
        memory_region_unref(section.mr);
    }
    return available;
}

static void pad_gpio_init(MSM5xxxPOCMachineState *machine)
{
    PadGPIO *s = pad_gpio_state(OBJECT(machine));
    s->realized = true;
    if (!s->enabled) {
        return;
    }
    /* shortcut: later-bank direction offset follows the early bank; replace
     * when later-family direction wiring is established. */
    /* shortcut: retain existing GPIO owners; compose their pin wiring when
     * an overlapping board requires both devices. */
    if (!pad_gpio_available(machine, s->pad_address) ||
        !pad_gpio_available(machine, s->pad_address + 0x14)) {
        warn_report("GPIO pad input overlaps an existing device; owner retained");
        return;
    }
    memory_region_init_io(&s->pad_region, OBJECT(s), &pad_gpio_ops, s,
                          "msm5xxx-poc.gpio-pad", 4);
    memory_region_init_io(&s->direction_region, OBJECT(s), &pad_gpio_direction_ops, s,
                          "msm5xxx-poc.gpio-direction", 4);
    memory_region_add_subregion_overlap(get_system_memory(), s->pad_address,
                                        &s->pad_region, 2);
    memory_region_add_subregion_overlap(get_system_memory(), s->pad_address + 0x14,
                                        &s->direction_region, 2);
}

static void pad_gpio_reset(MSM5xxxPOCMachineState *machine)
{
    PadGPIO *s = pad_gpio_state(OBJECT(machine));
    /* shortcut: unconnected inputs and reset latch values are unmeasured;
     * replace when board pulls and reset state are known. */
    s->output = 0;
    s->direction = 0;
}

static MSM5xxxPOCBlock pad_gpio_block = {
    .name = "pad-gpio",
    .class_init = pad_gpio_class_init,
    .init = pad_gpio_init,
    .reset = pad_gpio_reset,
};
MSM5XXX_POC_BLOCK(pad_gpio_block)
