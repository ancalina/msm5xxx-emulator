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

#define PAD_GPIO_MAX_PINS 8
#define PAD_GPIO_MAX_BANKS 4

typedef struct {
    uint32_t bank_address;
    uint32_t bank_mask;
    bool active_high;
    MSM5xxxPadPinSyncFn sync_fn;
    MSM5xxxPadPinReadFn read_fn;
    void *opaque;
} PadGPIODynamicPin;

typedef struct {
    MSM5xxxPOCMachineState *machine;
    uint32_t bank_address;
    MemoryRegion region;
    bool mapped;
} PadGPIODynamicBank;

typedef struct {
    Object parent_obj;
    bool realized;
    PadGPIODynamicPin pins[PAD_GPIO_MAX_PINS];
    unsigned pin_count;
    PadGPIODynamicBank banks[PAD_GPIO_MAX_BANKS];
    unsigned bank_count;
} PadGPIODynamic;

static const TypeInfo pad_gpio_dynamic_type = {
    .name = "msm5xxx-pad-gpio-dynamic",
    .parent = TYPE_OBJECT,
    .instance_size = sizeof(PadGPIODynamic),
};

static void pad_gpio_dynamic_register_type(void)
{
    type_register_static(&pad_gpio_dynamic_type);
}
type_init(pad_gpio_dynamic_register_type)

static PadGPIODynamic *pad_gpio_dynamic_state(Object *machine)
{
    Object *child = object_resolve_path_component(machine, "pad-gpio-dynamic");
    if (!child) {
        child = object_new("msm5xxx-pad-gpio-dynamic");
        object_property_add_child(machine, "pad-gpio-dynamic", child);
        object_unref(child);
    }
    return (PadGPIODynamic *)child;
}

static PadGPIODynamic *pad_gpio_dynamic_if_present(Object *machine)
{
    Object *child = object_resolve_path_component(machine, "pad-gpio-dynamic");
    return child ? (PadGPIODynamic *)child : NULL;
}

static uint64_t pad_gpio_slice_mask(uint32_t bank_address, uint32_t bank_mask,
                                    hwaddr address, unsigned size)
{
    uint64_t local_mask = 0;
    unsigned i;
    for (i = 0; i < size; i++) {
        hwaddr cur = address + i;
        if (cur >= bank_address && cur < bank_address + 4) {
            uint8_t b = (bank_mask >> ((cur - bank_address) * 8)) & 0xffU;
            local_mask |= (uint64_t)b << (i * 8);
        }
    }
    return local_mask;
}

uint64_t msm5xxx_poc_gpio_pad_merge(MSM5xxxPOCMachineState *machine,
                                    hwaddr address, uint64_t value,
                                    unsigned size)
{
    PadGPIODynamic *s = pad_gpio_dynamic_if_present(OBJECT(machine));
    uint64_t now = 0;
    bool have_now = false;
    unsigned i;
    if (!s || !s->pin_count || !size || size > 8) {
        return value;
    }
    for (i = 0; i < s->pin_count; i++) {
        const PadGPIODynamicPin *pin = &s->pins[i];
        uint64_t local_mask = pad_gpio_slice_mask(
            pin->bank_address, pin->bank_mask, address, size);
        bool high;
        if (!local_mask) {
            continue;
        }
        if (pin->sync_fn) {
            if (!have_now) {
                now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
                have_now = true;
            }
            pin->sync_fn(pin->opaque, now);
        }
        high = pin->read_fn(pin->opaque);
        value = (value & ~local_mask) |
                (high == pin->active_high ? local_mask : 0);
    }
    return value;
}

static uint64_t pad_gpio_dynamic_read(void *opaque, hwaddr offset, unsigned size)
{
    PadGPIODynamicBank *bank = opaque;
    MSM5xxxPOCMachineState *m = bank->machine;
    uint8_t *backing = memory_region_get_ram_ptr(&m->msm);
    hwaddr address = bank->bank_address + offset;
    uint64_t value;

    if (!size || size > 4 || offset > 4 - size) {
        return 0;
    }
    value = msm5xxx_poc_backing_read(backing, address - MSM5XXX_POC_MSM_BASE,
                                     size);
    if (m->board_status_input_enabled && !m->board_status_input_descriptor &&
        m->board_status_input_address >= address &&
        m->board_status_input_address < address + size) {
        unsigned shift = (m->board_status_input_address - address) * 8;
        uint8_t cur = (uint8_t)(value >> shift);
        uint8_t bsi = (cur & ~m->board_status_input_mask) |
                      (m->board_status_input_backing & m->board_status_input_mask);
        value = (value & ~(UINT64_C(0xff) << shift)) | ((uint64_t)bsi << shift);
    }
    value = msm5xxx_poc_gpio_input_merge(m, address, value, size);
    return msm5xxx_poc_gpio_pad_merge(m, address, value, size);
}

static void pad_gpio_dynamic_write(void *opaque, hwaddr offset, uint64_t value,
                                   unsigned size)
{
    PadGPIODynamicBank *bank = opaque;
    MSM5xxxPOCMachineState *m = bank->machine;
    PadGPIODynamic *s = pad_gpio_dynamic_if_present(OBJECT(m));
    uint8_t *backing = memory_region_get_ram_ptr(&m->msm);
    hwaddr address = bank->bank_address + offset;
    uint64_t readonly_mask = 0;
    uint64_t current;
    unsigned i;

    if (!size || size > 4 || offset > 4 - size) {
        return;
    }
    if (s) {
        for (i = 0; i < s->pin_count; i++) {
            readonly_mask |= pad_gpio_slice_mask(
                s->pins[i].bank_address, s->pins[i].bank_mask, address, size);
        }
    }
    if (m->gpio_ready_bit21) {
        readonly_mask |= pad_gpio_slice_mask(
            MSM5XXX_POC_MSM_BASE + 0x720, UINT32_C(1) << 21, address, size);
    }
    if (m->experimental_contract_gpio_bit9_low) {
        readonly_mask |= pad_gpio_slice_mask(
            MSM5XXX_POC_MSM_BASE + 0x720, UINT32_C(1) << 9, address, size);
    }
    current = msm5xxx_poc_backing_read(backing, address - MSM5XXX_POC_MSM_BASE,
                                       size);
    msm5xxx_poc_backing_write(backing, address - MSM5XXX_POC_MSM_BASE,
                              (current & readonly_mask) | (value & ~readonly_mask),
                              size);
    if (m->board_status_input_enabled && !m->board_status_input_descriptor &&
        m->board_status_input_address >= address &&
        m->board_status_input_address < address + size) {
        unsigned shift = (m->board_status_input_address - address) * 8;
        uint8_t byte_val = (value >> shift) & 0xffU;
        m->board_status_input_backing =
            (byte_val & ~m->board_status_input_mask) |
            (m->board_status_input_backing & m->board_status_input_mask);
    }
}

static const MemoryRegionOps pad_gpio_dynamic_ops = {
    .read = pad_gpio_dynamic_read,
    .write = pad_gpio_dynamic_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
};

void msm5xxx_poc_gpio_pad_attach_pin(MSM5xxxPOCMachineState *machine,
                                     uint32_t address, uint32_t mask,
                                     bool active_high,
                                     MSM5xxxPadPinSyncFn sync_fn,
                                     MSM5xxxPadPinReadFn read_fn,
                                     void *opaque, Error **errp)
{
    PadGPIODynamic *s = pad_gpio_dynamic_state(OBJECT(machine));
    uint32_t bank_address = address & ~UINT32_C(3);
    unsigned shift = (address - bank_address) * 8U;
    uint32_t bank_mask;
    unsigned i;

    if (s->realized) {
        error_setg(errp, "GPIO pad pin attachment is immutable after init");
        return;
    }
    if (address < MSM5XXX_POC_MSM_BASE + 0x660 ||
        address > MSM5XXX_POC_MSM_BASE + 0x77f ||
        !mask || ((uint64_t)mask << shift) > UINT32_MAX || !read_fn) {
        error_setg(errp, "invalid GPIO pad pin address or mask");
        return;
    }
    bank_mask = mask << shift;
    if (s->pin_count >= PAD_GPIO_MAX_PINS) {
        error_setg(errp, "too many dynamic GPIO pad pins");
        return;
    }
    for (i = 0; i < s->pin_count; i++) {
        if (s->pins[i].bank_address == bank_address &&
            (s->pins[i].bank_mask & bank_mask)) {
            error_setg(errp, "duplicate GPIO pad pin claim on same bit");
            return;
        }
    }
    s->pins[s->pin_count++] = (PadGPIODynamicPin){
        .bank_address = bank_address,
        .bank_mask = bank_mask,
        .active_high = active_high,
        .sync_fn = sync_fn,
        .read_fn = read_fn,
        .opaque = opaque,
    };
    for (i = 0; i < s->bank_count; i++) {
        if (s->banks[i].bank_address == bank_address) {
            return;
        }
    }
    if (s->bank_count >= PAD_GPIO_MAX_BANKS) {
        error_setg(errp, "too many dynamic GPIO pad banks");
        return;
    }
    s->banks[s->bank_count++] = (PadGPIODynamicBank){
        .machine = machine,
        .bank_address = bank_address,
    };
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

static bool pad_gpio_dynamic_bank_map(PadGPIODynamic *d,
                                      MSM5xxxPOCMachineState *machine,
                                      PadGPIODynamicBank *bank)
{
    MemoryRegionSection section = memory_region_find(
        get_system_memory(), bank->bank_address, 4);
    bool free_msm = section.mr == &machine->msm &&
                    section.offset_within_region ==
                        bank->bank_address - MSM5XXX_POC_MSM_BASE &&
                    int128_eq(section.size, int128_make64(4));
    bool shared_bsi = false;
    unsigned priority = 2;

    if (!free_msm && machine->board_status_input_enabled &&
        !machine->board_status_input_descriptor &&
        machine->board_status_input_address >= bank->bank_address &&
        machine->board_status_input_address < bank->bank_address + 4) {
        unsigned bsi_shift =
            (machine->board_status_input_address - bank->bank_address) * 8U;
        uint32_t bsi_mask =
            (uint32_t)machine->board_status_input_mask << bsi_shift;
        uint32_t bank_pins_mask = 0;
        unsigned i;
        for (i = 0; i < d->pin_count; i++) {
            if (d->pins[i].bank_address == bank->bank_address) {
                bank_pins_mask |= d->pins[i].bank_mask;
            }
        }
        shared_bsi = !(bank_pins_mask & bsi_mask) &&
                     section.mr == &machine->board_status_input;
        priority = 3;
    }
    if (section.mr) {
        memory_region_unref(section.mr);
    }
    if (!free_msm && !shared_bsi) {
        return false;
    }
    memory_region_init_io(&bank->region, OBJECT(d), &pad_gpio_dynamic_ops, bank,
                          "msm5xxx-poc.gpio-pad-dynamic", 4);
    memory_region_add_subregion_overlap(get_system_memory(),
                                        bank->bank_address, &bank->region,
                                        priority);
    bank->mapped = true;
    return true;
}

static void pad_gpio_init(MSM5xxxPOCMachineState *machine)
{
    PadGPIO *s = pad_gpio_state(OBJECT(machine));
    PadGPIODynamic *d = pad_gpio_dynamic_if_present(OBJECT(machine));
    unsigned i;
    s->realized = true;
    if (d) {
        d->realized = true;
        for (i = 0; i < d->bank_count; i++) {
            if (!pad_gpio_dynamic_bank_map(d, machine, &d->banks[i])) {
                warn_report("dynamic GPIO pad bank 0x%x overlaps an existing owner",
                            d->banks[i].bank_address);
            }
        }
    }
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
