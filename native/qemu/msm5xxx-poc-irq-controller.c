#include "msm5xxx-poc-internal.h"

/* One on-chip controller belongs to the machine's single CPU. */
static struct {
    MSM5xxxPOCMachineState *machine;
    MemoryRegion registers, timer_register;
    QEMUTimer *tick;
    uint32_t base, timer_address;
    unsigned banks;
    uint8_t registers_data[0x50];
    uint16_t pending[3], levels[3];
    unsigned ma3_bank;
    uint16_t ma3_mask;
    uint8_t timer_control;
    int64_t epoch, next_tick;
} chip_irq;

static char *chip_irq_get_layout(Object *obj, Error **errp)
{
    if (!chip_irq.base) {
        return g_strdup("");
    }
    return g_strdup_printf("%x:%u", chip_irq.base, chip_irq.banks);
}

static void chip_irq_set_layout(Object *obj, const char *value, Error **errp)
{
    uint32_t base;
    unsigned banks;
    char tail;

    if (MSM5XXX_POC_MACHINE(obj)->cpu) {
        error_setg(errp, "chip-irq-controller must be set before realization");
        return;
    }
    if (!value || sscanf(value, "%x:%u%c", &base, &banks, &tail) != 2 ||
        !((base == 0x03000620 && banks == 2) ||
          (base == 0x03000fb0 && banks == 2) ||
          (base == 0x03000c80 && (banks == 2 || banks == 3)))) {
        error_setg(errp, "invalid chip-irq-controller layout");
        return;
    }
    chip_irq.base = base;
    chip_irq.banks = banks;
    chip_irq.timer_address = base == 0x03000c80 ? 0x030007a0 : 0x030006e0;
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    s->rex_irq_enabled = true;
    s->rex_irq_c80 = base != 0x03000620;
    s->rex_irq_status_address = base;
    s->rex_irq_enable_address = base + (base == 0x03000620 ? 8 : 0x14);
    s->rex_irq_arm_address = chip_irq.timer_address;
    s->rex_irq_bank_count = banks;
    s->rex_irq_mask = 0x0200;
    s->rex_irq_controller_size = banks == 3 ? 0x4e : 0x3a;
}

static void chip_irq_update(void)
{
    MSM5xxxPOCMachineState *s = chip_irq.machine;
    bool irq = msm5xxx_irq_level(chip_irq.base, chip_irq.banks,
                                 chip_irq.registers_data, chip_irq.pending, false);
    bool fiq = msm5xxx_irq_level(chip_irq.base, chip_irq.banks,
                                 chip_irq.registers_data, chip_irq.pending, true);

    irq |= s->ma5_irq_configured && s->ma5_irq_qualified &&
           s->rex_irq_route_active && s->ma5_irq_level;
    s->rex_irq_level = irq;
    qemu_set_irq(s->cpu_fiq, fiq);
    qemu_set_irq(s->cpu_irq, s->irq_level || irq || s->a80_irq_level ||
                             s->boot_events_irq_level);
}

bool msm5xxx_poc_chip_irq_configured(void)
{
    return chip_irq.base != 0;
}

bool msm5xxx_poc_chip_irq_active(void)
{
    return chip_irq.machine != NULL;
}

/* Bridge existing peripheral sources until their GPIO/IRQ blocks are migrated. */
void msm5xxx_poc_chip_irq_merge_legacy(void)
{
    MSM5xxxPOCMachineState *s = chip_irq.machine;
    if (!s) {
        return;
    }
    for (unsigned bank = 0; bank < chip_irq.banks; bank++) {
        chip_irq.pending[bank] |= s->rex_irq_pending[bank];
        s->rex_irq_pending[bank] = chip_irq.pending[bank];
    }
    chip_irq_update();
}

/* Level sources reassert after acknowledgement while their input stays high. */
void msm5xxx_poc_chip_irq_set_level(unsigned bank, uint16_t mask, bool level)
{
    if (!chip_irq.machine || bank >= chip_irq.banks) {
        return;
    }
    if (level) {
        chip_irq.levels[bank] |= mask;
        chip_irq.pending[bank] |= mask;
    } else {
        chip_irq.levels[bank] &= ~mask;
    }
    chip_irq.machine->rex_irq_pending[bank] = chip_irq.pending[bank];
    chip_irq_update();
}

/* The MA-3 interrupt output wired straight to one controller input. */
void msm5xxx_poc_chip_irq_ma3_level(bool level)
{
    if (chip_irq.ma3_mask) {
        msm5xxx_poc_chip_irq_set_level(chip_irq.ma3_bank, chip_irq.ma3_mask, level);
    }
}

static char *chip_irq_get_ma3_line(Object *obj, Error **errp)
{
    if (!chip_irq.ma3_mask) {
        return g_strdup("");
    }
    return g_strdup_printf("%u:%x", chip_irq.ma3_bank, chip_irq.ma3_mask);
}

static void chip_irq_set_ma3_line(Object *obj, const char *value, Error **errp)
{
    unsigned bank, mask;
    char tail;

    if (MSM5XXX_POC_MACHINE(obj)->cpu || !value ||
        sscanf(value, "%u:%x%c", &bank, &mask, &tail) != 2 || bank > 1 ||
        !mask || mask > 0x8000 || (mask & (mask - 1))) {
        error_setg(errp, "ma3-irq-line requires BANK:MASK before realization");
        return;
    }
    chip_irq.ma3_bank = bank;
    chip_irq.ma3_mask = mask;
}

static void chip_irq_tick(void *opaque)
{
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);

    chip_irq.pending[0] |= 0x0200;
    chip_irq.machine->rex_irq_pending[0] = chip_irq.pending[0];
    chip_irq_update();
    chip_irq.next_tick += ((now - chip_irq.next_tick) / 5000000 + 1) * 5000000;
    timer_mod(chip_irq.tick, chip_irq.next_tick);
}

static uint64_t chip_irq_read(void *opaque, hwaddr offset, unsigned size)
{
    static const unsigned status[] = {0, 4, 0x30};
    uint64_t value = 0;
    MSM5xxxPOCMachineState *s = chip_irq.machine;

    if (s->ma3_gpio_irq_configured) {
        return msm5xxx_poc_ma3_gpio_irq_read(s, offset, size);
    }
    if (s->ma5_irq_configured) {
        return msm5xxx_poc_ma5_irq_read(s, offset, size);
    }
    for (unsigned i = 0; i < size; i++) {
        hwaddr byte = offset + i;
        uint8_t part = chip_irq.registers_data[byte];
        if (s->gpio_input_edge_irq_enabled && byte >= 8 && byte < 10) {
            part = s->rex_irq_backing[byte];
        }
        for (unsigned bank = 0; bank < chip_irq.banks; bank++) {
            if (byte >= status[bank] && byte < status[bank] + 2) {
                part = chip_irq.pending[bank] >> (8 * (byte - status[bank]));
                break;
            }
        }
        value |= (uint64_t)part << (8 * i);
    }
    return value;
}

static void chip_irq_write(void *opaque, hwaddr offset, uint64_t value,
                           unsigned size)
{
    MSM5xxxPOCMachineState *s = chip_irq.machine;
    if (s->ma3_gpio_irq_configured) {
        msm5xxx_poc_ma3_gpio_irq_write(s, offset, value, size);
    } else if (s->ma5_irq_configured) {
        msm5xxx_poc_ma5_irq_write(s, offset, value, size);
    }
    for (unsigned i = 0; i < size; i++) {
        unsigned byte = offset + i;
        uint8_t part = value >> (8 * i);
        if (!msm5xxx_irq_ack_byte(chip_irq.pending, chip_irq.banks, byte, part)) {
            if (s->gpio_input_edge_irq_enabled && byte >= 8 && byte < 10) {
                chip_irq.registers_data[byte] = s->rex_irq_backing[byte] & ~part;
            } else {
                chip_irq.registers_data[byte] = part;
            }
        }
    }
    for (unsigned bank = 0; bank < chip_irq.banks; bank++) {
        chip_irq.pending[bank] |= chip_irq.levels[bank];
        chip_irq.machine->rex_irq_pending[bank] = chip_irq.pending[bank];
    }
    memcpy(chip_irq.machine->rex_irq_backing, chip_irq.registers_data,
           MIN(sizeof(chip_irq.machine->rex_irq_backing), sizeof(chip_irq.registers_data)));
    chip_irq_update();
}

static const MemoryRegionOps chip_irq_ops = {
    .read = chip_irq_read,
    .write = chip_irq_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
    .impl.min_access_size = 1,
    .impl.max_access_size = 4,
};

static uint64_t chip_irq_timer_read(void *opaque, hwaddr offset, unsigned size)
{
    if (chip_irq.timer_address == 0x030006e0 && offset == 0) {
        uint64_t elapsed = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) - chip_irq.epoch;
        uint64_t count = elapsed / NANOSECONDS_PER_SECOND * 19220 +
            elapsed % NANOSECONDS_PER_SECOND * 19220 / NANOSECONDS_PER_SECOND;
        /* shortcut: 19220 Hz follows firmware conversion; upgrade when measured. */
        return count & UINT8_MAX;
    }
    return msm5xxx_poc_backing_read(memory_region_get_ram_ptr(&chip_irq.machine->msm),
                                    chip_irq.timer_address - 0x03000000 + offset,
                                    size);
}

static void chip_irq_timer_write(void *opaque, hwaddr offset, uint64_t value,
                                 unsigned size)
{
    uint8_t *msm = memory_region_get_ram_ptr(&chip_irq.machine->msm);

    msm5xxx_poc_backing_write(msm, chip_irq.timer_address - 0x03000000 + offset,
                              value, size);
    if (offset == 0) {
        chip_irq.timer_control = value;
        /* shortcut: firmware programs 2 for 5 ms; extend for other proven modes. */
        if (chip_irq.timer_control == 2) {
            chip_irq.epoch = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
            chip_irq.next_tick = chip_irq.epoch + 5000000;
            timer_mod(chip_irq.tick, chip_irq.next_tick);
        } else {
            timer_del(chip_irq.tick);
        }
    }
}

static const MemoryRegionOps chip_irq_timer_ops = {
    .read = chip_irq_timer_read,
    .write = chip_irq_timer_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
    .impl.min_access_size = 1,
    .impl.max_access_size = 4,
};

static void chip_irq_class_init(ObjectClass *oc)
{
    object_class_property_add_str(oc, "chip-irq-controller", chip_irq_get_layout,
                                  chip_irq_set_layout);
    object_class_property_add_str(oc, "ma3-irq-line", chip_irq_get_ma3_line,
                                  chip_irq_set_ma3_line);
}

static void chip_irq_init(MSM5xxxPOCMachineState *s)
{
    if (!chip_irq.base) {
        return;
    }
    chip_irq.machine = s;
    if (s->rex_irq_timer) {
        timer_del(s->rex_irq_timer);
    }
    s->rex_irq_armed = false;
    s->rex_irq_route_active = true;
    chip_irq.tick = timer_new_ns(QEMU_CLOCK_VIRTUAL, chip_irq_tick, NULL);
    memory_region_init_io(&chip_irq.registers, OBJECT(s), &chip_irq_ops, NULL,
                          "msm5xxx-poc.chip-irq-controller",
                          s->rex_irq_controller_size);
    memory_region_add_subregion_overlap(get_system_memory(), chip_irq.base,
                                        &chip_irq.registers, 2);
    memory_region_init_io(&chip_irq.timer_register, OBJECT(s), &chip_irq_timer_ops,
                          NULL, "msm5xxx-poc.chip-irq-timer", 4);
    memory_region_add_subregion_overlap(get_system_memory(), chip_irq.timer_address,
                                        &chip_irq.timer_register, 2);
}

static void chip_irq_reset(MSM5xxxPOCMachineState *s)
{
    if (!chip_irq.machine) {
        return;
    }
    timer_del(chip_irq.tick);
    memset(chip_irq.registers_data, 0, sizeof(chip_irq.registers_data));
    memset(chip_irq.pending, 0, sizeof(chip_irq.pending));
    memset(chip_irq.levels, 0, sizeof(chip_irq.levels));
    chip_irq.timer_control = 0;
    s->rex_irq_route_active = true;
    chip_irq.epoch = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    chip_irq_update();
}

static void chip_irq_finalize(MSM5xxxPOCMachineState *s)
{
    if (chip_irq.tick) {
        timer_free(chip_irq.tick);
    }
    memset(&chip_irq, 0, sizeof(chip_irq));
}

static MSM5xxxPOCBlock chip_irq_block = {
    .name = "irq-controller",
    .class_init = chip_irq_class_init,
    .init = chip_irq_init,
    .reset = chip_irq_reset,
    .finalize = chip_irq_finalize,
};
MSM5XXX_POC_BLOCK(chip_irq_block)
