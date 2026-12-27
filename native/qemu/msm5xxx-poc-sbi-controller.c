#include "msm5xxx-poc-internal.h"

typedef struct {
    Object parent_obj;
    MemoryRegion region;
    QEMUTimer *timer;
    MSM5xxxPOCMachineState *machine;
    bool enabled, started, queued, busy, read_full;
    uint16_t control, clock, bypass, queued_word, read_word, adc_select;
} EarlySBI;

static void early_sbi_start(EarlySBI *s)
{
    if (!s->started || !(s->clock & 0x40) || !(s->control & 0x800) ||
        s->busy || !s->queued) {
        return;
    }
    s->busy = true;
    /* shortcut: serial clock timing is unknown; replace when measured. */
    timer_mod(s->timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 10000);
}

static void early_sbi_complete(void *opaque)
{
    EarlySBI *s = opaque;
    unsigned reg = s->queued_word >> 8;

    s->busy = false;
    s->queued = false;
    /* shortcut: only the PMIC converter answers: slave 2A, input select in
     * register 0A, result in 0B. Other slaves and registers never set
     * receive-full; add them when a consumer proves their values. */
    if ((s->control & 0x3f) != 0x2a) {
        return;
    }
    if (reg == 0x0a) {
        s->adc_select = s->queued_word;
    } else if (reg == 0x8b && s->adc_select &&
               s->machine->pmic.adc_value <= UINT8_MAX) {
        s->read_word = msm5xxx_pmic_adc(&s->machine->pmic, MSM5XXX_PMIC_SBI,
                                        s->adc_select);
        s->read_full = true;
    }
}

static uint64_t early_sbi_read(void *opaque, hwaddr offset, unsigned size)
{
    EarlySBI *s = opaque;
    uint16_t value;

    switch (offset & ~1U) {
    case 0:
        value = ((s->control & 0xff) << 8) | ((s->control & 0x600) >> 3) |
                ((s->control & 0x800) >> 6) | (s->queued ? 1 : 0) |
                (s->read_full ? 2 : 0) | (s->busy ? 4 : 0);
        break;
    case 4:
        value = s->control;
        break;
    case 8:
        /* shortcut: bypass pins follow the local latch; add attached pin
         * wiring when a board uses bypass transfers. */
        value = ((s->bypass & 7) << 1) | ((s->bypass & 4) << 2) |
                (s->bypass & 1);
        break;
    case 12:
        s->read_full = false;
        value = s->read_word;
        break;
    case 16:
        value = s->started;
        break;
    default:
        return 0;
    }
    return (value >> ((offset & 1) * 8)) & (size == 1 ? 0xff : 0xffff);
}

static uint16_t early_sbi_merge(uint16_t old, hwaddr offset, uint64_t value,
                                unsigned size)
{
    if (size == 2) {
        return value;
    }
    if (offset & 1) {
        return (old & 0x00ff) | ((value & 0xff) << 8);
    }
    return (old & 0xff00) | (value & 0xff);
}

static void early_sbi_write(void *opaque, hwaddr offset, uint64_t value,
                            unsigned size)
{
    EarlySBI *s = opaque;
    switch (offset) {
    /* shortcut: micro-reset and I3Q effects need silicon evidence. */
    case 0:
    case 1:
        s->clock = early_sbi_merge(s->clock, offset, value, size);
        early_sbi_start(s);
        break;
    case 4:
    case 5:
        s->control = early_sbi_merge(s->control, offset, value, size) & 0x0fff;
        early_sbi_start(s);
        break;
    case 8:
    case 9:
        s->bypass = early_sbi_merge(s->bypass, offset, value, size) & 7;
        break;
    case 12:
        /* shortcut: one write slot; expand when FIFO depth is established.
         * Byte writes enqueue a zero-extended word until byte-lane evidence exists. */
        if (!s->queued) {
            s->queued_word = value;
            s->queued = true;
            early_sbi_start(s);
        } else {
            qemu_log_mask(LOG_GUEST_ERROR, "early SBI write buffer full\n");
        }
        break;
    case 16:
        s->started = value & 1;
        early_sbi_start(s);
        break;
    }
}

static const MemoryRegionOps early_sbi_ops = {
    .read = early_sbi_read,
    .write = early_sbi_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2 },
    .impl = { .min_access_size = 1, .max_access_size = 2 },
};

static void early_sbi_finalize(Object *obj)
{
    EarlySBI *s = (EarlySBI *)obj;
    if (s->timer) {
        timer_free(s->timer);
    }
}

static const TypeInfo early_sbi_type = {
    .name = "msm5xxx-early-sbi-state",
    .parent = TYPE_OBJECT,
    .instance_size = sizeof(EarlySBI),
    .instance_finalize = early_sbi_finalize,
};

static void early_sbi_register_type(void)
{
    type_register_static(&early_sbi_type);
}
type_init(early_sbi_register_type)

static EarlySBI *early_sbi_state(Object *machine)
{
    Object *child = object_resolve_path_component(machine, "early-sbi-state");
    if (!child) {
        child = object_new("msm5xxx-early-sbi-state");
        object_property_add_child(machine, "early-sbi-state", child);
        object_unref(child);
    }
    return (EarlySBI *)child;
}

static bool early_sbi_get(Object *obj, Error **errp)
{
    return early_sbi_state(obj)->enabled;
}

static void early_sbi_set(Object *obj, bool value, Error **errp)
{
    early_sbi_state(obj)->enabled = value;
}

static void early_sbi_class_init(ObjectClass *oc)
{
    object_class_property_add_bool(oc, "early-sbi-controller",
                                   early_sbi_get, early_sbi_set);
}

static void early_sbi_init(MSM5xxxPOCMachineState *machine)
{
    EarlySBI *s = early_sbi_state(OBJECT(machine));
    if (!s->enabled) {
        return;
    }
    s->machine = machine;
    s->timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, early_sbi_complete, s);
    memory_region_init_io(&s->region, OBJECT(s), &early_sbi_ops, s,
                          "msm5xxx-poc.early-sbi-controller", 0x14);
    memory_region_add_subregion_overlap(get_system_memory(), 0x03000780,
                                        &s->region, 2);
}

static void early_sbi_reset(MSM5xxxPOCMachineState *machine)
{
    EarlySBI *s = early_sbi_state(OBJECT(machine));
    if (!s->enabled) {
        return;
    }
    timer_del(s->timer);
    /* shortcut: reset values and IRQ signalling are unverified; update
     * when reset and interrupt evidence is available. */
    s->started = s->queued = s->busy = s->read_full = false;
    s->control = s->clock = s->bypass = 0;
    s->queued_word = s->read_word = s->adc_select = 0;
}

static MSM5xxxPOCBlock early_sbi_block = {
    .name = "early-sbi-controller",
    .class_init = early_sbi_class_init,
    .init = early_sbi_init,
    .reset = early_sbi_reset,
};
MSM5XXX_POC_BLOCK(early_sbi_block)
