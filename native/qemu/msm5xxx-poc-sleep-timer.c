#include "msm5xxx-poc-internal.h"

/* The machine has one CPU and one instance of this on-chip block. */
static struct {
    bool pause_enabled, counter_enabled;
    MemoryRegion pause_region, counter_region;
    QEMUTimer *resume_timer;
    CPUState *cpu;
    int64_t counter_epoch;
    uint32_t reset_cause;
    uint32_t external_hz;
} sleep_timer;

static bool get_pause(Object *obj, Error **errp)
{
    return sleep_timer.pause_enabled;
}

static void set_pause(Object *obj, bool value, Error **errp)
{
    if (MSM5XXX_POC_MACHINE(obj)->cpu) {
        error_setg(errp, "chip-pause-timer must be set before realization");
        return;
    }
    sleep_timer.pause_enabled = value;
}

static bool get_counter(Object *obj, Error **errp)
{
    return sleep_timer.counter_enabled;
}

static void set_counter(Object *obj, bool value, Error **errp)
{
    if (MSM5XXX_POC_MACHINE(obj)->cpu) {
        error_setg(errp, "chip-sleep-counter must be set before realization");
        return;
    }
    sleep_timer.counter_enabled = value;
}

static char *sleep_timer_get_clock(Object *obj, Error **errp)
{
    return g_strdup_printf("%u", sleep_timer.external_hz);
}

static void sleep_timer_set_clock(Object *obj, const char *value, Error **errp)
{
    const char *end;
    uint64_t hz;

    if (MSM5XXX_POC_MACHINE(obj)->cpu) {
        error_setg(errp, "chip-pause-clock-hz must be set before realization");
        return;
    }
    if (!value || !g_ascii_isdigit(*value) ||
        qemu_strtou64(value, &end, 10, &hz) < 0 || *end ||
        !hz || hz > UINT32_MAX) {
        error_setg(errp, "chip-pause-clock-hz requires a nonzero frequency in Hz");
        return;
    }
    sleep_timer.external_hz = hz;
}

static uint64_t pause_read(void *opaque, hwaddr offset, unsigned size)
{
    /* shortcut: reset cause encoding is unknown; upgrade when it is established. */
    return sleep_timer.reset_cause >> (8 * offset);
}

static void resume_cpu(void *opaque)
{
    CPUState *cpu = sleep_timer.cpu;

    qatomic_set(&cpu->clock_stopped, false);
    cpu->halted = 0;
    qemu_cpu_kick(cpu);
}

static void pause_write(void *opaque, hwaddr offset, uint64_t value,
                        unsigned size)
{
    /* shortcut: upper count bits are ignored; upgrade when their meaning is known. */
    uint64_t count = value & 0x3ff;
    int64_t delay;

    if (offset || (size != 2 && size != 4) || !count) {
        return;
    }
    delay = (count * 64 * NANOSECONDS_PER_SECOND + sleep_timer.external_hz / 2) /
            sleep_timer.external_hz;
    if (icount_try_pause_ns(sleep_timer.cpu, delay)) {
        return;
    }
    timer_mod(sleep_timer.resume_timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + delay);
    qatomic_set(&sleep_timer.cpu->clock_stopped, true);
    sleep_timer.cpu->halted = 1;
    cpu_exit(sleep_timer.cpu);
}

static const MemoryRegionOps pause_ops = {
    .read = pause_read,
    .write = pause_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
    .impl.min_access_size = 1,
    .impl.max_access_size = 4,
};

static uint64_t counter_read(void *opaque, hwaddr offset, unsigned size)
{
    uint64_t elapsed = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) -
                       sleep_timer.counter_epoch;

    /* shortcut: 32768 Hz and reset zero are provisional; upgrade when measured. */
    return ((elapsed % (256ULL * NANOSECONDS_PER_SECOND)) * 32768 /
            NANOSECONDS_PER_SECOND) & 0xff;
}

static void counter_write(void *opaque, hwaddr offset, uint64_t value,
                          unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    /* The indexed encoder drives the output latch at the counter's
     * read address. The read side remains the free-running counter. */
    if (s->legacy_cdma && s->tx_fifo_enabled) {
        uint8_t *msm = memory_region_get_ram_ptr(&s->msm);
        msm[0x740] = value;
    }
    if (s->watchdog_timer && s->watchdog_register == 0x03000740) {
        msm5xxx_poc_watchdog_ops.write(s, offset, value, size);
    }
}

static const MemoryRegionOps counter_ops = {
    .read = counter_read,
    .write = counter_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 1,
};

static void sleep_timer_class_init(ObjectClass *oc)
{
    object_class_property_add_bool(oc, "chip-pause-timer", get_pause, set_pause);
    object_class_property_add_bool(oc, "chip-sleep-counter", get_counter, set_counter);
    object_class_property_add_str(oc, "chip-pause-clock-hz", sleep_timer_get_clock, sleep_timer_set_clock);
}

static void sleep_timer_init(MSM5xxxPOCMachineState *s)
{
    Object *owner = OBJECT(s);

    sleep_timer.cpu = CPU(s->cpu);
    if (sleep_timer.pause_enabled) {
        if (!sleep_timer.external_hz) {
            error_report("chip-pause-timer requires a board clock");
            exit(EXIT_FAILURE);
        }
        if (icount_enabled() != ICOUNT_PRECISE) {
            error_report("chip-pause-timer requires fixed-shift icount");
            exit(EXIT_FAILURE);
        }
        sleep_timer.resume_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, resume_cpu, NULL);
        memory_region_init_io(&sleep_timer.pause_region, owner, &pause_ops, NULL,
                              "msm5xxx-poc.chip-pause-timer", 4);
        memory_region_add_subregion_overlap(get_system_memory(), 0x04800020,
                                            &sleep_timer.pause_region, 1);
    }
    if (sleep_timer.counter_enabled &&
        !(s->board_revision_enabled && s->board_revision_address == 0x03000740)) {
        /* Counter reads and watchdog service writes share this byte. */
        int priority = (s->watchdog_timer && s->watchdog_register == 0x03000740) ? 5 : 2;

        memory_region_init_io(&sleep_timer.counter_region, owner, &counter_ops, s,
                              "msm5xxx-poc.chip-sleep-counter", 1);
        memory_region_add_subregion_overlap(get_system_memory(), 0x03000740,
                                            &sleep_timer.counter_region, priority);
    }
}

static void sleep_timer_reset(MSM5xxxPOCMachineState *s)
{
    sleep_timer.counter_epoch = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    sleep_timer.reset_cause = 0;
    if (sleep_timer.resume_timer) {
        timer_del(sleep_timer.resume_timer);
        if (qatomic_read(&sleep_timer.cpu->clock_stopped)) {
            qatomic_set(&sleep_timer.cpu->clock_stopped, false);
            sleep_timer.cpu->halted = 0;
            qemu_cpu_kick(sleep_timer.cpu);
        }
    }
}

static void sleep_timer_finalize(MSM5xxxPOCMachineState *s)
{
    if (sleep_timer.resume_timer) {
        timer_free(sleep_timer.resume_timer);
        sleep_timer.resume_timer = NULL;
    }
    sleep_timer.cpu = NULL;
    sleep_timer.pause_enabled = false;
    sleep_timer.counter_enabled = false;
    sleep_timer.external_hz = 0;
}

static MSM5xxxPOCBlock sleep_timer_block = {
    .name = "sleep-timer",
    .class_init = sleep_timer_class_init,
    .init = sleep_timer_init,
    .reset = sleep_timer_reset,
    .finalize = sleep_timer_finalize,
};
MSM5XXX_POC_BLOCK(sleep_timer_block)
