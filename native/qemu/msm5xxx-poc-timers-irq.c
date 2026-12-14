#include "msm5xxx-poc-internal.h"

static void msm5xxx_poc_ready_reject(MSM5xxxPOCMachineState *s);
static bool msm5xxx_poc_ready_site_for_pc(MSM5xxxPOCMachineState *s,
                                           uint32_t pc, uint32_t *entry,
                                           uint32_t *set_offset,
                                           uint32_t *clear_offset);
static uint64_t msm5xxx_poc_ready_status_read(void *opaque, hwaddr offset,
                                              unsigned size);
static void msm5xxx_poc_ready_status_write(void *opaque, hwaddr offset,
                                           uint64_t value, unsigned size);
static uint64_t msm5xxx_poc_ready_pulse_read(void *opaque, hwaddr offset,
                                             unsigned size);
static void msm5xxx_poc_ready_pulse_write(void *opaque, hwaddr offset,
                                          uint64_t value, unsigned size);
static void msm5xxx_poc_watchdog_pulse(MSM5xxxPOCMachineState *s,
                                       uint8_t value);
static uint64_t msm5xxx_poc_watchdog_read(void *opaque, hwaddr offset,
                                          unsigned size);
static void msm5xxx_poc_watchdog_write(void *opaque, hwaddr offset,
                                       uint64_t value, unsigned size);
static uint64_t msm5xxx_poc_ready_control_read(void *opaque, hwaddr offset,
                                               unsigned size);
static void msm5xxx_poc_ready_control_write(void *opaque, hwaddr offset,
                                            uint64_t value, unsigned size);
static bool msm5xxx_poc_pause_timer_in_scope(MSM5xxxPOCMachineState *s);
static uint64_t msm5xxx_poc_pause_timer_read(void *opaque, hwaddr offset,
                                              unsigned size);
static void msm5xxx_poc_pause_timer_write(void *opaque, hwaddr offset,
                                           uint64_t value, unsigned size);
static bool msm5xxx_poc_rex_fast_read(void *opaque, uint32_t address,
                                     uint32_t *value);
static void msm5xxx_poc_rex_fast_probe_cpu(CPUState *cpu, run_on_cpu_data data);
static bool msm5xxx_poc_rex_static_gate(MSM5xxxPOCMachineState *s);
static bool msm5xxx_poc_rex_irq_handler_pc(MSM5xxxPOCMachineState *s);
static bool msm5xxx_poc_rex_irq_shadow_active(MSM5xxxPOCMachineState *s);
static uint64_t msm5xxx_poc_rex_irq_read(void *opaque, hwaddr offset,
                                         unsigned size);
static void msm5xxx_poc_rex_irq_write(void *opaque, hwaddr offset,
                                      uint64_t value, unsigned size);
static uint64_t msm5xxx_poc_rex_irq_arm_read(void *opaque, hwaddr offset,
                                              unsigned size);
static void msm5xxx_poc_rex_irq_arm_write(void *opaque, hwaddr offset,
                                           uint64_t value, unsigned size);
static uint64_t msm5xxx_poc_rex_copied_arm_read(void *opaque, hwaddr offset,
                                                unsigned size);
static void msm5xxx_poc_rex_copied_arm_write(void *opaque, hwaddr offset,
                                           uint64_t value, unsigned size);
static uint64_t msm5xxx_poc_combiner_position_read(void *opaque, hwaddr offset,
                                                 unsigned size);
static void msm5xxx_poc_combiner_position_write(void *opaque, hwaddr offset,
                                               uint64_t value, unsigned size);
static uint64_t msm5xxx_poc_legacy_combiner_read(void *opaque, hwaddr offset,
                                                  unsigned size);
static void msm5xxx_poc_legacy_combiner_write(void *opaque, hwaddr offset,
                                               uint64_t value, unsigned size);
/* split-source: 871de15dbf3bd947 */


static void msm5xxx_poc_ready_reject(MSM5xxxPOCMachineState *s)
{
    s->ready_poll_status = MSM5XXX_POC_READY_REJECTED;
    s->ready_poll_phase = 0;
}
/* split-source-end: 871de15dbf3bd947 */
/* split-source: 0dffa22b79cf2095 */


static bool msm5xxx_poc_ready_site_for_pc(MSM5xxxPOCMachineState *s,
                                           uint32_t pc, uint32_t *entry,
                                           uint32_t *set_offset,
                                           uint32_t *clear_offset)
{
    unsigned index;

    if (!s->ready_poll_site_count) {
        if (pc != s->ready_poll_entry + s->ready_status_pc_offset) {
            return false;
        }
        *entry = s->ready_poll_entry;
        *set_offset = s->ready_pulse_set_pc_offset;
        *clear_offset = s->ready_pulse_clear_pc_offset;
        return true;
    }
    for (index = 0; index < s->ready_poll_site_count; index++) {
        const MSM5xxxPOCReadyPollSite *site = &s->ready_poll_sites[index];

        if (pc == site->entry + site->read_offset) {
            *entry = site->entry;
            *set_offset = site->set_offset;
            *clear_offset = site->clear_offset;
            return true;
        }
    }
    return false;
}
/* split-source-end: 0dffa22b79cf2095 */
/* split-source: 246eaf76525ab2f8 */


static uint64_t msm5xxx_poc_ready_status_read(void *opaque, hwaddr offset,
                                              unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    CPUClass *cc = CPU_GET_CLASS(s->cpu);
    uint64_t now = icount_get_raw();
    uint32_t pc;
    uint32_t entry = 0;
    uint32_t set_offset = 0;
    uint32_t clear_offset = 0;
    bool primary_read;

    if (offset || size != 1) {
        return 0;
    }
    if (s->uart_console_register_file &&
        s->ready_status_address == s->uart_console_base + 8) {
        uint16_t status;
        msm5xxx_poc_uart_register_file_advance(s);
        msm5xxx_uart_read(&s->uart_registers, 8, &status);
        return status;
    }
    pc = cc->get_pc(CPU(s->cpu));
    primary_read = msm5xxx_poc_ready_site_for_pc(
        s, pc, &entry, &set_offset, &clear_offset
    );
    if (s->ready_poll_status == MSM5XXX_POC_READY_ACCEPTED) {
        if (primary_read) {
            s->ready_poll_reads++;
            s->ready_poll_responses++;
            /* Timeout lsrs#1 loops are encoded as read_offset 0 (the LDRB). */
            return s->ready_status_backing | s->ready_status_mask |
                   ((pc - entry) ? 0u : 1u);
        }
        if (s->ready_uart_rx_empty_enabled &&
            (!s->ready_poll_control_enabled ||
             pc == s->ready_poll_entry +
                   s->ready_uart_rx_empty_read_pc_offset)) {
            s->ready_poll_reads++;
            s->ready_poll_responses++;
            return MSM5XXX_POC_UART_SR_IDLE;
        }
        return s->ready_status_backing;
    }
    if (!primary_read) {
        return s->ready_status_backing;
    }
    s->ready_poll_reads++;
    if (s->ready_poll_status == MSM5XXX_POC_READY_OBSERVING) {
        s->ready_poll_status = MSM5XXX_POC_READY_CANDIDATE;
        s->ready_poll_active_entry = entry;
        s->ready_poll_active_set_offset = set_offset;
        s->ready_poll_active_clear_offset = clear_offset;
        s->ready_poll_phase = 1;
        s->ready_poll_first_icount = now;
    } else if (s->ready_poll_status == MSM5XXX_POC_READY_CANDIDATE) {
        unsigned expected_phase = s->ready_poll_control_enabled ? 4 : 3;

        if (entry != s->ready_poll_active_entry) {
            s->ready_poll_active_entry = entry;
            s->ready_poll_active_set_offset = set_offset;
            s->ready_poll_active_clear_offset = clear_offset;
            s->ready_poll_phase = 1;
            s->ready_poll_first_icount = now;
            return s->ready_status_backing;
        }
        if (s->ready_poll_phase != expected_phase) {
            s->ready_poll_phase = 1;
            return s->ready_status_backing;
        }
        s->ready_poll_phase = 1;
        if (now - s->ready_poll_first_icount >= MSM5XXX_POC_READY_POLL_DELAY) {
            s->ready_poll_status = MSM5XXX_POC_READY_ACCEPTED;
        }
    }
    if (s->ready_poll_status == MSM5XXX_POC_READY_ACCEPTED) {
        s->ready_poll_responses++;
        return s->ready_status_backing | s->ready_status_mask |
               ((pc - entry) ? 0u : 1u);
    }
    return s->ready_status_backing;
}
/* split-source-end: 246eaf76525ab2f8 */
/* split-source: 2a0f5651c88c5638 */


static void msm5xxx_poc_ready_status_write(void *opaque, hwaddr offset,
                                           uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (offset || size != 1) {
        msm5xxx_poc_ready_reject(s);
        return;
    }
    if (s->ready_status_mask == 8 &&
        (s->ready_status_address == 0x030007b4 ||
         s->ready_status_address == 0x03000f14)) {
        /* Observed UART layouts: write CSR and read SR are distinct aliases.
         * Keep the provisional ready protocol, but never turn baud selection
         * bits into receive-ready/error status at another caller PC. */
        s->ready_uart_csr = value;
        return;
    }
    s->ready_status_backing = value;
}
/* split-source-end: 2a0f5651c88c5638 */
/* split-source: 91f05d65c703c759 */


static uint64_t msm5xxx_poc_ready_pulse_read(void *opaque, hwaddr offset,
                                             unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (offset || size != 1) {
        msm5xxx_poc_ready_reject(s);
        return 0;
    }
    return s->ready_pulse_backing;
}
/* split-source-end: 91f05d65c703c759 */
/* split-source: 867915553c973b28 */


static void msm5xxx_poc_ready_pulse_write(void *opaque, hwaddr offset,
                                          uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    CPUClass *cc = CPU_GET_CLASS(s->cpu);
    uint32_t pc = cc->get_pc(CPU(s->cpu));

    if (offset || size != 1) {
        msm5xxx_poc_ready_reject(s);
        return;
    }
    if (s->ready_poll_status == MSM5XXX_POC_READY_CANDIDATE) {
        if (pc == s->ready_poll_active_entry +
                  s->ready_poll_active_set_offset) {
            if (value == 1) {
                s->ready_poll_phase = 2;
            } else {
                msm5xxx_poc_ready_reject(s);
            }
        } else if (pc == s->ready_poll_active_entry +
                         s->ready_poll_active_clear_offset) {
            if (value != 0) {
                msm5xxx_poc_ready_reject(s);
            } else if (s->ready_poll_phase == 2) {
                s->ready_poll_phase = 3;
                s->ready_poll_cycles++;
            } else {
                s->ready_poll_phase = 1;
            }
        }
    }
    s->ready_pulse_backing = value;
}
/* split-source-end: 867915553c973b28 */
/* split-source: aee11dcd725818b6 */


/* A detector-admitted high->low pulse starts/reloads this virtual watchdog.
 * QEMU_CLOCK_VIRTUAL advances with icount, independently of guest IRQ/FIQ.
 * No timer runs before the first complete pulse (or after a machine reset).
 */
bool msm5xxx_poc_watchdog_valid(MSM5xxxPOCMachineState *s)
{
    return s->memory_profile_enabled &&
        s->watchdog_register >= MSM5XXX_POC_MSM_BASE &&
        s->watchdog_register < MSM5XXX_POC_MSM_BASE + MSM5XXX_POC_MSM_SIZE &&
        s->watchdog_mask && s->watchdog_mask <= UINT8_MAX &&
        !(s->watchdog_mask & (s->watchdog_mask - 1)) &&
        s->watchdog_timeout_ms && s->watchdog_timeout_ms <= 3600000;
}
/* split-source-end: aee11dcd725818b6 */
/* split-source: b3c69b5ac32d0fc5 */


void msm5xxx_poc_watchdog_expire(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;
    if (s->watchdog_armed) {
        s->watchdog_armed = false;
        /* Use the normal full reset: flash block devices and EEPROM device
         * contents survive; msm5xxx_poc_reset resets only their controllers. */
        qemu_system_reset_request(SHUTDOWN_CAUSE_GUEST_RESET);
    }
}
/* split-source-end: b3c69b5ac32d0fc5 */
/* split-source: 32ac76d98b383cb1 */


void msm5xxx_poc_watchdog_reset(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;
    timer_del(s->watchdog_timer);
    s->watchdog_high = false;
    s->watchdog_armed = false;
    s->watchdog_backing = 0;
    s->watchdog_last_edge_ns = 0;
}
/* split-source-end: 32ac76d98b383cb1 */
/* split-source: 7aa7329414b155ad */


static void msm5xxx_poc_watchdog_pulse(MSM5xxxPOCMachineState *s,
                                       uint8_t value)
{
    bool high = (value & s->watchdog_mask) != 0;
    if (s->watchdog_high && !high) {
        s->watchdog_last_edge_ns = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
        s->watchdog_armed = true;
        timer_mod(s->watchdog_timer, s->watchdog_last_edge_ns +
                  (int64_t)s->watchdog_timeout_ms * 1000000);
    }
    s->watchdog_high = high;
    s->watchdog_backing = value;
}
/* split-source-end: 7aa7329414b155ad */
/* split-source: 79d315c39224818a */


static uint64_t msm5xxx_poc_watchdog_read(void *opaque, hwaddr offset,
                                          unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    if (s->ready_poll_enabled && !s->ready_poll_lcd_enabled &&
        s->ready_pulse_address == s->watchdog_register) {
        return msm5xxx_poc_ready_pulse_read(s, offset, size);
    }
    return s->watchdog_backing;
}
/* split-source-end: 79d315c39224818a */
/* split-source: ec8ad6a3ca32dfce */


static void msm5xxx_poc_watchdog_write(void *opaque, hwaddr offset,
                                       uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    if (offset || size != 1) {
        return;
    }
    msm5xxx_poc_watchdog_pulse(s, value);
    if (s->ready_poll_enabled && !s->ready_poll_lcd_enabled &&
        s->ready_pulse_address == s->watchdog_register) {
        msm5xxx_poc_ready_pulse_write(s, offset, value, size);
    }
}
/* split-source-end: ec8ad6a3ca32dfce */
/* split-source: e4144a942d8785d2 */


const MemoryRegionOps msm5xxx_poc_watchdog_ops = {
    .read = msm5xxx_poc_watchdog_read,
    .write = msm5xxx_poc_watchdog_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
    .impl.min_access_size = 1,
    .impl.max_access_size = 1,
};
/* split-source-end: e4144a942d8785d2 */
/* split-source: caf38f7e9077aafa */


const MemoryRegionOps msm5xxx_poc_ready_status_ops = {
    .read = msm5xxx_poc_ready_status_read,
    .write = msm5xxx_poc_ready_status_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 1,
};
/* split-source-end: caf38f7e9077aafa */
/* split-source: d83428314f71896e */


const MemoryRegionOps msm5xxx_poc_ready_pulse_ops = {
    .read = msm5xxx_poc_ready_pulse_read,
    .write = msm5xxx_poc_ready_pulse_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 1,
};
/* split-source-end: d83428314f71896e */
/* split-source: 7be16d52178c60cc */


static uint64_t msm5xxx_poc_ready_control_read(void *opaque, hwaddr offset,
                                               unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (offset || size != 1) {
        msm5xxx_poc_ready_reject(s);
        return 0;
    }
    return s->ready_control_backing;
}
/* split-source-end: 7be16d52178c60cc */
/* split-source: 0b2d042527445b1c */


static void msm5xxx_poc_ready_control_write(void *opaque, hwaddr offset,
                                            uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    CPUClass *cc = CPU_GET_CLASS(s->cpu);

    if (offset || size != 1) {
        msm5xxx_poc_ready_reject(s);
        return;
    }
    if (s->ready_poll_status == MSM5XXX_POC_READY_CANDIDATE &&
        cc->get_pc(CPU(s->cpu)) ==
            s->ready_poll_entry + s->ready_control_pc_offset) {
        if (value == s->ready_control_value && s->ready_poll_phase == 3) {
            s->ready_poll_phase = 4;
        } else {
            msm5xxx_poc_ready_reject(s);
        }
    }
    s->ready_control_backing = value;
}
/* split-source-end: 0b2d042527445b1c */
/* split-source: f95cf0968716fb1b */


const MemoryRegionOps msm5xxx_poc_ready_control_ops = {
    .read = msm5xxx_poc_ready_control_read,
    .write = msm5xxx_poc_ready_control_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 1,
};
/* split-source-end: f95cf0968716fb1b */
/* split-source: 8714f941cf4adff5 */


static bool msm5xxx_poc_pause_timer_in_scope(MSM5xxxPOCMachineState *s)
{
    CPUState *cpu = current_cpu;
    CPUClass *cc;
    uint32_t pc;

    if (!qemu_in_vcpu_thread() || cpu != CPU(s->cpu) || !cpu->running ||
        !cpu->neg.can_do_io) {
        return false;
    }
    cc = CPU_GET_CLASS(cpu);
    pc = cc->get_pc(cpu) & ~1U;

    return pc >= s->pause_timer_helper_start &&
           pc < s->pause_timer_helper_end;
}
/* split-source-end: 8714f941cf4adff5 */
/* split-source: 289df74e756dc62a */


static uint64_t msm5xxx_poc_pause_timer_read(void *opaque, hwaddr offset,
                                              unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (offset + size > MSM5XXX_POC_PAUSE_TIMER_SIZE) {
        return 0;
    }
    if (msm5xxx_poc_pause_timer_in_scope(s)) {
        s->pause_timer_rejected = true;
    }
    s->pause_timer_fallbacks++;
    return msm5xxx_poc_backing_read(s->pause_timer_backing, offset, size);
}
/* split-source-end: 289df74e756dc62a */
/* split-source: 1735b826479c9d6e */


static void msm5xxx_poc_pause_timer_write(void *opaque, hwaddr offset,
                                           uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint64_t ns;
    uint16_t count;

    if (offset + size > MSM5XXX_POC_PAUSE_TIMER_SIZE) {
        if (msm5xxx_poc_pause_timer_in_scope(s)) {
            s->pause_timer_rejected = true;
        }
        s->pause_timer_fallbacks++;
        return;
    }
    msm5xxx_poc_backing_write(s->pause_timer_backing, offset, value, size);
    if (!msm5xxx_poc_pause_timer_in_scope(s)) {
        s->pause_timer_fallbacks++;
        return;
    }
    if (s->pause_timer_rejected || offset || size != 2) {
        s->pause_timer_rejected = true;
        s->pause_timer_fallbacks++;
        return;
    }

    count = value & 0x03ff;
    if (!count) {
        s->pause_timer_writes++;
        return;
    }
    ns = ((uint64_t)count * NANOSECONDS_PER_SECOND +
          s->pause_timer_count_hz / 2) / s->pause_timer_count_hz;
    if (!icount_advance_ns(ns)) {
        s->pause_timer_rejected = true;
        s->pause_timer_fallbacks++;
        return;
    }
    s->pause_timer_writes++;
    s->pause_timer_added_ns += ns;
}
/* split-source-end: 1735b826479c9d6e */
/* split-source: e17f0f6659ea4b54 */


const MemoryRegionOps msm5xxx_poc_pause_timer_ops = {
    .read = msm5xxx_poc_pause_timer_read,
    .write = msm5xxx_poc_pause_timer_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
    .impl.min_access_size = 1,
    .impl.max_access_size = 4,
};
/* split-source-end: e17f0f6659ea4b54 */
/* split-source: e99ad60a824cec35 */

/* Reuse QEMU's all-timer icount warp. Never move a single device's clock. */
static bool msm5xxx_poc_rex_fast_read(void *opaque, uint32_t address,
                                     uint32_t *value)
{
    (void)opaque;

    if (address & 3) {
        return false;
    }
    MemoryRegionSection section = memory_region_find(get_system_memory(), address, 4);
    bool valid = section.mr && memory_region_is_ram(section.mr) &&
        !memory_region_is_rom(section.mr) &&
        int128_eq(section.size, int128_make64(4));
    if (valid) {
        memcpy(value, (uint8_t *)memory_region_get_ram_ptr(section.mr) +
               section.offset_within_region, 4);
        *value = le32_to_cpu(*value);
    }
    if (section.mr) {
        memory_region_unref(section.mr);
    }
    return valid;
}
/* split-source-end: e99ad60a824cec35 */
/* split-source: 1c220b025432c7f0 */


static void msm5xxx_poc_rex_fast_probe_cpu(CPUState *cpu, run_on_cpu_data data)
{
    MSM5xxxPOCMachineState *s = data.host_ptr;
    CPUARMState *env = &s->cpu->env;
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    int64_t delta;
    uint16_t instruction;

    if (s->rex_fast_parked) {
        /* Preserve a later guest WFI if an interrupt already resumed the CPU. */
        if (cpu->halted && env->regs[15] == s->rex_fast_pc) {
            cpu->halted = 0;
            qemu_cpu_kick(cpu);
        }
        s->rex_fast_parked = false;
        s->rex_fast_wakes++;
    } else if (!cpu->halted && !cpu->interrupt_request &&
               !s->irq_level && !s->rex_irq_level && !s->a80_irq_level &&
               !s->boot_events_irq_level &&
               env->regs[15] == s->rex_fast_pc &&
               (cpsr_read(env) & (CPSR_T | CPSR_I | CPSR_F)) == CPSR_T &&
               msm5xxx_rex_all_blocked(msm5xxx_poc_rex_fast_read, s,
                   s->rex_fast_current, s->rex_fast_head, s->rex_fast_idle,
                   s->rex_fast_layout)) {
        MemoryRegionSection section = memory_region_find(get_system_memory(),
                                                          s->rex_fast_pc, 2);
        bool code_valid = section.mr &&
            (memory_region_is_ram(section.mr) || memory_region_is_romd(section.mr)) &&
            int128_eq(section.size, int128_make64(2));
        if (code_valid) {
            memcpy(&instruction, (uint8_t *)memory_region_get_ram_ptr(section.mr) +
                   section.offset_within_region, 2);
        }
        if (section.mr) {
            memory_region_unref(section.mr);
        }
        delta = qemu_clock_deadline_ns_all(QEMU_CLOCK_VIRTUAL,
                                          QEMU_TIMER_ATTR_ALL);
        if (code_valid && le16_to_cpu(instruction) == 0xe7fe && delta > 0 &&
            delta <= INT64_MAX - now) {
            s->rex_fast_parked = true;
            s->rex_fast_parks++;
            cpu->halted = 1;
            timer_mod(s->rex_fast_probe, now + delta);
            cpu_exit(cpu);
            return;
        }
    }
    if (now <= INT64_MAX - 100000) {
        timer_mod(s->rex_fast_probe, now + 100000);
    }
}
/* split-source-end: 1c220b025432c7f0 */
/* split-source: 97cab04f77b3693f */


void msm5xxx_poc_rex_fast_probe(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;

    run_on_cpu(CPU(s->cpu), msm5xxx_poc_rex_fast_probe_cpu,
               RUN_ON_CPU_HOST_PTR(s));
}
/* split-source-end: 97cab04f77b3693f */
/* split-source: 3711e45daac9d560 */


static bool msm5xxx_poc_rex_static_gate(MSM5xxxPOCMachineState *s)
{
    uint32_t target;

    s->rex_irq_gate_attempts++;
    if (!msm5xxx_poc_arm_b_target(msm5xxx_poc_guest_u32(0x18), 0x18,
                                  &target)) {
        s->rex_irq_gate_status = MSM5XXX_POC_REX_GATE_VECTOR_WAIT;
        return false;
    }
    if (target != s->rex_irq_vector_target) {
        /* One ROM B veneer before the copied RAM vector.  Detection proves
         * the actual reset/copy instruction chain and rechecks loaded bytes;
         * this gate still waits for the live RAM branch and registered slots.
         * The separate copied LDR-pc class retains its original direct route.
         */
        if (s->rex_irq_copied || s->primary_nor_size < 4 || (target & 3) ||
            target > s->primary_nor_size - 4 ||
            !msm5xxx_poc_arm_b_target(msm5xxx_poc_guest_u32(target), target,
                                      &target) ||
            target != s->rex_irq_vector_target) {
            s->rex_irq_gate_status = MSM5XXX_POC_REX_GATE_VECTOR_WAIT;
            return false;
        }
    }
    if (s->rex_irq_copied) {
        uint8_t loaded[512], original[512];
        uint32_t veneer;

        /* This class has a copied B -> LDR pc veneer, not a direct B. */
        if (!msm5xxx_poc_arm_b_target(msm5xxx_poc_guest_u32(target),
                                      target, &veneer) ||
            veneer != target + 8 ||
            msm5xxx_poc_guest_u32(veneer) != 0xe51ff004 ||
            msm5xxx_poc_guest_u32(veneer + 4) != s->rex_irq_wrapper_address) {
            s->rex_irq_gate_status = MSM5XXX_POC_REX_GATE_WRAPPER_WAIT;
            return false;
        }
        cpu_physical_memory_read(target, loaded, 16);
        cpu_physical_memory_read(s->rex_irq_vector_rom, original, 16);
        if (memcmp(loaded, original, 16)) {
            s->rex_irq_gate_status = MSM5XXX_POC_REX_GATE_WRAPPER_WAIT;
            return false;
        }
        cpu_physical_memory_read(s->rex_irq_wrapper_address, loaded,
                                 s->rex_irq_wrapper_size);
        cpu_physical_memory_read(s->rex_irq_wrapper_rom, original,
                                 s->rex_irq_wrapper_size);
        if (memcmp(loaded, original, s->rex_irq_wrapper_size)) {
            s->rex_irq_gate_status = MSM5XXX_POC_REX_GATE_WRAPPER_WAIT;
            return false;
        }
    } else if (!msm5xxx_poc_arm_b_target(msm5xxx_poc_guest_u32(target), target,
                                         &target) ||
               target != s->rex_irq_wrapper_address) {
        s->rex_irq_gate_status = MSM5XXX_POC_REX_GATE_WRAPPER_WAIT;
        return false;
    }
    if (msm5xxx_poc_guest_u32(s->rex_irq_handler_slot) !=
        (s->rex_irq_handler_address | 1)) {
        s->rex_irq_gate_status = MSM5XXX_POC_REX_GATE_HANDLER_WAIT;
        return false;
    }
    if (msm5xxx_poc_guest_u32(s->rex_irq_callback_slot) !=
        (s->rex_irq_callback_address | 1)) {
        s->rex_irq_gate_status = MSM5XXX_POC_REX_GATE_CALLBACK_WAIT;
        return false;
    }
    if (s->rex_irq_sv130_overlay) {
        uint8_t loaded[0x27c], original[0x27c];
        cpu_physical_memory_read(0x03800068, loaded, sizeof(loaded));
        cpu_physical_memory_read(0x00de5d00, original, sizeof(original));
        if (memcmp(loaded, original, sizeof(loaded))) {
            s->rex_irq_gate_status = MSM5XXX_POC_REX_GATE_HANDLER_WAIT;
            return false;
        }
    }
    s->rex_irq_route_active = true;
    s->rex_irq_gate_status = MSM5XXX_POC_REX_GATE_ACCEPTED;
    return true;
}
/* split-source-end: 3711e45daac9d560 */
/* split-source: 0e79f83c019a8fe4 */


static bool msm5xxx_poc_rex_irq_handler_pc(MSM5xxxPOCMachineState *s)
{
    CPUState *cpu = current_cpu;
    CPUClass *cc;
    uint32_t pc;

    if (!s->rex_irq_handler_size || !qemu_in_vcpu_thread() ||
        cpu != CPU(s->cpu) || !cpu->running || !cpu->neg.can_do_io) {
        return false;
    }
    cc = CPU_GET_CLASS(cpu);
    pc = cc->get_pc(cpu) & ~1U;
    return pc >= s->rex_irq_handler_address &&
           pc < s->rex_irq_handler_address + s->rex_irq_handler_size;
}
/* split-source-end: 0e79f83c019a8fe4 */
/* split-source: b2887a27aa3dd589 */


static bool msm5xxx_poc_rex_irq_shadow_active(MSM5xxxPOCMachineState *s)
{
    /* W1C status/ACK semantics belong to the configured controller, not the
     * caller's PC or installed route; read-consume keeps its admission rules. */
    if (!s->rex_irq_read_consume || !s->rex_irq_c80 ||
        (s->legacy_cdma && msm5xxx_poc_legacy_gate(s))) {
        return true;
    }
    if (!s->rex_irq_route_active) {
        return false;
    }
    return msm5xxx_poc_rex_irq_handler_pc(s);
}
/* split-source-end: b2887a27aa3dd589 */
/* split-source: 8babd957b5f880aa */


void msm5xxx_poc_rex_irq_update(MSM5xxxPOCMachineState *s)
{
    hwaddr offset = s->rex_irq_enable_address - s->rex_irq_status_address;
    uint16_t enabled = msm5xxx_poc_backing_read(
        s->rex_irq_backing, offset, 2
    );
    bool level = (!s->rex_irq_c80 || s->rex_irq_route_active) &&
                 enabled & s->rex_irq_pending[0];

    unsigned family_enable;
    bool family = !s->rex_irq_read_consume &&
        msm5xxx_irq_layout(s->rex_irq_status_address, s->rex_irq_bank_count,
                           &family_enable) && family_enable == offset;

    if (family) {
        level = msm5xxx_irq_level(s->rex_irq_status_address,
            s->rex_irq_bank_count, s->rex_irq_backing, s->rex_irq_pending, false);
    }
    qemu_set_irq(s->cpu_fiq, family && msm5xxx_irq_level(
        s->rex_irq_status_address, s->rex_irq_bank_count,
        s->rex_irq_backing, s->rex_irq_pending, true));

    level |= s->ma5_irq_configured && s->ma5_irq_qualified &&
             s->rex_irq_route_active && s->ma5_irq_level;
    if (s->ma3_gpio_irq_configured && s->ma3_gpio_irq_qualified &&
        s->rex_irq_route_active) {
        uint16_t second_enabled = msm5xxx_poc_backing_read(
            s->rex_irq_backing, offset + 4, 2
        );
        level |= (second_enabled & s->rex_irq_pending[1]) != 0;
    }
    if (level && !s->rex_irq_level) {
        s->rex_irq_assertions++;
    }
    s->rex_irq_level = level;
    qemu_set_irq(s->cpu_irq, s->irq_level || s->rex_irq_level || s->a80_irq_level || s->boot_events_irq_level);
}
/* split-source-end: 8babd957b5f880aa */
/* split-source: 7271056919559b06 */


void msm5xxx_poc_rex_irq_schedule(MSM5xxxPOCMachineState *s)
{
    int64_t now;

    if (!s->rex_irq_armed || s->rex_irq_pending[0] & s->rex_irq_mask) {
        return;
    }
    now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    timer_mod(s->rex_irq_timer, MAX(now, s->rex_irq_next));
}
/* split-source-end: 7271056919559b06 */
/* split-source: fc0b88b97f0ed9e8 */


void msm5xxx_poc_rex_irq_tick(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    uint32_t pc;

    if (!s->rex_irq_armed || s->rex_irq_pending[0] & s->rex_irq_mask) {
        return;
    }
    if (s->rex_irq_c80 && !s->rex_irq_route_active) {
        msm5xxx_poc_rex_static_gate(s);
        s->rex_irq_next = now + s->rex_irq_interval;
        msm5xxx_poc_rex_irq_schedule(s);
        return;
    }
    if (s->rex_idle_address && !s->rex_idle_seen) {
        pc = s->cpu->env.regs[15];
        s->rex_idle_gate_pc = pc;
        if (pc != s->rex_idle_address) {
            s->rex_irq_next = now + s->rex_irq_interval;
            msm5xxx_poc_rex_irq_schedule(s);
            return;
        }
        s->rex_idle_seen = true;
    }
    s->rex_irq_pending[0] |= s->rex_irq_mask;
    s->rex_irq_ticks++;
    s->rex_irq_next = now + s->rex_irq_interval;
    msm5xxx_poc_ma5_irq_update(s);
    msm5xxx_poc_rex_irq_update(s);
}
/* split-source-end: fc0b88b97f0ed9e8 */
/* split-source: 52f74769dc88e92b */


static const hwaddr msm5xxx_poc_rex_irq_status_offsets[] = {
    0, 4, 0x30,
};
/* split-source-end: 52f74769dc88e92b */
/* split-source: ae12d28bf610d303 */


static uint64_t msm5xxx_poc_rex_irq_read(void *opaque, hwaddr offset,
                                         unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint64_t value;
    bool shadow;
    bool touched = false;
    bool consumed = false;
    unsigned i;

    if (offset + size > s->rex_irq_controller_size) {
        return 0;
    }
    if (s->ma3_gpio_irq_configured) {
        return msm5xxx_poc_ma3_gpio_irq_read(s, offset, size);
    }
    if (s->ma5_irq_configured) {
        return msm5xxx_poc_ma5_irq_read(s, offset, size);
    }
    shadow = msm5xxx_poc_rex_irq_shadow_active(s);
    value = msm5xxx_poc_backing_read(s->rex_irq_backing, offset, size);
    if (!shadow) {
        return value;
    }
    if (!s->rex_irq_read_consume) {
        for (i = 0; i < s->rex_irq_bank_count; i++) {
            msm5xxx_poc_backing_write(
                s->rex_irq_backing, msm5xxx_poc_rex_irq_status_offsets[i],
                s->rex_irq_pending[i], 2
            );
        }
        return msm5xxx_poc_backing_read(s->rex_irq_backing, offset, size);
    }
    /* Consume-on-read ACK is the handler LDRH. Other PCs peek pending. */
    if (s->rex_irq_handler_size && !msm5xxx_poc_rex_irq_handler_pc(s)) {
        for (i = 0; i < size; i++) {
            hwaddr byte = offset + i;
            unsigned bank;

            for (bank = 0; bank < s->rex_irq_bank_count; bank++) {
                hwaddr status = msm5xxx_poc_rex_irq_status_offsets[bank];

                if (byte >= status && byte < status + 2) {
                    uint8_t pending =
                        s->rex_irq_pending[bank] >> ((byte - status) * 8);

                    value &= ~(UINT64_C(0xff) << (i * 8));
                    value |= (uint64_t)pending << (i * 8);
                    break;
                }
            }
        }
        return value;
    }
    for (i = 0; i < size; i++) {
        hwaddr byte = offset + i;
        unsigned bank;

        for (bank = 0; bank < s->rex_irq_bank_count; bank++) {
            hwaddr status = msm5xxx_poc_rex_irq_status_offsets[bank];

            if (byte >= status && byte < status + 2) {
                uint8_t pending =
                    s->rex_irq_pending[bank] >> ((byte - status) * 8);

                value &= ~(UINT64_C(0xff) << (i * 8));
                value |= (uint64_t)pending << (i * 8);
                break;
            }
        }
    }
    for (i = 0; i < s->rex_irq_bank_count; i++) {
        hwaddr status = msm5xxx_poc_rex_irq_status_offsets[i];

        if (offset < status + 2 && offset + size > status) {
            touched = true;
            consumed |= s->rex_irq_pending[i] != 0;
            s->rex_irq_pending[i] = 0;
        }
    }
    if (consumed) {
        s->rex_irq_acks++;
    }
    if (touched) {
        msm5xxx_poc_rex_irq_update(s);
        msm5xxx_poc_rex_irq_schedule(s);
    }
    return value;
}
/* split-source-end: ae12d28bf610d303 */
/* split-source: c5d5e44abdb4f258 */


static void msm5xxx_poc_rex_irq_write(void *opaque, hwaddr offset,
                                      uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    unsigned i;
    uint16_t pending_before = s->rex_irq_pending[0];

    if (offset + size > s->rex_irq_controller_size) {
        return;
    }
    if (s->ma3_gpio_irq_configured) {
        msm5xxx_poc_ma3_gpio_irq_write(s, offset, value, size);
        return;
    }
    if (s->ma5_irq_configured) {
        msm5xxx_poc_ma5_irq_write(s, offset, value, size);
        return;
    }
    if (s->sd810_fold_irq_enabled && offset == 8 && size == 2) {
        /* GPIO0 status is W1C; preserve the other bits' existing behavior. */
        value = msm5xxx_poc_fold_gpio_ack(s->rex_irq_backing[8], value);
    }
    if (!msm5xxx_poc_rex_irq_shadow_active(s) || s->rex_irq_read_consume) {
        msm5xxx_poc_backing_write(s->rex_irq_backing, offset, value, size);
        msm5xxx_poc_rex_irq_update(s);
        return;
    }
    for (i = 0; i < size; i++) {
        hwaddr byte = offset + i;
        uint8_t incoming = value >> (i * 8);
        if (!msm5xxx_irq_ack_byte(s->rex_irq_pending, s->rex_irq_bank_count,
                                  byte, incoming)) {
            s->rex_irq_backing[byte] = incoming;
        }
    }
    if (pending_before & s->rex_irq_mask &&
        !(s->rex_irq_pending[0] & s->rex_irq_mask)) {
        s->rex_irq_acks++;
    }
    msm5xxx_poc_ma2_irq_update(s);
    msm5xxx_poc_rex_irq_update(s);
    msm5xxx_poc_rex_irq_schedule(s);
}
/* split-source-end: c5d5e44abdb4f258 */
/* split-source: fb6f01d6f9ed74d6 */


static uint64_t msm5xxx_poc_rex_irq_arm_read(void *opaque, hwaddr offset,
                                              unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    return !offset && size == 1 ? s->rex_irq_arm_backing : 0;
}
/* split-source-end: fb6f01d6f9ed74d6 */
/* split-source: 7fcf4bd44493c29c */


static void msm5xxx_poc_rex_irq_arm_write(void *opaque, hwaddr offset,
                                           uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (offset || size != 1) {
        return;
    }
    s->rex_irq_arm_backing = value;
    if (value == 0x02 && !s->rex_irq_armed) {
        s->rex_irq_armed = true;
        s->rex_irq_next = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) +
                          s->rex_irq_interval;
        msm5xxx_poc_rex_irq_schedule(s);
    }
}
/* split-source-end: 7fcf4bd44493c29c */
/* split-source: b32c04b311f8b0bd */


static uint64_t msm5xxx_poc_rex_copied_arm_read(void *opaque, hwaddr offset,
                                                unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    return msm5xxx_poc_backing_read(memory_region_get_ram_ptr(&s->msm),
                                   0x7a0 + offset, size);
}
/* split-source-end: b32c04b311f8b0bd */
/* split-source: 97b579df48e5b4d5 */


static void msm5xxx_poc_rex_copied_arm_write(void *opaque, hwaddr offset,
                                           uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint32_t pc;
    uint8_t opcode[2];

    msm5xxx_poc_backing_write(memory_region_get_ram_ptr(&s->msm),
                             0x7a0 + offset, value, size);
    memory_region_set_dirty(&s->msm, 0x7a0 + offset, size);
    if (offset || size != 2 || value != 2 || !s->cpu->env.thumb ||
        !msm5xxx_poc_boot_storage_guest(s) ||
        !msm5xxx_poc_mmio_access_pc(s, &pc) ||
        pc != s->rex_irq_halfword_arm_pc ||
        s->cpu->env.regs[1] != 0x030007a0 ||
        (s->cpu->env.regs[0] & UINT16_MAX) != 2 || s->rex_irq_armed) {
        return;
    }
    cpu_physical_memory_read(pc, opcode, 2);
    if (lduw_le_p(opcode) != 0x8008) { /* STRH r0, [r1] */
        return;
    }
    s->rex_irq_armed = true;
    s->rex_irq_next = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) +
                      s->rex_irq_interval;
    msm5xxx_poc_rex_irq_schedule(s);
}
/* split-source-end: 97b579df48e5b4d5 */
/* split-source: db46c1508124f8f6 */


const MemoryRegionOps msm5xxx_poc_rex_copied_arm_ops = {
    .read = msm5xxx_poc_rex_copied_arm_read,
    .write = msm5xxx_poc_rex_copied_arm_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
};
/* split-source-end: db46c1508124f8f6 */
/* split-source: 712f9bca7e5189ca */


const MemoryRegionOps msm5xxx_poc_rex_irq_ops = {
    .read = msm5xxx_poc_rex_irq_read,
    .write = msm5xxx_poc_rex_irq_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
    .impl.min_access_size = 1,
    .impl.max_access_size = 4,
};
/* split-source-end: 712f9bca7e5189ca */
/* split-source: 8bcac0b513f9106d */


const MemoryRegionOps msm5xxx_poc_rex_irq_arm_ops = {
    .read = msm5xxx_poc_rex_irq_arm_read,
    .write = msm5xxx_poc_rex_irq_arm_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 1,
};
/* split-source-end: 8bcac0b513f9106d */
/* split-source: 2d7a63f6e15ac632 */


bool msm5xxx_poc_radio_irq_gate(MSM5xxxPOCMachineState *s)
{
    uint32_t target;
    uint64_t ram_size = MACHINE(s)->ram_size;

    if (!s->rex_irq_enabled || s->rex_irq_c80 || s->rex_irq_read_consume ||
        s->rex_irq_bank_count != 2 || s->rex_irq_status_address != 0x03000620 ||
        s->rex_irq_enable_address != 0x03000628 ||
        msm5xxx_poc_guest_u32(s->search2_route[5]) != (s->search2_route[6] | 1) ||
        !msm5xxx_poc_arm_b_target(msm5xxx_poc_guest_u32(0x18), 0x18, &target)) {
        return false;
    }
    if (target != s->search2_route[7]) {
        if (target < s->ram_base || ram_size < 4 ||
            target - s->ram_base > ram_size - 4 ||
            !msm5xxx_poc_arm_b_target(msm5xxx_poc_guest_u32(target), target,
                                      &target) || target != s->search2_route[7]) {
            return false;
        }
    }
    return true;
}
/* split-source-end: 2d7a63f6e15ac632 */
/* split-source: 09c68400b36db542 */


static uint64_t msm5xxx_poc_combiner_position_read(void *opaque, hwaddr offset,
                                                 unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint32_t mask;

    if (size == 1 && (offset == 4 || offset == 8) &&
        s->combiner_position_latched && msm5xxx_poc_decoder_sync_gate(s, &mask)) {
        return (s->combiner_position_snapshot >> (offset == 8 ? 8 : 0)) & 255;
    }
    return msm5xxx_poc_backing_read(memory_region_get_ram_ptr(&s->msm),
                                   0xf4 + offset, size);
}
/* split-source-end: 09c68400b36db542 */
/* split-source: b427ab81384519ca */


static void msm5xxx_poc_combiner_position_write(void *opaque, hwaddr offset,
                                               uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint32_t mask;
    uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);

    msm5xxx_poc_backing_write(memory_region_get_ram_ptr(&s->msm),
                              0xf4 + offset, value, size);
    if (!offset) {
        s->combiner_position_latched = false;
        if (size == 1 && value == 0 && s->decoder_init_active &&
            now >= s->decoder_sync_epoch && msm5xxx_poc_decoder_sync_gate(s, &mask)) {
            /* shortcut: shared ideal epoch, calibrate when TT/SLAM timing is measured. */
            s->combiner_position_snapshot = msm5xxx_combiner_position(now - s->decoder_sync_epoch);
            s->combiner_position_latched = true;
            s->combiner_position_latches++;
        }
    }
}
/* split-source-end: b427ab81384519ca */
/* split-source: 5e3bde25078a99f8 */


const MemoryRegionOps msm5xxx_poc_combiner_position_ops = {
    .read = msm5xxx_poc_combiner_position_read,
    .write = msm5xxx_poc_combiner_position_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1, .valid.max_access_size = 4,
    .impl.min_access_size = 1, .impl.max_access_size = 4,
};
/* split-source-end: 5e3bde25078a99f8 */
/* split-source: aead1146809f0c7d */


bool msm5xxx_poc_legacy_gate(MSM5xxxPOCMachineState *s)
{
    uint32_t *p = s->legacy_profile, target, descriptor;
    uint8_t writer[48], consumer[22], decoder[20], mode[14], pll[6];
    unsigned i, stores = 0;

    if (!s->legacy_cdma || !s->legacy_profile_enabled) {
        return false;
    }
    if (s->legacy_profile_checked) {
        return s->legacy_profile_valid &&
               msm5xxx_poc_legacy_fifo_copy_gate(s, p[4]);
    }
    s->legacy_profile_checked = true;
    if (p[0] < 18 || p[2] < 6 * 28 || p[0] + 48 > s->primary_nor_size ||
        p[1] + 22 > s->primary_nor_size || p[2] + 23 * 28 + 12 > s->primary_nor_size ||
        p[3] + 20 > s->primary_nor_size || p[4] + 16 > s->primary_nor_size ||
        p[5] + 14 > s->primary_nor_size || p[6] + 14 > s->primary_nor_size ||
        p[8] + 6 > s->primary_nor_size) {
        return false;
    }
    if (!msm5xxx_poc_thumb_literal(s, p[0], 1, 0x030002a0) ||
        !msm5xxx_poc_thumb_literal(s, p[0] - 18, 1, s->legacy_masks_i) ||
        !msm5xxx_poc_thumb_literal(s, p[0] - 12, 1, s->legacy_masks_q) ||
        !msm5xxx_poc_thumb_literal(s, p[1], 1, 0x030002a0) ||
        !msm5xxx_poc_thumb_literal(s, p[3], 2, 0x03000d40) ||
        !msm5xxx_poc_thumb_literal(s, p[5], 4, 0x03000d00) ||
        !msm5xxx_poc_thumb_literal(s, p[6], 5, 0x03000d00) ||
        !msm5xxx_poc_decoder_bl(s, p[3] + 16, &target) || target != p[4]) {
        return false;
    }
    for (i = 0; i < 4; i++) {
        static const int rows[] = {-6, -1, 0, 23};
        static const uint32_t masks[] = {0x100, 0x10, 0x80, 0x200};
        uint32_t row = p[2] + rows[i] * 28;
        if (msm5xxx_poc_guest_u32(row) != 0x03000c80 ||
            msm5xxx_poc_guest_u32(row + 4) != 0x03000c94 ||
            msm5xxx_poc_guest_u32(row + 8) != masks[i]) {
            return false;
        }
    }
    cpu_physical_memory_read(p[0], writer, sizeof(writer));
    cpu_physical_memory_read(p[1], consumer, sizeof(consumer));
    cpu_physical_memory_read(p[3], decoder, sizeof(decoder));
    if (lduw_le_p(writer + 2) != 0x3920 || lduw_le_p(consumer + 2) != 0x3920 ||
        lduw_le_p(consumer + 4) != 0x8b8d || lduw_le_p(consumer + 6) != 0x8b8b ||
        lduw_le_p(consumer + 18) != 0x870d || lduw_le_p(consumer + 20) != 0x860b ||
        lduw_le_p(decoder + 4) != 0x2100 || lduw_le_p(decoder + 6) != 0x8311 ||
        lduw_le_p(decoder + 12) != 0x2206 || lduw_le_p(decoder + 14) != 0x3830) {
        return false;
    }
    for (i = 4; i < sizeof(writer); i += 2) {
        uint16_t op = lduw_le_p(writer + i);
        stores += (op & 0xf800) == 0x8000 && ((op >> 3) & 7) == 1 &&
                  ((op >> 6) & 31) == 10;
    }
    if (stores != 6) {
        return false;
    }
    for (i = 0; i < 2; i++) {
        cpu_physical_memory_read(p[5 + i], mode, sizeof(mode));
        if (lduw_le_p(mode + 4) != (i ? 0x2220 : 0x2240) ||
            lduw_le_p(mode + 12) != (i ? 0x8129 : 0x8121)) {
            return false;
        }
    }
    cpu_physical_memory_read(p[8], pll, sizeof(pll));
    if ((p[7] == 24 && (lduw_le_p(pll) != 0x2701 ||
                        lduw_le_p(pll + 2) != 0x05ff ||
                        lduw_le_p(pll + 4) != 0x0b3e)) ||
        (p[7] == 0x118 && !msm5xxx_poc_legacy_low24_gate(s, p[8], &descriptor)) ||
        (p[7] == 22 && (lduw_le_p(pll) != 0xb5ff ||
                        lduw_le_p(pll + 2) != 0x1c07 ||
                        lduw_le_p(pll + 4) != 0x2001)) ||
        (p[7] != 22 && p[7] != 24 && p[7] != 0x118)) {
        return false;
    }
    s->legacy_profile_valid = true;
    return msm5xxx_poc_legacy_fifo_copy_gate(s, p[4]);
}
/* split-source-end: aead1146809f0c7d */
/* split-source: 0851ad15f84c5834 */


static uint64_t msm5xxx_poc_legacy_combiner_read(void *opaque, hwaddr offset,
                                                  unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (msm5xxx_poc_legacy_gate(s) && offset == 4 && size == 2) {
        return s->legacy_combiner;
    }
    return msm5xxx_poc_backing_read(memory_region_get_ram_ptr(&s->msm),
                                    0xf4 + offset, size);
}
/* split-source-end: 0851ad15f84c5834 */
/* split-source: e949e52b148dfea1 */


static void msm5xxx_poc_legacy_combiner_write(void *opaque, hwaddr offset,
                                               uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    msm5xxx_poc_backing_write(memory_region_get_ram_ptr(&s->msm),
                              0xf4 + offset, value, size);
    if (msm5xxx_poc_legacy_gate(s) && !offset && size == 1 && !value) {
        s->legacy_combiner = msm5xxx_combiner_position(
            qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) - s->legacy_clock_origin);
    }
}
/* split-source-end: e949e52b148dfea1 */
/* split-source: 454484efd7892026 */


const MemoryRegionOps msm5xxx_poc_legacy_combiner_ops = {
    .read = msm5xxx_poc_legacy_combiner_read,
    .write = msm5xxx_poc_legacy_combiner_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1, .valid.max_access_size = 2,
    .impl.min_access_size = 1, .impl.max_access_size = 2,
};
/* split-source-end: 454484efd7892026 */
/* split-source: 03966d1be6d985d5 */


void msm5xxx_poc_boot_events_irq(MSM5xxxPOCMachineState *s)
{
    uint32_t pending = s->mdsp_pending |
        (s->boot_rex_pending ? UINT32_C(0x40000000) : 0);
    s->boot_events_irq_level = (pending & msm5xxx_poc_backing_read(
        s->boot_events_backing, 0x914, 4)) ||
        (s->boot_legacy_clock && (s->boot_nand.pending &
         msm5xxx_poc_backing_read(s->boot_events_backing, 0xc98, 4)));
    qemu_set_irq(s->cpu_irq, s->irq_level || s->rex_irq_level ||
                 s->a80_irq_level || s->boot_events_irq_level);
}
/* split-source-end: 03966d1be6d985d5 */
/* split-source: 64f6aeb10425fb64 */


/* The admitted REX owner uses a free 32768-Hz counter and absolute compare.
 * IRQ delivery is masked; time and the pending latch are not. */
uint64_t msm5xxx_poc_boot_rex_ticks(void)
{
    uint64_t ns = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    return (ns / 1000000000) * 32768 +
           (ns % 1000000000) * 32768 / 1000000000;
}
/* split-source-end: 64f6aeb10425fb64 */
/* split-source: 31523833303ef7da */


void msm5xxx_poc_boot_rex_expired(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;
    s->boot_rex_pending = true;
    msm5xxx_poc_boot_events_irq(s);
}
/* split-source-end: 31523833303ef7da */
/* split-source: 149e1b83e0386a5d */


void msm5xxx_poc_boot_rex_schedule(MSM5xxxPOCMachineState *s,
                                          uint32_t value)
{
    uint64_t ticks = msm5xxx_poc_boot_rex_ticks();
    uint64_t target = ticks + (uint32_t)(value - (uint32_t)ticks);
    int64_t deadline = (target / 32768) * 1000000000 +
        ((target % 32768) * 1000000000 + 32767) / 32768;
    timer_mod(s->boot_rex_deadline, deadline);
}
/* split-source-end: 149e1b83e0386a5d */
/* split-source: b8066a1999519ae6 */


char *msm5xxx_poc_get_a80_timer_stats(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint32_t enabled = 0;
    (void)errp;

    msm5xxx_timer_irq_read(&s->a80_irq, 0x14, 4, &enabled);
    return g_strdup_printf("enabled=%u,armed=%u,mode=%x,control=%x,reload0=%x,reload1=%x,pending=%x,mask=%x,level=%u,remaining=%" PRIu64 ",clock=%" PRId64,
        s->a80_timer_enabled, s->a80_irq.armed, s->a80_arm,
        s->a80_clock_regs[0x0c], s->a80_clock_regs[0x10], s->a80_clock_regs[0x14],
        s->a80_irq.pending[0], enabled, s->a80_irq_level,
        s->a80_irq.remaining_ns, s->a80_clock_ns);
}
/* split-source-end: b8066a1999519ae6 */
/* split-source: de43582e3a3d0e4c */


char *msm5xxx_poc_get_ready_poll(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (!s->ready_poll_enabled || s->ready_poll_control_enabled ||
        s->ready_poll_lcd_enabled || s->ready_poll_site_count) {
        return g_strdup("");
    }
    if (s->ready_uart_rx_empty_enabled &&
        s->ready_uart_rx_empty_frame_read_pc_offset) {
        return g_strdup_printf("%x:%x:%x:%x:%x:%x:%x:%x:%x",
                               s->ready_status_address,
                               s->ready_status_mask,
                               s->ready_pulse_address,
                               s->ready_poll_entry,
                               s->ready_status_pc_offset,
                               s->ready_pulse_set_pc_offset,
                               s->ready_pulse_clear_pc_offset,
                               s->ready_uart_rx_empty_read_pc_offset,
                               s->ready_uart_rx_empty_frame_read_pc_offset);
    }
    if (s->ready_uart_rx_empty_enabled) {
        return g_strdup_printf("%x:%x:%x:%x:%x:%x:%x:%x",
                               s->ready_status_address,
                               s->ready_status_mask,
                               s->ready_pulse_address,
                               s->ready_poll_entry,
                               s->ready_status_pc_offset,
                               s->ready_pulse_set_pc_offset,
                               s->ready_pulse_clear_pc_offset,
                               s->ready_uart_rx_empty_read_pc_offset);
    }
    if (s->ready_status_pc_offset != 2 ||
        s->ready_pulse_set_pc_offset != 12 ||
        s->ready_pulse_clear_pc_offset != 16) {
        return g_strdup_printf("%x:%x:%x:%x:%x:%x:%x",
                               s->ready_status_address,
                               s->ready_status_mask,
                               s->ready_pulse_address,
                               s->ready_poll_entry,
                               s->ready_status_pc_offset,
                               s->ready_pulse_set_pc_offset,
                               s->ready_pulse_clear_pc_offset);
    }
    return g_strdup_printf("%x:%x:%x:%x", s->ready_status_address,
                           s->ready_status_mask, s->ready_pulse_address,
                           s->ready_poll_entry);
}
/* split-source-end: de43582e3a3d0e4c */
/* split-source: 67c42450a70af5f1 */


void msm5xxx_poc_set_ready_poll(Object *obj, const char *value,
                                       Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned status, mask, pulse, entry;
    unsigned read_offset, set_offset, clear_offset, rx_empty_offset;
    unsigned rx_empty_frame_offset;
    unsigned max_offset;
    int fields;
    char trailing;

    rx_empty_offset = 0;
    rx_empty_frame_offset = 0;
    fields = sscanf(value, "%x:%x:%x:%x:%x:%x:%x:%x:%x%c",
                    &status, &mask, &pulse, &entry, &read_offset,
                    &set_offset, &clear_offset, &rx_empty_offset,
                    &rx_empty_frame_offset, &trailing);
    if (fields != 9) {
        fields = sscanf(value, "%x:%x:%x:%x:%x:%x:%x:%x%c",
                    &status, &mask, &pulse, &entry, &read_offset,
                    &set_offset, &clear_offset, &rx_empty_offset,
                    &trailing);
    }
    if (fields != 8) {
        fields = sscanf(value, "%x:%x:%x:%x:%x:%x:%x%c",
                        &status, &mask, &pulse, &entry, &read_offset,
                        &set_offset, &clear_offset, &trailing);
    }
    if (fields != 7 && fields != 8) {
        fields = sscanf(value, "%x:%x:%x:%x%c", &status, &mask, &pulse,
                        &entry, &trailing);
        read_offset = 2;
        set_offset = 12;
        clear_offset = 16;
    }
    max_offset = MAX(read_offset, MAX(set_offset, clear_offset));
    if (fields == 8 || fields == 9) {
        max_offset = MAX(max_offset, rx_empty_offset);
    }
    if (fields == 9) {
        max_offset = MAX(max_offset, rx_empty_frame_offset);
    }
    if (s->ready_poll_enabled ||
            (fields != 4 && fields != 7 && fields != 8 && fields != 9)
            || status < MSM5XXX_POC_MSM_BASE
            || status >= MSM5XXX_POC_MSM_BASE + MSM5XXX_POC_MSM_SIZE
            || pulse < MSM5XXX_POC_MSM_BASE
            || pulse >= MSM5XXX_POC_MSM_BASE + MSM5XXX_POC_MSM_SIZE
            || status == pulse || !mask || mask > UINT8_MAX
            || (mask & (mask - 1)) || (entry & 1)
            || (read_offset & 1) || (set_offset & 1) || (clear_offset & 1)
            || set_offset >= clear_offset || read_offset == set_offset
            || read_offset == clear_offset || max_offset > 0x1000
            || ((fields == 8 || fields == 9) && ((rx_empty_offset & 1)
                                || rx_empty_offset <= clear_offset))
            || (fields == 9 && ((rx_empty_frame_offset & 1)
                                || rx_empty_frame_offset <= rx_empty_offset))
            || s->primary_nor_size < 22
            || entry > s->primary_nor_size - 22
            || max_offset + 2 > s->primary_nor_size
            || entry > s->primary_nor_size - max_offset - 2) {
        error_setg(errp,
                   "ready-poll must be STATUS:ONE_BIT_MASK:PULSE:ENTRY"
                   "[:READ_OFF:SET_OFF:CLEAR_OFF[:RX_EMPTY_READ_OFF"
                   "[:RX_EMPTY_FRAME_READ_OFF]]]");
        return;
    }
    s->ready_status_address = status;
    s->ready_status_mask = mask;
    s->ready_pulse_address = pulse;
    s->ready_poll_entry = entry;
    s->ready_status_pc_offset = read_offset;
    s->ready_pulse_set_pc_offset = set_offset;
    s->ready_pulse_clear_pc_offset = clear_offset;
    s->ready_uart_rx_empty_read_pc_offset = rx_empty_offset;
    s->ready_uart_rx_empty_frame_read_pc_offset = rx_empty_frame_offset;
    s->ready_uart_rx_empty_enabled = fields == 8 || fields == 9;
    s->ready_poll_enabled = true;
}
/* split-source-end: 67c42450a70af5f1 */
/* split-source: b87f3bdc97ad3522 */


char *msm5xxx_poc_get_ready_poll_sites(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    GString *value;
    unsigned index;

    if (!s->ready_poll_site_count) {
        return g_strdup("");
    }
    value = g_string_new(NULL);
    g_string_printf(value, "%x:%x:%x:", s->ready_status_address,
                    s->ready_status_mask, s->ready_pulse_address);
    for (index = 0; index < s->ready_poll_site_count; index++) {
        const MSM5xxxPOCReadyPollSite *site = &s->ready_poll_sites[index];

        g_string_append_printf(value, "%s%x", index ? ";" : "",
                               site->entry);
        if (s->ready_poll_sites_explicit) {
            g_string_append_printf(value, ",%x,%x,%x", site->read_offset,
                                   site->set_offset, site->clear_offset);
            if (site->rx_empty_offset) {
                g_string_append_printf(value, ",%x", site->rx_empty_offset);
                if (site->rx_frame_offset) {
                    g_string_append_printf(value, ",%x", site->rx_frame_offset);
                }
            }
        }
    }
    return g_string_free(value, false);
}
/* split-source-end: b87f3bdc97ad3522 */
/* split-source: 3511040ca5d69747 */


void msm5xxx_poc_set_ready_poll_sites(Object *obj, const char *value,
                                              Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    g_auto(GStrv) fields = NULL;
    g_auto(GStrv) entries = NULL;
    uint32_t parsed[3];
    MSM5xxxPOCReadyPollSite sites[MSM5XXX_POC_READY_POLL_MAX_SITES] = { 0 };
    size_t count;
    size_t index;
    bool explicit;
    bool uart = false;

    if (!value || !*value || s->ready_poll_enabled) {
        goto invalid;
    }
    fields = g_strsplit(value, ":", -1);
    if (g_strv_length(fields) != 4) {
        goto invalid;
    }
    for (index = 0; index < 3; index++) {
        const char *end;
        unsigned long number;

        if (!*fields[index] ||
            qemu_strtoul(fields[index], &end, 16, &number) < 0 || *end ||
            number > UINT32_MAX) {
            goto invalid;
        }
        parsed[index] = (uint32_t)number;
    }
    entries = g_strsplit(fields[3], ";", -1);
    count = g_strv_length(entries);
    if (count < 2 || count > MSM5XXX_POC_READY_POLL_MAX_SITES ||
        parsed[0] < MSM5XXX_POC_MSM_BASE ||
        parsed[0] >= MSM5XXX_POC_MSM_BASE + MSM5XXX_POC_MSM_SIZE ||
        parsed[2] < MSM5XXX_POC_MSM_BASE ||
        parsed[2] >= MSM5XXX_POC_MSM_BASE + MSM5XXX_POC_MSM_SIZE ||
        parsed[0] == parsed[2] || !parsed[1] || parsed[1] > UINT8_MAX ||
        (parsed[1] & (parsed[1] - 1)) || s->primary_nor_size < 22) {
        goto invalid;
    }
    explicit = strchr(entries[0], ',') != NULL;
    for (index = 0; index < count; index++) {
        g_auto(GStrv) tuple = g_strsplit(entries[index], ",", -1);
        size_t length = g_strv_length(tuple);
        uint32_t values[6] = { 0, 2, 12, 16, 0, 0 };
        uint32_t max_offset;
        size_t field;
        size_t prior;

        if ((!explicit && length != 1) ||
            (explicit && (length < 4 || length > 6))) {
            goto invalid;
        }
        for (field = 0; field < length; field++) {
            const char *end;
            unsigned long number;

            if (!*tuple[field] ||
                qemu_strtoul(tuple[field], &end, 16, &number) < 0 ||
                *end || number > UINT32_MAX || (number & 1)) {
                goto invalid;
            }
            values[field] = (uint32_t)number;
        }
        max_offset = MAX(values[1], MAX(values[2], values[3]));
        max_offset = MAX(max_offset, MAX(values[4], values[5]));
        if (values[0] > s->primary_nor_size - 22 ||
            values[2] >= values[3] || values[1] == values[2] ||
            values[1] == values[3] || max_offset > 0x1000 ||
            max_offset + 2 > s->primary_nor_size ||
            values[0] > s->primary_nor_size - max_offset - 2 ||
            (length >= 5 && (parsed[1] != 8 || values[4] <= values[3] ||
                             values[4] == values[1])) ||
            (length == 6 && (values[5] <= values[4] ||
                            values[5] == values[1]))) {
            goto invalid;
        }
        sites[index] = (MSM5xxxPOCReadyPollSite) {
            .entry = values[0], .read_offset = values[1],
            .set_offset = values[2], .clear_offset = values[3],
            .rx_empty_offset = values[4], .rx_frame_offset = values[5],
        };
        uart |= length >= 5;
        for (prior = 0; prior < index; prior++) {
            if (sites[prior].entry == sites[index].entry) {
                goto invalid;
            }
            if (explicit) {
                const uint32_t prior_offsets[] = {
                    sites[prior].read_offset, sites[prior].set_offset,
                    sites[prior].clear_offset, sites[prior].rx_empty_offset,
                    sites[prior].rx_frame_offset,
                };
                size_t left;
                size_t right;

                for (left = 1; left < length; left++) {
                    for (right = 0; right < G_N_ELEMENTS(prior_offsets); right++) {
                        if ((right < 3 || prior_offsets[right]) &&
                            sites[index].entry + values[left] ==
                            sites[prior].entry + prior_offsets[right]) {
                            goto invalid;
                        }
                    }
                }
            }
        }
    }
    s->ready_status_address = parsed[0];
    s->ready_status_mask = parsed[1];
    s->ready_pulse_address = parsed[2];
    memcpy(s->ready_poll_sites, sites, count * sizeof(sites[0]));
    s->ready_poll_site_count = (unsigned)count;
    s->ready_poll_sites_explicit = explicit;
    s->ready_poll_entry = sites[0].entry;
    s->ready_poll_active_entry = sites[0].entry;
    s->ready_status_pc_offset = sites[0].read_offset;
    s->ready_pulse_set_pc_offset = sites[0].set_offset;
    s->ready_pulse_clear_pc_offset = sites[0].clear_offset;
    s->ready_poll_active_set_offset = sites[0].set_offset;
    s->ready_poll_active_clear_offset = sites[0].clear_offset;
    s->ready_uart_rx_empty_read_pc_offset = sites[0].rx_empty_offset;
    s->ready_uart_rx_empty_frame_read_pc_offset = sites[0].rx_frame_offset;
    s->ready_uart_rx_empty_enabled = uart;
    s->ready_poll_enabled = true;
    return;

invalid:
    error_setg(errp,
               "ready-poll-sites must be STATUS:ONE_BIT_MASK:PULSE:"
               "SITE;SITE[;SITE...] for 2..%u unique even sites; SITE is ENTRY"
               " or ENTRY,READ_OFF,SET_OFF,CLEAR_OFF[,RX_OFF[,RX_FRAME_OFF]]",
               MSM5XXX_POC_READY_POLL_MAX_SITES);
}
/* split-source-end: 3511040ca5d69747 */
/* split-source: 59647339583b3c3d */


char *msm5xxx_poc_get_ready_poll_control(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (!s->ready_poll_control_enabled) {
        return g_strdup("");
    }
    if (s->ready_uart_rx_empty_enabled) {
        return g_strdup_printf("%x:%x:%x:%x:%x:%x:%x:%x:%x:%x:%x",
                               s->ready_status_address, s->ready_status_mask,
                               s->ready_pulse_address, s->ready_control_address,
                               s->ready_control_value, s->ready_poll_entry,
                               s->ready_status_pc_offset,
                               s->ready_pulse_set_pc_offset,
                               s->ready_pulse_clear_pc_offset,
                               s->ready_control_pc_offset,
                               s->ready_uart_rx_empty_read_pc_offset);
    }
    return g_strdup_printf("%x:%x:%x:%x:%x:%x:%x:%x:%x:%x",
                           s->ready_status_address, s->ready_status_mask,
                           s->ready_pulse_address, s->ready_control_address,
                           s->ready_control_value, s->ready_poll_entry,
                           s->ready_status_pc_offset,
                           s->ready_pulse_set_pc_offset,
                           s->ready_pulse_clear_pc_offset,
                           s->ready_control_pc_offset);
}
/* split-source-end: 59647339583b3c3d */
/* split-source: 0d80925920c09a5d */


void msm5xxx_poc_set_ready_poll_control(Object *obj, const char *value,
                                               Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned status, mask, pulse, control, control_value, entry;
    unsigned read_offset, set_offset, clear_offset, control_offset;
    unsigned rx_empty_offset = 0;
    int fields;
    char trailing;

    fields = sscanf(value, "%x:%x:%x:%x:%x:%x:%x:%x:%x:%x:%x%c",
                    &status, &mask, &pulse, &control, &control_value, &entry,
                    &read_offset, &set_offset, &clear_offset, &control_offset,
                    &rx_empty_offset, &trailing);
    if (fields != 11) {
        fields = sscanf(value, "%x:%x:%x:%x:%x:%x:%x:%x:%x:%x%c",
                        &status, &mask, &pulse, &control, &control_value,
                        &entry, &read_offset, &set_offset, &clear_offset,
                        &control_offset, &trailing);
    }
    if (s->ready_poll_enabled || (fields != 10 && fields != 11) ||
            status < MSM5XXX_POC_MSM_BASE ||
            status >= MSM5XXX_POC_MSM_BASE + MSM5XXX_POC_MSM_SIZE ||
            pulse < MSM5XXX_POC_MSM_BASE ||
            pulse >= MSM5XXX_POC_MSM_BASE + MSM5XXX_POC_MSM_SIZE ||
            control < MSM5XXX_POC_MSM_BASE ||
            control >= MSM5XXX_POC_MSM_BASE + MSM5XXX_POC_MSM_SIZE ||
            status == pulse || status == control || pulse == control ||
            !mask || mask > UINT8_MAX || mask & (mask - 1) ||
            control_value > UINT8_MAX || entry & 1 ||
            read_offset & 1 || set_offset & 1 || clear_offset & 1 ||
            control_offset & 1 || read_offset >= set_offset ||
            set_offset >= clear_offset || clear_offset >= control_offset ||
            control_offset > 0x1000 ||
            (fields == 11 && ((rx_empty_offset & 1) ||
                              rx_empty_offset <= control_offset ||
                              rx_empty_offset > 0x1000 ||
                              rx_empty_offset + 2 > s->primary_nor_size ||
                              entry > s->primary_nor_size -
                                      rx_empty_offset - 2)) ||
            control_offset + 2 > s->primary_nor_size ||
            entry > s->primary_nor_size - control_offset - 2) {
        error_setg(
            errp,
            "ready-poll-control must be STATUS:ONE_BIT_MASK:PULSE:CONTROL:"
            "CONTROL_VALUE:ENTRY:READ_OFF:SET_OFF:CLEAR_OFF:CONTROL_OFF"
            "[:RX_EMPTY_READ_OFF]"
        );
        return;
    }
    s->ready_status_address = status;
    s->ready_status_mask = mask;
    s->ready_pulse_address = pulse;
    s->ready_control_address = control;
    s->ready_control_value = control_value;
    s->ready_poll_entry = entry;
    s->ready_status_pc_offset = read_offset;
    s->ready_pulse_set_pc_offset = set_offset;
    s->ready_pulse_clear_pc_offset = clear_offset;
    s->ready_control_pc_offset = control_offset;
    s->ready_uart_rx_empty_read_pc_offset = rx_empty_offset;
    s->ready_uart_rx_empty_enabled = fields == 11;
    s->ready_poll_control_enabled = true;
    s->ready_poll_enabled = true;
}
/* split-source-end: 0d80925920c09a5d */
/* split-source: 8b13afc5a2e63f9b */


char *msm5xxx_poc_get_pause_timer(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (!s->pause_timer_enabled) {
        return g_strdup("");
    }
    return g_strdup_printf("%x:%x:%x:%x", s->pause_timer_address,
                           s->pause_timer_count_hz,
                           s->pause_timer_helper_start,
                           s->pause_timer_helper_end);
}
/* split-source-end: 8b13afc5a2e63f9b */
/* split-source: 72bead85badbe014 */


void msm5xxx_poc_set_pause_timer(Object *obj, const char *value,
                                         Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned address, count_hz, helper_start, helper_end;
    char trailing;

    if (sscanf(value, "%x:%x:%x:%x%c", &address, &count_hz,
               &helper_start, &helper_end, &trailing) != 4 ||
        s->pause_timer_enabled || (address & 1) ||
        address < MSM5XXX_POC_BOOTSTRAP_BASE ||
        address > MSM5XXX_POC_BOOTSTRAP_BASE +
                  MSM5XXX_POC_BOOTSTRAP_SIZE - MSM5XXX_POC_PAUSE_TIMER_SIZE ||
        !count_hz || count_hz > NANOSECONDS_PER_SECOND ||
        (helper_start & 1) || (helper_end & 1) ||
        helper_start >= helper_end || helper_end > s->primary_nor_size) {
        error_setg(
            errp,
            "pause-timer must be ADDRESS:COUNT_HZ:HELPER_START:HELPER_END"
        );
        return;
    }
    s->pause_timer_address = address;
    s->pause_timer_count_hz = count_hz;
    s->pause_timer_helper_start = helper_start;
    s->pause_timer_helper_end = helper_end;
    s->pause_timer_enabled = true;
}
/* split-source-end: 72bead85badbe014 */
/* split-source: 74d4a4c5bb29f68d */


char *msm5xxx_poc_get_rex_fast(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (!s->rex_fast_pc) {
        return g_strdup("");
    }
    return g_strdup_printf("%x:%x:%x:%x:%x", s->rex_fast_current,
        s->rex_fast_head, s->rex_fast_idle, s->rex_fast_pc, s->rex_fast_layout);
}
/* split-source-end: 74d4a4c5bb29f68d */
/* split-source: 73bdd3d0c86f5998 */


void msm5xxx_poc_set_rex_fast(Object *obj, const char *value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned current, head, idle, pc, layout;
    char trailing;

    if (s->cpu || sscanf(value, "%x:%x:%x:%x:%x%c", &current, &head, &idle,
                         &pc, &layout, &trailing) != 5 ||
        current < 4 || current > UINT32_MAX - 16 ||
        (current & 3) || layout > 5 || head != current + ((layout < 2 || layout == 5) ? 8 : 16) ||
        !idle || (idle & 3) ||
        !pc || (pc & 1)) {
        error_setg(errp, "rex-idle-fast-forward requires current:head:idle:pc:layout before realization");
        return;
    }
    s->rex_fast_current = current;
    s->rex_fast_head = head;
    s->rex_fast_idle = idle;
    s->rex_fast_pc = pc;
    s->rex_fast_layout = layout;
}
/* split-source-end: 73bdd3d0c86f5998 */
/* split-source: 0081409432d0bfa2 */


char *msm5xxx_poc_get_rex_fast_state(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    return g_strdup_printf("{\"enabled\":%s,\"parked\":%s,"
        "\"parks\":%" PRIu64 ",\"wakes\":%" PRIu64 "}",
        s->rex_fast_pc ? "true" : "false", s->rex_fast_parked ? "true" : "false",
        s->rex_fast_parks, s->rex_fast_wakes);
}
/* split-source-end: 0081409432d0bfa2 */
/* split-source: a0d0a6d57676bca8 */


char *msm5xxx_poc_get_rex_irq(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (!s->rex_irq_enabled) {
        return g_strdup("");
    }
    if (s->rex_idle_address) {
        return g_strdup_printf("%x:%x:%x:%x:%x:%x",
                               s->rex_irq_status_address,
                               s->rex_irq_enable_address,
                               s->rex_irq_arm_address, s->rex_irq_mask,
                               s->rex_irq_interval, s->rex_idle_address);
    }
    return g_strdup_printf("%x:%x:%x:%x:%x", s->rex_irq_status_address,
                           s->rex_irq_enable_address, s->rex_irq_arm_address,
                           s->rex_irq_mask, s->rex_irq_interval);
}
/* split-source-end: a0d0a6d57676bca8 */
/* split-source: a061983c9d95dd91 */


void msm5xxx_poc_set_rex_irq(Object *obj, const char *value,
                                     Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned status, enable, arm, mask, interval, idle;
    char trailing;
    int fields;

    fields = sscanf(value, "%x:%x:%x:%x:%x:%x%c", &status, &enable, &arm,
                    &mask, &interval, &idle, &trailing);
    if (fields != 6) {
        idle = 0;
        fields = sscanf(value, "%x:%x:%x:%x:%x%c", &status, &enable, &arm,
                        &mask, &interval, &trailing);
    }
    if (s->rex_irq_enabled || (fields != 5 && fields != 6) ||
            status < MSM5XXX_POC_MSM_BASE || status & 3 ||
            status + MSM5XXX_POC_REX_CONTROLLER_SIZE >
                MSM5XXX_POC_MSM_BASE + MSM5XXX_POC_MSM_SIZE ||
            enable < status || enable + 2 >
                status + MSM5XXX_POC_REX_CONTROLLER_SIZE ||
            arm < MSM5XXX_POC_MSM_BASE ||
            arm >= MSM5XXX_POC_MSM_BASE + MSM5XXX_POC_MSM_SIZE ||
            !mask || mask > UINT16_MAX || mask & (mask - 1) || !interval ||
            (idle && idle < 46)) {
        error_setg(errp,
                   "rex-irq must be STATUS:ENABLE:ARM:MASK:INTERVAL[:IDLE]");
        return;
    }
    s->rex_irq_status_address = status;
    s->rex_irq_enable_address = enable;
    s->rex_irq_arm_address = arm;
    s->rex_irq_mask = mask;
    s->rex_irq_interval = interval;
    s->rex_idle_address = idle;
    s->rex_irq_controller_size = MSM5XXX_POC_REX_CONTROLLER_SIZE;
    s->rex_irq_bank_count = 2;
    s->rex_irq_enabled = true;
}
/* split-source-end: a061983c9d95dd91 */
/* split-source: 6dd701df981e196d */


char *msm5xxx_poc_get_rex_static_c80(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (!s->rex_irq_c80) {
        return g_strdup("");
    }
    if (s->rex_irq_bank_count == 3) {
        return g_strdup_printf(
            "%x:%x:%x:%x:%x:%x:%x:%x:%x:%x:%x:3",
            s->rex_irq_status_address, s->rex_irq_enable_address,
            s->rex_irq_mask, s->rex_irq_interval, s->rex_irq_vector_target,
            s->rex_irq_wrapper_address, s->rex_irq_handler_slot,
            s->rex_irq_handler_address, s->rex_irq_handler_size,
            s->rex_irq_callback_slot, s->rex_irq_callback_address
        );
    }
    return g_strdup_printf(
        "%x:%x:%x:%x:%x:%x:%x:%x:%x:%x:%x",
        s->rex_irq_status_address, s->rex_irq_enable_address,
        s->rex_irq_mask, s->rex_irq_interval, s->rex_irq_vector_target,
        s->rex_irq_wrapper_address, s->rex_irq_handler_slot,
        s->rex_irq_handler_address, s->rex_irq_handler_size,
        s->rex_irq_callback_slot, s->rex_irq_callback_address
    );
}
/* split-source-end: 6dd701df981e196d */
/* split-source: 3b9d073cf9714a1a */


void msm5xxx_poc_set_rex_static_c80(Object *obj, const char *value,
                                            Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned status, enable, mask, interval, vector_target, wrapper;
    unsigned handler_slot, handler, handler_size, callback_slot, callback;
    unsigned bank_count = 2;
    bool parsed = false;
    int fields;
    int consumed = -1;

    fields = sscanf(value, "%x:%x:%x:%x:%x:%x:%x:%x:%x:%x:%x:%x%n",
                    &status, &enable, &mask, &interval, &vector_target,
                    &wrapper, &handler_slot, &handler, &handler_size,
                    &callback_slot, &callback, &bank_count, &consumed);
    if (fields == 12 && consumed >= 0 && !value[consumed]) {
        parsed = true;
    } else {
        bank_count = 2;
        consumed = -1;
        fields = sscanf(value, "%x:%x:%x:%x:%x:%x:%x:%x:%x:%x:%x%n",
                        &status, &enable, &mask, &interval, &vector_target,
                        &wrapper, &handler_slot, &handler, &handler_size,
                        &callback_slot, &callback, &consumed);
        parsed = fields == 11 && consumed >= 0 && !value[consumed];
    }
    if (!parsed || s->rex_irq_enabled ||
            (status != 0x03000c80 && status != 0x03000fb0) ||
            enable != status + 0x14 ||
            (bank_count != 2 && bank_count != 3) ||
            (status == 0x03000fb0 &&
             (bank_count != 2 || handler_size != 0x182)) ||
            status + (bank_count == 3 ?
                      MSM5XXX_POC_REX_C80_THREE_BANK_SIZE :
                      MSM5XXX_POC_REX_C80_CONTROLLER_SIZE) >
                MSM5XXX_POC_MSM_BASE + MSM5XXX_POC_MSM_SIZE ||
            mask != 0x0200 || !interval ||
            vector_target & 3 || wrapper & 3 || handler & 1 ||
            handler_size == 0 || callback & 1 || handler_slot & 3 ||
            callback_slot & 3) {
        error_setg(
            errp,
            "rex-static-c80 must be "
            "STATUS:ENABLE:MASK:INTERVAL:VECTOR_TARGET:WRAPPER:"
            "HANDLER_SLOT:HANDLER:HANDLER_SIZE:CALLBACK_SLOT:CALLBACK"
            "[:BANK_COUNT]"
        );
        return;
    }
    s->rex_irq_status_address = status;
    s->rex_irq_enable_address = enable;
    /* The FB0 timer class requires the firmware's byte-2 arm write. */
    s->rex_irq_arm_address = status == 0x03000fb0 ? 0x030006e0 : 0;
    s->rex_irq_mask = mask;
    s->rex_irq_interval = interval;
    s->rex_irq_vector_target = vector_target;
    s->rex_irq_wrapper_address = wrapper;
    s->rex_irq_handler_slot = handler_slot;
    s->rex_irq_handler_address = handler;
    s->rex_irq_handler_size = handler_size;
    s->rex_irq_callback_slot = callback_slot;
    s->rex_irq_callback_address = callback;
    s->rex_irq_controller_size = bank_count == 3 ?
        MSM5XXX_POC_REX_C80_THREE_BANK_SIZE :
        MSM5XXX_POC_REX_C80_CONTROLLER_SIZE;
    s->rex_irq_bank_count = bank_count;
    s->rex_irq_gate_status = MSM5XXX_POC_REX_GATE_VECTOR_WAIT;
    s->rex_irq_c80 = true;
    s->rex_irq_enabled = true;
}
/* split-source-end: 3b9d073cf9714a1a */
/* split-source: 5de2414c71a412b2 */


char *msm5xxx_poc_get_rex_sv130(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    (void)errp;
    return g_strdup(s->rex_irq_sv130_overlay ? "on" : "");
}
/* split-source-end: 5de2414c71a412b2 */
/* split-source: 1600c63d0f04130c */


void msm5xxx_poc_set_rex_sv130(Object *obj, const char *value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    if (strcmp(value, "on") || s->rex_irq_enabled) {
        error_setg(errp, "rex-sv130 requires exclusive source-qualified IRQ");
        return;
    }
    msm5xxx_poc_set_rex_static_c80(obj,
        "3000c80:3000c94:200:4c4b40:1800000:3460:1a3c398:"
        "3800068:25c:183c548:e3a4:3", errp);
    if (!s->rex_irq_enabled) {
        return;
    }
    s->rex_irq_arm_address = 0x030007a0;
    s->rex_irq_sv130_overlay = true;
}
/* split-source-end: 1600c63d0f04130c */
/* split-source: 0ce34531754e71b2 */


char *msm5xxx_poc_get_rex_copied_c80(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    if (!s->rex_irq_copied) {
        return g_strdup("");
    }
    return g_strdup_printf("%x:%x:%x:%x:%x:%x:%x:%x:%x:%x:%x:%x",
        s->rex_irq_interval, s->rex_irq_vector_target,
        s->rex_irq_wrapper_address, s->rex_irq_handler_slot,
        s->rex_irq_handler_address, s->rex_irq_handler_size,
        s->rex_irq_callback_slot, s->rex_irq_callback_address,
        s->rex_irq_wrapper_rom, s->rex_irq_wrapper_size,
        s->rex_irq_vector_rom, s->rex_irq_halfword_arm_pc);
}
/* split-source-end: 0ce34531754e71b2 */
/* split-source: bc1ab762ec704fcc */


void msm5xxx_poc_set_rex_copied_c80(Object *obj, const char *value,
                                          Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned interval, vector, wrapper, slot, handler, size, callback_slot;
    unsigned callback, wrapper_rom, wrapper_size, vector_rom, arm_pc;
    int consumed = -1;
    int fields = sscanf(value, "%x:%x:%x:%x:%x:%x:%x:%x:%x:%x:%x:%x%n",
        &interval, &vector, &wrapper, &slot, &handler, &size, &callback_slot,
        &callback, &wrapper_rom, &wrapper_size, &vector_rom, &arm_pc, &consumed);

    if (fields != 12 || consumed < 0 || value[consumed] || s->rex_irq_enabled ||
        !interval || vector & 3 || wrapper & 3 || slot & 3 || callback_slot & 3 ||
        handler & 1 || callback & 1 || !size || wrapper_rom & 3 || vector_rom & 3 ||
        arm_pc & 1 || wrapper_size < 4 || wrapper_size > 512 || wrapper_size & 3 ||
        wrapper < 0x03800000 || (uint64_t)wrapper + wrapper_size > 0x03810000) {
        error_setg(errp, "experimental-rex-copied-c80 requires INTERVAL:VECTOR:TCM_WRAPPER:HANDLER_SLOT:HANDLER:SIZE:CALLBACK_SLOT:CALLBACK:WRAPPER_ROM:WRAPPER_SIZE:VECTOR_ROM:ARM_PC");
        return;
    }
    s->rex_irq_status_address = 0x03000c80;
    s->rex_irq_enable_address = 0x03000c94;
    s->rex_irq_arm_address = 0x030007a0;
    s->rex_irq_mask = 0x200;
    s->rex_irq_interval = interval;
    s->rex_irq_vector_target = vector;
    s->rex_irq_wrapper_address = wrapper;
    s->rex_irq_handler_slot = slot;
    s->rex_irq_handler_address = handler;
    s->rex_irq_handler_size = size;
    s->rex_irq_callback_slot = callback_slot;
    s->rex_irq_callback_address = callback;
    s->rex_irq_wrapper_rom = wrapper_rom;
    s->rex_irq_wrapper_size = wrapper_size;
    s->rex_irq_vector_rom = vector_rom;
    s->rex_irq_halfword_arm_pc = arm_pc;
    s->rex_irq_controller_size = MSM5XXX_POC_REX_C80_CONTROLLER_SIZE;
    s->rex_irq_bank_count = 2;
    s->rex_irq_gate_status = MSM5XXX_POC_REX_GATE_VECTOR_WAIT;
    s->rex_irq_enabled = s->rex_irq_c80 = s->rex_irq_copied = true;
}
/* split-source-end: bc1ab762ec704fcc */
/* split-source: ba1a8a3fb95dc13a */


char *msm5xxx_poc_get_rex_static_read_consume(Object *obj,
                                                      Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (!s->rex_irq_read_consume) {
        return g_strdup("");
    }
    return g_strdup_printf(
        "%x:%x:%x:%x:%x:%x:%x:%x:%x:%x:%x:%x",
        s->rex_irq_status_address, s->rex_irq_enable_address,
        s->rex_irq_arm_address, s->rex_irq_mask, s->rex_irq_interval,
        s->rex_irq_vector_target, s->rex_irq_wrapper_address,
        s->rex_irq_handler_slot, s->rex_irq_handler_address,
        s->rex_irq_handler_size, s->rex_irq_callback_slot,
        s->rex_irq_callback_address
    );
}
/* split-source-end: ba1a8a3fb95dc13a */
/* split-source: 428f824f81b00f99 */


void msm5xxx_poc_set_rex_static_read_consume(
    Object *obj, const char *value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned status, enable, arm, mask, interval, vector_target, wrapper;
    unsigned handler_slot, handler, handler_size, callback_slot, callback;
    char trailing;

    if (sscanf(value, "%x:%x:%x:%x:%x:%x:%x:%x:%x:%x:%x:%x%c",
               &status, &enable, &arm, &mask, &interval, &vector_target,
               &wrapper, &handler_slot, &handler, &handler_size,
               &callback_slot, &callback, &trailing) != 12 ||
            s->rex_irq_enabled || status != 0x03000620 ||
            enable != status + 8 || arm != 0x030006e0 ||
            status + MSM5XXX_POC_REX_CONTROLLER_SIZE >
                MSM5XXX_POC_MSM_BASE + MSM5XXX_POC_MSM_SIZE ||
            mask != 0x0200 || !interval || vector_target & 3 || wrapper & 3 ||
            handler & 1 || handler_size == 0 || callback & 1 ||
            handler_slot & 3 || callback_slot & 3) {
        error_setg(
            errp,
            "rex-static-read-consume must be "
            "STATUS:ENABLE:ARM:MASK:INTERVAL:VECTOR_TARGET:WRAPPER:"
            "HANDLER_SLOT:HANDLER:HANDLER_SIZE:CALLBACK_SLOT:CALLBACK"
        );
        return;
    }
    s->rex_irq_status_address = status;
    s->rex_irq_enable_address = enable;
    s->rex_irq_arm_address = arm;
    s->rex_irq_mask = mask;
    s->rex_irq_interval = interval;
    s->rex_irq_vector_target = vector_target;
    s->rex_irq_wrapper_address = wrapper;
    s->rex_irq_handler_slot = handler_slot;
    s->rex_irq_handler_address = handler;
    s->rex_irq_handler_size = handler_size;
    s->rex_irq_callback_slot = callback_slot;
    s->rex_irq_callback_address = callback;
    s->rex_irq_controller_size = MSM5XXX_POC_REX_CONTROLLER_SIZE;
    s->rex_irq_bank_count = 2;
    s->rex_irq_gate_status = MSM5XXX_POC_REX_GATE_VECTOR_WAIT;
    s->rex_irq_read_consume = true;
    s->rex_irq_c80 = true;
    s->rex_irq_enabled = true;
}
/* split-source-end: 428f824f81b00f99 */
/* split-source: 7b18c72014d8f8e6 */


void msm5xxx_poc_get_watchdog_register(Object *obj, Visitor *v,
    const char *name, void *opaque, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    visit_type_uint32(v, name, &s->watchdog_register, errp);
}
/* split-source-end: 7b18c72014d8f8e6 */
/* split-source: f643073363955431 */


void msm5xxx_poc_set_watchdog_register(Object *obj, Visitor *v,
    const char *name, void *opaque, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    visit_type_uint32(v, name, &s->watchdog_register, errp);
}
/* split-source-end: f643073363955431 */
/* split-source: 9520e37310c7dc47 */


void msm5xxx_poc_get_watchdog_mask(Object *obj, Visitor *v,
    const char *name, void *opaque, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    visit_type_uint32(v, name, &s->watchdog_mask, errp);
}
/* split-source-end: 9520e37310c7dc47 */
/* split-source: f27367cfead52771 */


void msm5xxx_poc_set_watchdog_mask(Object *obj, Visitor *v,
    const char *name, void *opaque, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    visit_type_uint32(v, name, &s->watchdog_mask, errp);
}
/* split-source-end: f27367cfead52771 */
/* split-source: e9e3aa7eebf585fe */


void msm5xxx_poc_get_watchdog_timeout_ms(Object *obj, Visitor *v,
    const char *name, void *opaque, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    visit_type_uint32(v, name, &s->watchdog_timeout_ms, errp);
}
/* split-source-end: e9e3aa7eebf585fe */
/* split-source: 2c477070f5fe5475 */


void msm5xxx_poc_set_watchdog_timeout_ms(Object *obj, Visitor *v,
    const char *name, void *opaque, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    visit_type_uint32(v, name, &s->watchdog_timeout_ms, errp);
}
/* split-source-end: 2c477070f5fe5475 */

