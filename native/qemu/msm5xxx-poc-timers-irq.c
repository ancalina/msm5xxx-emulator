#include "msm5xxx-poc-internal.h"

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
/* split-source: 082247f96d5d2676 */


static uint64_t msm5xxx_poc_watchdog_read(void *opaque, hwaddr offset,
                                          unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    if (offset || size != 1) {
        return 0;
    }
    return s->watchdog_backing;
}
/* split-source-end: 082247f96d5d2676 */
/* split-source: 6100b247f6a84f1a */


static void msm5xxx_poc_watchdog_write(void *opaque, hwaddr offset,
                                       uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    if (offset || size != 1) {
        return;
    }
    msm5xxx_poc_watchdog_pulse(s, value);
}
/* split-source-end: 6100b247f6a84f1a */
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
/* split-source: cc29741e2dbb306f */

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
    if (s->rex_irq_byte_armed) {
        uint8_t loaded[256], original[256];
        for (uint32_t offset = 0; offset < s->rex_irq_handler_size; ) {
            unsigned count = s->rex_irq_handler_size - offset;

            if (count > sizeof(loaded)) {
                count = sizeof(loaded);
            }
            cpu_physical_memory_read(s->rex_irq_handler_address + offset,
                                     loaded, count);
            cpu_physical_memory_read(s->rex_irq_handler_rom + offset,
                                     original, count);
            if (memcmp(loaded, original, count)) {
                s->rex_irq_gate_status = MSM5XXX_POC_REX_GATE_HANDLER_WAIT;
                return false;
            }
            offset += count;
        }
    }
    s->rex_irq_route_active = true;
    s->rex_irq_gate_status = MSM5XXX_POC_REX_GATE_ACCEPTED;
    return true;
}
/* split-source-end: cc29741e2dbb306f */
/* split-source: 7518b74163a24d40 */


void msm5xxx_poc_rex_irq_update(MSM5xxxPOCMachineState *s)
{
    if (msm5xxx_poc_chip_irq_active()) {
        msm5xxx_poc_chip_irq_merge_legacy();
        return;
    }
    hwaddr offset = s->rex_irq_enable_address - s->rex_irq_status_address;
    uint16_t enabled = msm5xxx_poc_backing_read(
        s->rex_irq_backing, offset, 2
    );
    bool level = (!s->rex_irq_c80 || s->rex_irq_route_active) &&
                 enabled & s->rex_irq_pending[0];

    unsigned family_enable;
    bool family = msm5xxx_irq_layout(s->rex_irq_status_address,
                                     s->rex_irq_bank_count,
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
/* split-source-end: 7518b74163a24d40 */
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
/* split-source: ec19e3f241fa30af */


void msm5xxx_poc_rex_irq_tick(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);

    if (!s->rex_irq_armed || s->rex_irq_pending[0] & s->rex_irq_mask) {
        return;
    }
    if (s->rex_irq_c80 && !s->rex_irq_route_active) {
        msm5xxx_poc_rex_static_gate(s);
        s->rex_irq_next = now + s->rex_irq_interval;
        msm5xxx_poc_rex_irq_schedule(s);
        return;
    }
    s->rex_irq_pending[0] |= s->rex_irq_mask;
    s->rex_irq_ticks++;
    s->rex_irq_next = now + s->rex_irq_interval;
    msm5xxx_poc_ma5_irq_update(s);
    msm5xxx_poc_rex_irq_update(s);
}
/* split-source-end: ec19e3f241fa30af */
/* split-source: 52f74769dc88e92b */


static const hwaddr msm5xxx_poc_rex_irq_status_offsets[] = {
    0, 4, 0x30,
};
/* split-source-end: 52f74769dc88e92b */
/* split-source: 8dbe370445a713bd */


static uint64_t msm5xxx_poc_rex_irq_read(void *opaque, hwaddr offset,
                                         unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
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
    for (i = 0; i < s->rex_irq_bank_count; i++) {
        msm5xxx_poc_backing_write(
            s->rex_irq_backing, msm5xxx_poc_rex_irq_status_offsets[i],
            s->rex_irq_pending[i], 2
        );
    }
    return msm5xxx_poc_backing_read(s->rex_irq_backing, offset, size);
}
/* split-source-end: 8dbe370445a713bd */
/* split-source: 3d7bb627a2d004f9 */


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
    if (s->gpio_input_edge_irq_enabled && offset == 8 && size == 2) {
        /* GPIO0 status is W1C; preserve the other bits' existing behavior. */
        value = msm5xxx_poc_fold_gpio_ack(s->rex_irq_backing[8], value);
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
/* split-source-end: 3d7bb627a2d004f9 */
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
/* split-source: 75be0c3cb98aa47c */


static uint64_t msm5xxx_poc_byte_timer_arm_read(void *opaque, hwaddr offset,
                                            unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    return msm5xxx_poc_backing_read(memory_region_get_ram_ptr(&s->msm),
                                   0x7a0 + offset, size);
}
/* split-source-end: 75be0c3cb98aa47c */
/* split-source: 5796c8fbe36ca028 */


static void msm5xxx_poc_byte_timer_arm_write(void *opaque, hwaddr offset,
                                         uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    msm5xxx_poc_backing_write(memory_region_get_ram_ptr(&s->msm),
                             0x7a0 + offset, value, size);
    memory_region_set_dirty(&s->msm, 0x7a0 + offset, size);
    if (offset || size != 1) {
        return;
    }
    if ((uint8_t)value != 2) {
        s->rex_irq_armed = false;
        timer_del(s->rex_irq_timer);
        return;
    }
    s->rex_irq_armed = true;
    s->rex_irq_next = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) +
                      s->rex_irq_interval;
    msm5xxx_poc_rex_irq_schedule(s);
}
/* split-source-end: 5796c8fbe36ca028 */
/* split-source: d4a63d88ec131b75 */


const MemoryRegionOps msm5xxx_poc_byte_timer_arm_ops = {
    .read = msm5xxx_poc_byte_timer_arm_read,
    .write = msm5xxx_poc_byte_timer_arm_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
};
/* split-source-end: d4a63d88ec131b75 */
/* split-source: b32c04b311f8b0bd */


static uint64_t msm5xxx_poc_rex_copied_arm_read(void *opaque, hwaddr offset,
                                                unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    return msm5xxx_poc_backing_read(memory_region_get_ram_ptr(&s->msm),
                                   0x7a0 + offset, size);
}
/* split-source-end: b32c04b311f8b0bd */
/* split-source: 50e5681a3fe310b9 */


static void msm5xxx_poc_rex_copied_arm_write(void *opaque, hwaddr offset,
                                           uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    msm5xxx_poc_backing_write(memory_region_get_ram_ptr(&s->msm),
                             0x7a0 + offset, value, size);
    memory_region_set_dirty(&s->msm, 0x7a0 + offset, size);
    if (offset || size != 2 || value != 2 || s->rex_irq_armed) {
        return;
    }
    s->rex_irq_armed = true;
    s->rex_irq_next = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) +
                      s->rex_irq_interval;
    msm5xxx_poc_rex_irq_schedule(s);
}
/* split-source-end: 50e5681a3fe310b9 */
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
/* split-source: 701b1851af0bb713 */




bool msm5xxx_poc_radio_irq_gate(MSM5xxxPOCMachineState *s)
{
    return s->rex_irq_enabled && !s->rex_irq_c80 &&
           s->rex_irq_bank_count == 2 &&
           s->rex_irq_status_address == 0x03000620 &&
           s->rex_irq_enable_address == 0x03000628 &&
           s->searcher_irq_mask && s->searcher_irq_mask <= UINT16_MAX &&
           !(s->searcher_irq_mask & (s->searcher_irq_mask - 1));
}
/* split-source-end: 701b1851af0bb713 */
/* split-source: 9d7081e0b659608c */


static uint64_t msm5xxx_poc_combiner_position_read(void *opaque, hwaddr offset,
                                                 unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint32_t mask;

    msm5xxx_poc_decoder_register_access_record(s, 0x030000f4 + offset,
                                                size, false);
    if (size == 1 && (offset == 4 || offset == 8) &&
        s->combiner_position_latched &&
        (s->decoder_register_model ? s->decoder_init_active :
         msm5xxx_poc_decoder_sync_gate(s, &mask))) {
        return (s->combiner_position_snapshot >> (offset == 8 ? 8 : 0)) & 255;
    }
    return msm5xxx_poc_backing_read(memory_region_get_ram_ptr(&s->msm),
                                   0xf4 + offset, size);
}
/* split-source-end: 9d7081e0b659608c */
/* split-source: 54693a82e92ca450 */


static void msm5xxx_poc_combiner_position_write(void *opaque, hwaddr offset,
                                               uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint32_t mask;
    uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);

    msm5xxx_poc_decoder_register_access_record(s, 0x030000f4 + offset,
                                                size, true);
    msm5xxx_poc_backing_write(memory_region_get_ram_ptr(&s->msm),
                              0xf4 + offset, value, size);
    if (!offset) {
        s->combiner_position_latched = false;
        if (size == 1 && value == 0 && s->decoder_init_active &&
            now >= s->decoder_sync_epoch &&
            (s->decoder_register_model ||
             msm5xxx_poc_decoder_sync_gate(s, &mask))) {
            /* shortcut: shared ideal epoch, calibrate when TT/SLAM timing is measured. */
            s->combiner_position_snapshot = msm5xxx_combiner_position(now - s->decoder_sync_epoch);
            s->combiner_position_latched = true;
            s->combiner_position_latches++;
        }
    }
}
/* split-source-end: 54693a82e92ca450 */
/* split-source: 5e3bde25078a99f8 */


const MemoryRegionOps msm5xxx_poc_combiner_position_ops = {
    .read = msm5xxx_poc_combiner_position_read,
    .write = msm5xxx_poc_combiner_position_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1, .valid.max_access_size = 4,
    .impl.min_access_size = 1, .impl.max_access_size = 4,
};
/* split-source-end: 5e3bde25078a99f8 */
/* split-source: abfe009ec56b3ba3 */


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
        (!msm5xxx_poc_thumb_literal(s, p[0] - 12, 1, s->legacy_masks_q) &&
         (p[7] || !msm5xxx_poc_thumb_literal(s, p[0] - 14, 1, s->legacy_masks_q))) ||
        !msm5xxx_poc_thumb_literal(s, p[1], p[7] ? 1 : 3, 0x030002a0) ||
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
    if (!p[7]) {
        /* Two halfword reads from +1c, followed by the indexed pair stores. */
        if (lduw_le_p(consumer + 2) != 0x3b20 ||
            lduw_le_p(consumer + 4) != 0x8b99 || lduw_le_p(consumer + 6) != 0x8b9b ||
            lduw_le_p(consumer + 8) != 0x0055 || lduw_le_p(consumer + 10) != 0x182d ||
            lduw_le_p(consumer + 12) != 0x8729 || lduw_le_p(consumer + 14) != 0x862b ||
            !msm5xxx_poc_thumb_literal(s, p[8], 1, 0x03000040)) {
            return false;
        }
    } else if (lduw_le_p(consumer + 2) != 0x3920 ||
               lduw_le_p(consumer + 4) != 0x8b8d || lduw_le_p(consumer + 6) != 0x8b8b ||
               lduw_le_p(consumer + 18) != 0x870d || lduw_le_p(consumer + 20) != 0x860b) {
        return false;
    }
    if (lduw_le_p(writer + 2) != 0x3920 || lduw_le_p(decoder + 4) != 0x2100 || lduw_le_p(decoder + 6) != 0x8311 ||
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
    if ((!p[7] && lduw_le_p(pll + 4) != 0x7008) ||
        (p[7] == 24 && (lduw_le_p(pll) != 0x2701 ||
                        lduw_le_p(pll + 2) != 0x05ff ||
                        lduw_le_p(pll + 4) != 0x0b3e)) ||
        (p[7] == 0x118 && !msm5xxx_poc_legacy_low24_gate(s, p[8], &descriptor)) ||
        (p[7] == 22 && (lduw_le_p(pll) != 0xb5ff ||
                        lduw_le_p(pll + 2) != 0x1c07 ||
                        lduw_le_p(pll + 4) != 0x2001)) ||
        (p[7] && p[7] != 22 && p[7] != 24 && p[7] != 0x118)) {
        return false;
    }
    s->legacy_profile_valid = true;
    return msm5xxx_poc_legacy_fifo_copy_gate(s, p[4]);
}
/* split-source-end: abfe009ec56b3ba3 */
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
/* split-source: ac4f4864c4eefcee */


void msm5xxx_poc_boot_events_irq(MSM5xxxPOCMachineState *s)
{
    uint32_t pending = msm5xxx_poc_dsp_port_pending(s) |
        (s->boot_rex_pending ? UINT32_C(0x40000000) : 0);
    s->boot_events_irq_level = (pending & msm5xxx_poc_backing_read(
        s->boot_events_backing, 0x914, 4)) ||
        (s->boot_legacy_clock && (s->boot_nand.pending &
         msm5xxx_poc_backing_read(s->boot_events_backing, 0xc98, 4)));
    qemu_set_irq(s->cpu_irq, s->irq_level || s->rex_irq_level ||
                 s->a80_irq_level || s->boot_events_irq_level);
}
/* split-source-end: ac4f4864c4eefcee */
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
/* split-source: 0d377e12379b5cc3 */


char *msm5xxx_poc_get_rex_irq(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (!s->rex_irq_enabled) {
        return g_strdup("");
    }
    return g_strdup_printf("%x:%x:%x:%x:%x", s->rex_irq_status_address,
                           s->rex_irq_enable_address, s->rex_irq_arm_address,
                           s->rex_irq_mask, s->rex_irq_interval);
}
/* split-source-end: 0d377e12379b5cc3 */
/* split-source: 2ab83a6538b8072f */


void msm5xxx_poc_set_rex_irq(Object *obj, const char *value,
                                     Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned status, enable, arm, mask, interval;
    char trailing;

    if (s->rex_irq_enabled ||
            sscanf(value, "%x:%x:%x:%x:%x%c", &status, &enable, &arm,
                   &mask, &interval, &trailing) != 5 ||
            status < MSM5XXX_POC_MSM_BASE || status & 3 ||
            status + MSM5XXX_POC_REX_CONTROLLER_SIZE >
                MSM5XXX_POC_MSM_BASE + MSM5XXX_POC_MSM_SIZE ||
            enable < status || enable + 2 >
                status + MSM5XXX_POC_REX_CONTROLLER_SIZE ||
            arm < MSM5XXX_POC_MSM_BASE ||
            arm >= MSM5XXX_POC_MSM_BASE + MSM5XXX_POC_MSM_SIZE ||
            !mask || mask > UINT16_MAX || mask & (mask - 1) || !interval) {
        error_setg(errp,
                   "rex-irq must be STATUS:ENABLE:ARM:MASK:INTERVAL");
        return;
    }
    s->rex_irq_status_address = status;
    s->rex_irq_enable_address = enable;
    s->rex_irq_arm_address = arm;
    s->rex_irq_mask = mask;
    s->rex_irq_interval = interval;
    s->rex_irq_controller_size = MSM5XXX_POC_REX_CONTROLLER_SIZE;
    s->rex_irq_bank_count = 2;
    s->rex_irq_enabled = true;
}
/* split-source-end: 2ab83a6538b8072f */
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
/* split-source: 8d8793fd337171c2 */


char *msm5xxx_poc_get_rex_byte_armed_c80(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    (void)errp;
    if (!s->rex_irq_byte_armed) {
        return g_strdup("");
    }
    g_autofree char *route = msm5xxx_poc_get_rex_static_c80(obj, errp);
    return g_strdup_printf("%x:%s", s->rex_irq_handler_rom, route);
}
/* split-source-end: 8d8793fd337171c2 */
/* split-source: 95bf6ec0faeb548b */


void msm5xxx_poc_set_rex_byte_armed_c80(Object *obj, const char *value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    const char *field = value;
    const char *route = NULL;
    uint32_t rom = 0;

    /* A ROM source followed by the complete three-bank static route. */
    for (unsigned i = 0; i < 13; i++) {
        size_t digits = strspn(field, "0123456789abcdefABCDEF");

        if (!digits || digits > 8 || field[digits] != (i == 12 ? '\0' : ':') ||
            (i == 12 && strcmp(field, "3"))) {
            error_setg(errp, "rex-byte-armed-c80 requires ROM and three-bank route");
            return;
        }
        if (!i) {
            rom = strtoul(field, NULL, 16);
            route = field + digits + 1;
        }
        field += digits + 1;
    }
    if (s->rex_irq_enabled || (rom & 1)) {
        error_setg(errp, "rex-byte-armed-c80 requires exclusive IRQ and aligned ROM");
        return;
    }
    msm5xxx_poc_set_rex_static_c80(obj, route, errp);
    if (!s->rex_irq_enabled) {
        return;
    }
    s->rex_irq_handler_rom = rom;
    s->rex_irq_arm_address = 0x030007a0;
    s->rex_irq_byte_armed = true;
}
/* split-source-end: 95bf6ec0faeb548b */
/* split-source: abeddc2523c37255 */


char *msm5xxx_poc_get_rex_copied_c80(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    if (!s->rex_irq_copied) {
        return g_strdup("");
    }
    return g_strdup_printf("%x:%x:%x:%x:%x:%x:%x:%x:%x:%x:%x",
        s->rex_irq_interval, s->rex_irq_vector_target,
        s->rex_irq_wrapper_address, s->rex_irq_handler_slot,
        s->rex_irq_handler_address, s->rex_irq_handler_size,
        s->rex_irq_callback_slot, s->rex_irq_callback_address,
        s->rex_irq_wrapper_rom, s->rex_irq_wrapper_size,
        s->rex_irq_vector_rom);
}
/* split-source-end: abeddc2523c37255 */
/* split-source: 21daad25010cfbb1 */


void msm5xxx_poc_set_rex_copied_c80(Object *obj, const char *value,
                                          Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned interval, vector, wrapper, slot, handler, size, callback_slot;
    unsigned callback, wrapper_rom, wrapper_size, vector_rom;
    int consumed = -1;
    int fields = sscanf(value, "%x:%x:%x:%x:%x:%x:%x:%x:%x:%x:%x%n",
        &interval, &vector, &wrapper, &slot, &handler, &size, &callback_slot,
        &callback, &wrapper_rom, &wrapper_size, &vector_rom, &consumed);

    if (fields != 11 || consumed < 0 || value[consumed] || s->rex_irq_enabled ||
        !interval || vector & 3 || wrapper & 3 || slot & 3 || callback_slot & 3 ||
        handler & 1 || callback & 1 || !size || wrapper_rom & 3 || vector_rom & 3 ||
        wrapper_size < 4 || wrapper_size > 512 || wrapper_size & 3 ||
        wrapper < 0x03800000 || (uint64_t)wrapper + wrapper_size > 0x03810000) {
        error_setg(errp, "experimental-rex-copied-c80 requires INTERVAL:VECTOR:TCM_WRAPPER:HANDLER_SLOT:HANDLER:SIZE:CALLBACK_SLOT:CALLBACK:WRAPPER_ROM:WRAPPER_SIZE:VECTOR_ROM");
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
    s->rex_irq_controller_size = MSM5XXX_POC_REX_C80_CONTROLLER_SIZE;
    s->rex_irq_bank_count = 2;
    s->rex_irq_gate_status = MSM5XXX_POC_REX_GATE_VECTOR_WAIT;
    s->rex_irq_enabled = s->rex_irq_c80 = s->rex_irq_copied = true;
}
/* split-source-end: 21daad25010cfbb1 */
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
/* split-source: 89111869cb75b594 */


static void verification_pause(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;

    /* Keep idle icount warp at the deadline until a vCPU stop is handled. */
    timer_mod(s->verification_pause_timer,
              qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 1);
    vm_stop(RUN_STATE_PAUSED);
    if (!runstate_is_running()) {
        timer_del(s->verification_pause_timer);
    }
    msm5xxx_poc_audio_verification_flush(s);
    if (s->lcd_trace_timer) {
        msm5xxx_poc_lcd_trace_flush(s);
    }
}
/* split-source-end: 89111869cb75b594 */
/* split-source: 622cdb312949752b */


char *get_verification_pause(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    return g_strdup_printf("%" PRId64, s->verification_pause_ns);
}
/* split-source-end: 622cdb312949752b */
/* split-source: 32f20fa5ca5b5313 */


void set_verification_pause(Object *obj, const char *value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    int64_t deadline;

    if (qemu_strtoi64(value, NULL, 10, &deadline) || deadline > INT64_MAX - 64 ||
        deadline <= qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL)) {
        error_setg(errp, "virtual pause deadline must be a future nanosecond time");
        return;
    }
    if (!s->verification_pause_timer) {
        s->verification_pause_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL,
                                                    verification_pause, s);
    }
    s->verification_pause_ns = deadline;
    timer_mod(s->verification_pause_timer, deadline);
}
/* split-source-end: 32f20fa5ca5b5313 */
