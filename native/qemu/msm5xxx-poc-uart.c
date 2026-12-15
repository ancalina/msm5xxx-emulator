#include "msm5xxx-poc-internal.h"

static void msm5xxx_poc_uart_console_reject(MSM5xxxPOCMachineState *s,
                                           const char *reason);
static MemTxResult msm5xxx_poc_uart_console_forward(
    MSM5xxxPOCMachineState *s, hwaddr offset, uint64_t *value,
    unsigned size, MemTxAttrs attrs, bool write);
static MemTxResult msm5xxx_poc_uart_console_mirror(
    MSM5xxxPOCMachineState *s, hwaddr offset, uint64_t value,
    unsigned size, MemTxAttrs attrs);
static uint8_t msm5xxx_poc_uart_console_isr(MSM5xxxPOCMachineState *s);
static MemTxResult msm5xxx_poc_uart_register_file_read(void *opaque,
    hwaddr offset, uint64_t *value, unsigned size, MemTxAttrs attrs);
static MemTxResult msm5xxx_poc_uart_register_file_write(void *opaque,
    hwaddr offset, uint64_t value, unsigned size, MemTxAttrs attrs);
static MemTxResult msm5xxx_poc_uart_console_read_fixed(void *opaque, hwaddr offset,
                                                uint64_t *value, unsigned size,
                                                MemTxAttrs attrs);
static MemTxResult msm5xxx_poc_uart_console_write_fixed(void *opaque, hwaddr offset,
                                                 uint64_t value, unsigned size,
                                                 MemTxAttrs attrs);
static bool msm5xxx_poc_uart_console_probe_next(
    MSM5xxxPOCMachineState *s, hwaddr offset, uint64_t value, unsigned size,
    uint8_t *stage, uint8_t *step, uint8_t *drains, bool *lf);
static bool msm5xxx_poc_uart_rearm_guest(MSM5xxxPOCMachineState *s);
static bool msm5xxx_poc_uart_rearm_context(MSM5xxxPOCMachineState *s,
                                           unsigned index, uint32_t lr);
static void msm5xxx_poc_uart_rearm_observe(MSM5xxxPOCMachineState *s,
                                          hwaddr offset, uint64_t value,
                                          unsigned size);
static MemTxResult msm5xxx_poc_uart_rearm_read(void *opaque, hwaddr offset,
                                              uint64_t *value, unsigned size,
                                              MemTxAttrs attrs);
static MemTxResult msm5xxx_poc_uart_rearm_write(void *opaque, hwaddr offset,
                                               uint64_t value, unsigned size,
                                               MemTxAttrs attrs);
static MemTxResult msm5xxx_poc_uart_pending_forward(MSM5xxxPOCMachineState *s,
    hwaddr offset, uint64_t *value, unsigned size, MemTxAttrs attrs, bool write);
static MemTxResult msm5xxx_poc_uart_console_read(void *opaque, hwaddr offset,
                                                uint64_t *value, unsigned size,
                                                MemTxAttrs attrs);
static MemTxResult msm5xxx_poc_uart_console_write(void *opaque, hwaddr offset,
                                                 uint64_t value, unsigned size,
                                                 MemTxAttrs attrs);
static uint64_t msm5xxx_poc_uart2_tx_ready_read(void *opaque, hwaddr offset,
                                               unsigned size);
static void msm5xxx_poc_uart2_tx_ready_write(void *opaque, hwaddr offset,
                                            uint64_t value, unsigned size);
static uint64_t msm5xxx_poc_external_uart_read(void *opaque, hwaddr offset,
                                               unsigned size);
static void msm5xxx_poc_external_uart_write(void *opaque, hwaddr offset,
                                            uint64_t value, unsigned size);
static bool msm5xxx_poc_parse_uart2_tx_ready(const char *value, uint32_t *pc);
/* split-source: f119c596c03bbbf6 */


/* Provisional isolated console: synchronous null TX sink, no physical baud,
 * FIFO depth, RX input or interrupt delivery is inferred. */
void msm5xxx_poc_uart_console_reset(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;

    s->uart_console_rearm_step = s->uart_console_rearm_ready = 0;
    s->uart_console_rearm_pending = false;
    s->uart_console_rearms = 0;
    if (s->uart_console_rearm_mapped) {
        memory_region_set_enabled(&s->uart_console_rearm_region, false);
    }
    msm5xxx_uart_reset(&s->uart_registers);
    s->uart_registers_last_ns = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    s->uart_console_rejected = false;
    s->uart_console_initialized = false;
    s->uart_console_tx_enabled = s->uart_console_rx_enabled = false;
    s->uart_console_empty = true;
    s->uart_console_config = s->uart_console_cr_step = 0;
    s->uart_console_mr1 = s->uart_console_mr2 = s->uart_console_csr = 0;
    s->uart_console_ipr = 0;
    s->uart_console_imr = s->uart_console_tfwr = s->uart_console_rfwr = 0;
    s->uart_console_accepted = 0;
    s->uart_console_last_byte = 0;
    s->uart_console_reject_reason = NULL;
    if (s->uart_console_probe_enabled) {
        s->uart_console_probe_stage = s->uart_console_probe_step = 0;
        s->uart_console_probe_drains = 0;
        s->uart_console_probe_lf = s->uart_console_probe_rx_empty = false;
        s->uart_console_expected_csr = 0xff;
    }
    if (s->uart_console_mapped) {
        memory_region_set_enabled(&s->uart_console_region, true);
    }
}
/* split-source-end: f119c596c03bbbf6 */
/* split-source: 759758ed660af8e2 */


static void msm5xxx_poc_uart_console_reject(MSM5xxxPOCMachineState *s,
                                           const char *reason)
{
    s->uart_console_rejected = true;
    s->uart_console_reject_reason = reason;
    /* Disable only this overlay before replaying the original bus access. */
    memory_region_set_enabled(&s->uart_console_region, false);
    if (s->uart_console_rearm_enabled) {
        s->uart_console_rearm_step = s->uart_console_rearm_ready = 0;
        s->uart_console_rearm_pending = false;
        if (s->uart_console_rearm_mapped) {
            memory_region_set_enabled(&s->uart_console_rearm_region, true);
        }
    }
}
/* split-source-end: 759758ed660af8e2 */
/* split-source: 6df49b633eca69cd */


static MemTxResult msm5xxx_poc_uart_console_forward(
    MSM5xxxPOCMachineState *s, hwaddr offset, uint64_t *value,
    unsigned size, MemTxAttrs attrs, bool write)
{
    uint8_t bytes[8] = {0};
    MemTxResult result;

    if (!size || size > sizeof(bytes)) {
        return MEMTX_ERROR;
    }
    if (write) {
        msm5xxx_poc_backing_write(bytes, 0, *value, size);
        return address_space_write(&address_space_memory,
                                   (hwaddr)s->uart_console_base + offset,
                                   attrs, bytes, size);
    }
    result = address_space_read(&address_space_memory,
                                (hwaddr)s->uart_console_base + offset,
                                attrs, bytes, size);
    if (result == MEMTX_OK) {
        *value = msm5xxx_poc_backing_read(bytes, 0, size);
    }
    return result;
}
/* split-source-end: 6df49b633eca69cd */
/* split-source: c665d2f653fdb108 */


static MemTxResult msm5xxx_poc_uart_console_mirror(
    MSM5xxxPOCMachineState *s, hwaddr offset, uint64_t value,
    unsigned size, MemTxAttrs attrs)
{
    MemoryRegionSection section;
    MemTxResult result;
    bool passive;

    memory_region_set_enabled(&s->uart_console_region, false);
    section = memory_region_find(get_system_memory(),
                                  (hwaddr)s->uart_console_base + offset, size);
    passive = (section.mr == &s->msm ||
               (offset == 8 && size == 1 && section.mr == &s->ready_status &&
                s->ready_status_address == s->uart_console_base + offset)) &&
              int128_ge(section.size, int128_make64(size));
    if (section.mr) {
        memory_region_unref(section.mr);
    }
    if (!passive) {
        msm5xxx_poc_uart_console_reject(s, "unsupported-passive-underlay");
        return msm5xxx_poc_uart_console_forward(s, offset, &value, size, attrs, true);
    }
    result = msm5xxx_poc_uart_console_forward(s, offset, &value, size, attrs, true);
    if (result != MEMTX_OK) {
        msm5xxx_poc_uart_console_reject(s, "passive-underlay-write-error");
        return result;
    }
    memory_region_set_enabled(&s->uart_console_region, true);
    return MEMTX_OK;
}
/* split-source-end: c665d2f653fdb108 */
/* split-source: e0760e643fac6c4e */


static uint8_t msm5xxx_poc_uart_console_isr(MSM5xxxPOCMachineState *s)
{
    unsigned pending = !s->uart_console_empty;

    return s->uart_console_tx_enabled && s->uart_console_empty &&
           pending <= s->uart_console_tfwr ? 1 : 0;
}
/* split-source-end: e0760e643fac6c4e */
/* split-source: 8312cde253da2bd3 */


/* The register-file dialect owns occupancy and baud-clock transitions. */
void msm5xxx_poc_uart_register_file_advance(MSM5xxxPOCMachineState *s)
{
    uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    msm5xxx_uart_advance(&s->uart_registers, now - s->uart_registers_last_ns);
    s->uart_registers_last_ns = now;
    s->uart_console_empty = !s->uart_registers.tx_count && !s->uart_registers.tx_busy;
    s->uart_console_tx_enabled = s->uart_registers.tx_enabled;
    s->uart_console_rx_enabled = s->uart_registers.rx_enabled;
    s->uart_console_initialized = s->uart_console_tx_enabled || s->uart_console_rx_enabled;
    s->uart_console_csr = s->uart_registers.csr;
    s->uart_console_ipr = s->uart_registers.ipr;
}
/* split-source-end: 8312cde253da2bd3 */
/* split-source: ef273f2e324cd0af */


static MemTxResult msm5xxx_poc_uart_register_file_read(void *opaque,
    hwaddr offset, uint64_t *value, unsigned size, MemTxAttrs attrs)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint16_t data;
    if (s->uart_console_rejected) {
        return msm5xxx_poc_uart_console_forward(s, offset, value, size, attrs, false);
    }
    if ((size != 1 && size != 2 && size != 4) || offset & 3 || offset > 0x34) {
        goto reject;
    }
    msm5xxx_poc_uart_register_file_advance(s);
    if (!msm5xxx_uart_read(&s->uart_registers, offset, &data)) {
        goto reject;
    }
    *value = data & (size == 1 ? UINT8_MAX : UINT16_MAX);
    return MEMTX_OK;
reject:
    msm5xxx_poc_uart_console_reject(s, "unsupported-register-file-read");
    return msm5xxx_poc_uart_console_forward(s, offset, value, size, attrs, false);
}
/* split-source-end: ef273f2e324cd0af */
/* split-source: 52750ffa69a32956 */


static MemTxResult msm5xxx_poc_uart_register_file_write(void *opaque,
    hwaddr offset, uint64_t value, unsigned size, MemTxAttrs attrs)
{
    MSM5xxxPOCMachineState *s = opaque;
    MemTxResult result;
    if (s->uart_console_rejected) {
        return msm5xxx_poc_uart_console_forward(s, offset, &value, size, attrs, true);
    }
    if ((size != 1 && size != 2 && size != 4) || offset & 3 || offset > 0x34 ||
        value > UINT16_MAX || (size == 1 && value > UINT8_MAX)) {
        goto reject;
    }
    msm5xxx_poc_uart_register_file_advance(s);
    if (!msm5xxx_uart_write(&s->uart_registers, offset, value)) {
        goto reject;
    }
    if (offset != 0x10 && offset != 0xc) {
        result = msm5xxx_poc_uart_console_mirror(s, offset, value,
            offset == 8 && size == 4 ? 1 : size, attrs);
        if (result != MEMTX_OK || s->uart_console_rejected) {
            return result;
        }
    }
    if (offset == 0xc) {
        s->uart_console_last_byte = value;
        if (s->uart_console_accepted != UINT64_MAX) s->uart_console_accepted++;
    }
    msm5xxx_poc_uart_register_file_advance(s);
    return MEMTX_OK;
reject:
    msm5xxx_poc_uart_console_reject(s, "unsupported-register-file-write");
    return msm5xxx_poc_uart_console_forward(s, offset, &value, size, attrs, true);
}
/* split-source-end: 52750ffa69a32956 */
/* split-source: a5c3abb0775c3198 */


static MemTxResult msm5xxx_poc_uart_console_read_fixed(void *opaque, hwaddr offset,
                                                uint64_t *value, unsigned size,
                                                MemTxAttrs attrs)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (s->uart_console_register_file) {
        return msm5xxx_poc_uart_register_file_read(opaque, offset, value, size, attrs);
    }
    if (s->uart_console_rejected) {
        return msm5xxx_poc_uart_console_forward(s, offset, value, size, attrs, false);
    }
    if (offset == 0 && size == s->uart_console_register_width) {
        *value = s->uart_console_mr1;
    } else if (offset == 4 && size == 1) {
        *value = s->uart_console_mr2;
    } else if (offset == 8 && size == 1) {
        *value = (s->uart_console_empty ? 8 : 0) |
                 (s->uart_console_tx_enabled && s->uart_console_empty ? 4 : 0);
    } else if (offset == 0x0c && size == 1) {
        *value = 0; /* The isolated console has no RX source. */
    } else if (offset == 0x10 && size == 1) {
        *value = msm5xxx_poc_uart_console_isr(s) & s->uart_console_imr;
    } else if (offset == 0x14 && size == 1) {
        *value = msm5xxx_poc_uart_console_isr(s);
    } else if (offset == 0x1c && size == s->uart_console_tfwr_width &&
               s->uart_console_tfwr_width == s->uart_console_register_width) {
        *value = s->uart_console_tfwr;
    } else if (offset == 0x20 && size == s->uart_console_register_width) {
        *value = s->uart_console_rfwr;
    } else {
        msm5xxx_poc_uart_console_reject(s, "unsupported-read-width-or-register");
        return msm5xxx_poc_uart_console_forward(s, offset, value, size, attrs, false);
    }
    return MEMTX_OK;
}
/* split-source-end: a5c3abb0775c3198 */
/* split-source: 3f30078f6d7cae65 */


static MemTxResult msm5xxx_poc_uart_console_write_fixed(void *opaque, hwaddr offset,
                                                 uint64_t value, unsigned size,
                                                 MemTxAttrs attrs)
{
    MSM5xxxPOCMachineState *s = opaque;
    static const uint8_t init_cr[] = {0x30, 0x10, 0x10, 0x20, 0x20, 1, 4};
    const char *reason = "unsupported-config-width-or-register";
    uint8_t *byte_latch = NULL;
    uint16_t *wide_latch = NULL;
    unsigned config_bit = 0;
    unsigned control_width = s->uart_console_halfword_controls ? 2 : 1;

    if (s->uart_console_register_file) {
        return msm5xxx_poc_uart_register_file_write(opaque, offset, value, size, attrs);
    }
    if (s->uart_console_rejected) {
        return msm5xxx_poc_uart_console_forward(s, offset, &value, size, attrs, true);
    }
    if (offset == 0 && size == s->uart_console_register_width && value == 0) {
        wide_latch = &s->uart_console_mr1;
        config_bit = 1;
    } else if (offset == 4 && size == control_width && value == 0x34) {
        byte_latch = &s->uart_console_mr2;
        config_bit = 2;
    } else if (offset == 8 && size == control_width && value == s->uart_console_expected_csr) {
        byte_latch = &s->uart_console_csr;
        config_bit = 4;
    } else if (offset == 0x14 && size == control_width && value == 0) {
        byte_latch = &s->uart_console_imr;
        config_bit = 8;
    } else if (offset == 0x1c && size == s->uart_console_tfwr_width && value == 30) {
        wide_latch = &s->uart_console_tfwr;
        config_bit = 16;
    } else if (offset == 0x20 && size == s->uart_console_register_width && value == 0) {
        wide_latch = &s->uart_console_rfwr;
        config_bit = 32;
    } else if (offset == 0x10 && size == control_width &&
               (value == 0x10 || value == 0x20 || value == 0x30 ||
                value == 1 || value == 4)) {
        if (!s->uart_console_initialized) {
            if (s->uart_console_config == 63) {
                if (s->uart_console_cr_step >= sizeof(init_cr) ||
                    value != init_cr[s->uart_console_cr_step]) {
                    reason = "unsupported-init-control-order";
                    goto reject;
                }
                s->uart_console_cr_step++;
                s->uart_console_initialized =
                    s->uart_console_cr_step == sizeof(init_cr);
            } else if (value == 1 || value == 4) {
                reason = "enable-before-complete-config";
                goto reject;
            }
        }
        if (value == 0x20) {
            s->uart_console_empty = true;
        } else if (value == 1) {
            s->uart_console_rx_enabled = true;
        } else if (value == 4) {
            s->uart_console_tx_enabled = true;
        }
    } else if (offset == 0x0c && size == control_width && value <= UINT8_MAX) {
        if (!s->uart_console_initialized || !s->uart_console_tx_enabled ||
            !s->uart_console_empty) {
            reason = "tx-before-initialized-capacity";
            goto reject;
        }
        s->uart_console_empty = false;
        s->uart_console_last_byte = value;
        if (s->uart_console_accepted != UINT64_MAX) {
            s->uart_console_accepted++;
        }
        /* Acceptance by the provisional synchronous sink completes this byte. */
        s->uart_console_empty = true;
    } else {
        goto reject;
    }
    if (config_bit) {
        MemTxResult result = msm5xxx_poc_uart_console_mirror(s, offset, value,
                                                           size, attrs);

        if (result != MEMTX_OK || s->uart_console_rejected) {
            return result;
        }
        if (byte_latch) {
            *byte_latch = value;
        } else {
            *wide_latch = value;
        }
        s->uart_console_config |= config_bit;
    }
    return MEMTX_OK;

reject:
    msm5xxx_poc_uart_console_reject(s, reason);
    return msm5xxx_poc_uart_console_forward(s, offset, &value, size, attrs, true);
}
/* split-source-end: 3f30078f6d7cae65 */
/* split-source: a5e6ecddb3b815d2 */




/* Finite FF/DD or FF/CC/99 source initialization. Existing latches/readback
 * stay in the fixed core; this adds no RX source or physical timing. */
static bool msm5xxx_poc_uart_console_probe_next(
    MSM5xxxPOCMachineState *s, hwaddr offset, uint64_t value, unsigned size,
    uint8_t *stage, uint8_t *step, uint8_t *drains, bool *lf)
{
    static const uint8_t offsets[] = {
        0x14, 0x20, 0x1c, 0, 4, 8, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10
    };
    static const uint8_t widths[] = {1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1};
    static const uint8_t values[] = {0, 0, 30, 0, 0x34, 0, 0x30, 0x10, 0x10,
                                    0x20, 0x20, 1, 4};
    if (*stage == 0 || *stage == 3 || (s->uart_console_probe_ffcc && *stage == 6)) {
        unsigned limit = *stage == 0 || (s->uart_console_probe_ffcc && *stage == 3) ? 4 : 2;
        if (offset == 0x10 && size == 1 && value == 0x20 && *drains < limit) {
            (*drains)++;
            return true;
        }
        if (offset == 0x14 && size == 1 && value == 0 && *drains == limit) {
            (*stage)++;
            *step = 1;
            return true;
        }
        return false;
    }
    if (*stage == 1 || *stage == 4 || (s->uart_console_probe_ffcc && *stage == 7)) {
        unsigned expected;
        if (*step >= sizeof(offsets)) {
            return false;
        }
        expected = *step == 5 ? (*stage == 1 ? 0xff :
            (*stage == 4 ? (s->uart_console_probe_ffcc ? 0xcc : 0xdd) : 0x99)) : values[*step];
        if (offset != offsets[*step] || size != widths[*step] || value != expected) {
            return false;
        }
        if (++*step == sizeof(offsets)) {
            *stage = *stage == 1 ? 2 : (*stage == 4 ? 5 : 8);
            *step = *drains = 0;
        }
        return true;
    }
    if (*stage == 2 || (s->uart_console_probe_ffcc && *stage == 5)) {
        if (offset == 0x0c && size == 1 && value == 0x0a && !*lf) {
            *lf = true;
            return true;
        }
        if (offset == 0x10 && size == 1 && value == 0x20 &&
            *lf && s->uart_console_probe_rx_empty) {
            *stage = *stage == 2 ? 3 : 6;
            *drains = 1;
            return true;
        }
    }
    return false;
}
/* split-source-end: a5e6ecddb3b815d2 */
/* split-source: 352f91c6733a29c1 */


static bool msm5xxx_poc_uart_rearm_guest(MSM5xxxPOCMachineState *s)
{
    return msm5xxx_poc_boot_storage_guest(s) && s->cpu->env.thumb &&
           !(s->cpu->env.cp15.sctlr_el[1] & 1) &&
           !s->cpu->env.cp15.fcseidr_ns && !s->cpu->env.cp15.fcseidr_s;
}
/* split-source-end: 352f91c6733a29c1 */
/* split-source: b5bbe96aba1bf6d5 */


static bool msm5xxx_poc_uart_rearm_context(MSM5xxxPOCMachineState *s,
                                           unsigned index, uint32_t lr)
{
    return index < 2 && msm5xxx_poc_uart_rearm_guest(s) &&
           s->cpu->env.regs[15] == s->uart_console_rearm_pc[index] &&
           s->cpu->env.regs[14] == lr;
}
/* split-source-end: b5bbe96aba1bf6d5 */
/* split-source: 26eb1c990dd9b311 */


static void msm5xxx_poc_uart_rearm_observe(MSM5xxxPOCMachineState *s,
                                          hwaddr offset, uint64_t value,
                                          unsigned size)
{
    if (!msm5xxx_poc_boot_storage_guest(s)) {
        return;
    }
    if (offset || size != 1 || value != 0x20) {
        s->uart_console_rearm_step = 0;
    } else if (msm5xxx_poc_uart_rearm_context(s, 0, s->uart_console_rearm_root_lr)) {
        s->uart_console_rearm_step = 1;
    } else if (s->uart_console_rearm_step == 1 &&
               msm5xxx_poc_uart_rearm_context(s, 1, s->uart_console_rearm_root_lr)) {
        s->uart_console_rearm_step = s->uart_console_rearm_ready = 0;
        s->uart_console_rearm_pending = true;
        s->uart_console_rejected = false;
        s->uart_console_reject_reason = NULL;
        s->uart_console_initialized = false;
        s->uart_console_tx_enabled = s->uart_console_rx_enabled = false;
        s->uart_console_empty = true;
        s->uart_console_config = s->uart_console_cr_step = 0;
        s->uart_console_expected_csr = 0xff;
        s->uart_console_probe_stage = s->uart_console_probe_step = 0;
        s->uart_console_probe_drains = 2;
        s->uart_console_probe_lf = s->uart_console_probe_rx_empty = false;
        if (s->uart_console_rearms != UINT64_MAX) {
            s->uart_console_rearms++;
        }
        memory_region_set_enabled(&s->uart_console_rearm_region, false);
        memory_region_set_enabled(&s->uart_console_region, true);
    } else {
        s->uart_console_rearm_step = 0;
    }
}
/* split-source-end: 26eb1c990dd9b311 */
/* split-source: 364f4525df7469dd */


static MemTxResult msm5xxx_poc_uart_rearm_read(void *opaque, hwaddr offset,
                                              uint64_t *value, unsigned size,
                                              MemTxAttrs attrs)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint32_t at = s->uart_console_base + 0x10 - MSM5XXX_POC_MSM_BASE + offset;

    if (!size || offset >= 4 || size > 4 - offset) {
        if (msm5xxx_poc_boot_storage_guest(s)) {
            s->uart_console_rearm_step = 0;
        }
        return MEMTX_ERROR;
    }
    *value = msm5xxx_poc_backing_read(memory_region_get_ram_ptr(&s->msm), at, size);
    if (msm5xxx_poc_boot_storage_guest(s)) {
        s->uart_console_rearm_step = 0;
    }
    return MEMTX_OK;
}
/* split-source-end: 364f4525df7469dd */
/* split-source: 12fcfa37e8dcf539 */


static MemTxResult msm5xxx_poc_uart_rearm_write(void *opaque, hwaddr offset,
                                               uint64_t value, unsigned size,
                                               MemTxAttrs attrs)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint32_t at = s->uart_console_base + 0x10 - MSM5XXX_POC_MSM_BASE + offset;

    if (!size || offset >= 4 || size > 4 - offset) {
        if (msm5xxx_poc_boot_storage_guest(s)) {
            s->uart_console_rearm_step = 0;
        }
        return MEMTX_ERROR;
    }
    msm5xxx_poc_backing_write(memory_region_get_ram_ptr(&s->msm), at, value, size);
    memory_region_set_dirty(&s->msm, at, size);
    msm5xxx_poc_uart_rearm_observe(s, offset, value, size);
    return MEMTX_OK;
}
/* split-source-end: 12fcfa37e8dcf539 */
/* split-source: 4076c486834fea80 */


const MemoryRegionOps msm5xxx_poc_uart_rearm_ops = {
    .read_with_attrs = msm5xxx_poc_uart_rearm_read,
    .write_with_attrs = msm5xxx_poc_uart_rearm_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1, .valid.max_access_size = 4, .valid.unaligned = true,
    .impl.min_access_size = 1, .impl.max_access_size = 4, .impl.unaligned = true,
};
/* split-source-end: 4076c486834fea80 */
/* split-source: 869586ad312a7274 */


static MemTxResult msm5xxx_poc_uart_pending_forward(MSM5xxxPOCMachineState *s,
    hwaddr offset, uint64_t *value, unsigned size, MemTxAttrs attrs, bool write)
{
    MemTxResult result;

    memory_region_set_enabled(&s->uart_console_region, false);
    result = msm5xxx_poc_uart_console_forward(s, offset, value, size, attrs, write);
    memory_region_set_enabled(&s->uart_console_region, true);
    return result;
}
/* split-source-end: 869586ad312a7274 */
/* split-source: 96992797d459a620 */


static MemTxResult msm5xxx_poc_uart_console_read(void *opaque, hwaddr offset,
                                                uint64_t *value, unsigned size,
                                                MemTxAttrs attrs)
{
    MSM5xxxPOCMachineState *s = opaque;
    MemTxResult result;
    uint8_t ready = 0;

    if (s->uart_console_rearm_enabled) {
        if (s->uart_console_rearm_pending) {
            if (!msm5xxx_poc_boot_storage_guest(s)) {
                return msm5xxx_poc_uart_pending_forward(s, offset, value, size, attrs, false);
            }
            if (msm5xxx_poc_uart_rearm_guest(s) && !s->uart_console_rejected &&
                offset == 8 && size == 1 && s->uart_console_probe_stage == 0 &&
                s->cpu->env.regs[15] == s->uart_console_rearm_sr) {
                if (s->uart_console_probe_drains == 2 &&
                    s->cpu->env.regs[14] == s->uart_console_rearm_root_lr) {
                    ready = 1;
                } else if (s->uart_console_probe_drains == 4 &&
                           (s->uart_console_rearm_ready & 1) &&
                           s->cpu->env.regs[14] == s->uart_console_rearm_config_lr) {
                    ready = 2;
                }
            }
            if (!ready) {
                msm5xxx_poc_uart_console_reject(s, "unsupported-pending-source-read");
            }
        } else if (msm5xxx_poc_boot_storage_guest(s)) {
            s->uart_console_rearm_step = 0;
        }
    }
    /* Introspection may read fixed aliases but cannot grant or withdraw the
     * finite permission, including after the DD profile has sealed. */
    if (s->uart_console_probe_enabled && !msm5xxx_poc_boot_storage_guest(s)) {
        bool readable = (offset == 0 || offset == 0x1c || offset == 0x20) ?
            size == s->uart_console_register_width :
            size == 1 && (offset == 4 || offset == 8 || offset == 0x0c ||
                          offset == 0x10 || offset == 0x14);
        return readable ?
            msm5xxx_poc_uart_console_read_fixed(opaque, offset, value, size, attrs) :
            MEMTX_ERROR;
    }
    if (!s->uart_console_probe_enabled || s->uart_console_rejected ||
        s->uart_console_probe_stage == (s->uart_console_probe_ffcc ? 8 : 5)) {
        return msm5xxx_poc_uart_console_read_fixed(opaque, offset, value, size, attrs);
    }
    if (size != 1 || (offset != 8 && offset != 0x14)) {
        msm5xxx_poc_uart_console_reject(s, "unsupported-probe-read");
        return msm5xxx_poc_uart_console_read_fixed(opaque, offset, value, size, attrs);
    }
    result = msm5xxx_poc_uart_console_read_fixed(opaque, offset, value, size, attrs);
    if (ready) {
        if (result != MEMTX_OK || s->uart_console_rejected) {
            msm5xxx_poc_uart_console_reject(s, "pending-source-read-error");
            return result;
        }
        if (!(*value & 8)) {
            msm5xxx_poc_uart_console_reject(s, "pending-source-TX-not-empty");
            return msm5xxx_poc_uart_console_forward(s, offset, value, size, attrs, false);
        }
        s->uart_console_rearm_ready |= ready;
    }
    if (result == MEMTX_OK && !s->uart_console_rejected && offset == 8 &&
        (s->uart_console_probe_stage == 2 ||
         (s->uart_console_probe_ffcc && s->uart_console_probe_stage == 5)) &&
        s->uart_console_probe_lf &&
        !(*value & 1)) {
        s->uart_console_probe_rx_empty = true;
    }
    return result;
}
/* split-source-end: 96992797d459a620 */
/* split-source: 5d24f0173b0b2788 */


static MemTxResult msm5xxx_poc_uart_console_write(void *opaque, hwaddr offset,
                                                 uint64_t value, unsigned size,
                                                 MemTxAttrs attrs)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t stage = s->uart_console_probe_stage;
    uint8_t step = s->uart_console_probe_step;
    uint8_t drains = s->uart_console_probe_drains;
    uint8_t previous_csr = s->uart_console_expected_csr;
    bool lf = s->uart_console_probe_lf;
    MemTxResult result;

    if (s->uart_console_rearm_enabled) {
        bool guest = msm5xxx_poc_boot_storage_guest(s);
        if (s->uart_console_rearm_pending && !guest) {
            return msm5xxx_poc_uart_pending_forward(s, offset, &value, size, attrs, true);
        }
        if (s->uart_console_rearm_pending &&
            (!msm5xxx_poc_uart_rearm_guest(s) ||
             !((stage == 0 && drains >= 2 && drains < 4 &&
                (s->uart_console_rearm_ready & 1) &&
                msm5xxx_poc_uart_rearm_context(s, drains - 2,
                                              s->uart_console_rearm_config_lr)) ||
               (((stage == 0 && drains == 4) || stage == 1) &&
                s->uart_console_rearm_ready == 3)))) {
            msm5xxx_poc_uart_console_reject(s, "unsupported-pending-source-write");
        } else if (!s->uart_console_rearm_pending && guest && stage == 5 &&
                   !s->uart_console_rejected) {
            bool reset = offset == 0x10 && size == 1 && value == 0x20 &&
                (msm5xxx_poc_uart_rearm_context(s, 0, s->uart_console_rearm_root_lr) ||
                 msm5xxx_poc_uart_rearm_context(s, 1, s->uart_console_rearm_root_lr));
            if (reset) {
                result = msm5xxx_poc_uart_console_write_fixed(opaque, offset, value, size, attrs);
                if (result == MEMTX_OK && !s->uart_console_rejected) {
                    msm5xxx_poc_uart_rearm_observe(s, 0, value, size);
                }
                return result;
            }
            s->uart_console_rearm_step = 0;
        }
    }
    if (!s->uart_console_probe_enabled || s->uart_console_rejected || stage == (s->uart_console_probe_ffcc ? 8 : 5)) {
        return msm5xxx_poc_uart_console_write_fixed(opaque, offset, value, size, attrs);
    }
    if (!msm5xxx_poc_uart_console_probe_next(s, offset, value, size,
                                          &stage, &step, &drains, &lf)) {
        msm5xxx_poc_uart_console_reject(s, "unsupported-probe-write-sequence");
        return msm5xxx_poc_uart_console_write_fixed(opaque, offset, value, size, attrs);
    }
    /* Only the source-declared second CSR event may change fixed permission. */
    if (s->uart_console_probe_stage == 4 && s->uart_console_probe_step == 5) {
        s->uart_console_expected_csr = s->uart_console_probe_ffcc ? 0xcc : 0xdd;
    } else if (s->uart_console_probe_ffcc &&
               s->uart_console_probe_stage == 7 && s->uart_console_probe_step == 5) {
        s->uart_console_expected_csr = 0x99;
    }
    result = msm5xxx_poc_uart_console_write_fixed(opaque, offset, value, size, attrs);
    if (result != MEMTX_OK || s->uart_console_rejected) {
        s->uart_console_expected_csr = previous_csr;
        return result;
    }
    if (s->uart_console_probe_ffcc && s->uart_console_probe_stage == 4 && stage == 5) {
        lf = false;
        s->uart_console_probe_rx_empty = false;
    }
    s->uart_console_probe_stage = stage;
    s->uart_console_probe_step = step;
    s->uart_console_probe_drains = drains;
    s->uart_console_probe_lf = lf;
    if (s->uart_console_rearm_pending && stage == 2) {
        s->uart_console_rearm_pending = false;
    }
    return result;
}
/* split-source-end: 5d24f0173b0b2788 */
/* split-source: 1de2712a72037304 */


const MemoryRegionOps msm5xxx_poc_uart_console_ops = {
    .read_with_attrs = msm5xxx_poc_uart_console_read,
    .write_with_attrs = msm5xxx_poc_uart_console_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 8,
    .valid.unaligned = true,
    .impl.min_access_size = 1,
    .impl.max_access_size = 8,
    .impl.unaligned = true,
};
/* split-source-end: 1de2712a72037304 */
/* split-source: 6a83357017922168 */


char *msm5xxx_poc_get_uart_console(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (!s->uart_console_enabled) {
        return g_strdup("");
    }
    if (s->uart_console_tfwr_width != s->uart_console_register_width) {
        return g_strdup_printf("%x:%x:%x:%x", s->uart_console_base,
                               s->uart_console_register_width,
                               s->uart_console_expected_csr,
                               s->uart_console_tfwr_width);
    }
    if (s->uart_console_register_width == 2 &&
        s->uart_console_expected_csr == 0x99) {
        return g_strdup_printf("%x", s->uart_console_base);
    }
    return g_strdup_printf("%x:%x:%x", s->uart_console_base,
                           s->uart_console_register_width,
                           s->uart_console_expected_csr);
}
/* split-source-end: 6a83357017922168 */
/* split-source: b447ad5eebd2c4c1 */


void msm5xxx_poc_set_uart_console(Object *obj, const char *value,
                                        Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned long base, width = 2, csr = 0x99, tfwr = 0;
    bool tfwr_explicit = false;
    const char *end;

    if (s->uart_console_realized || s->uart_console_enabled) {
        error_setg(errp, "uart-console cannot be changed after configuration or initialization");
        return;
    }
    if (!*value) {
        return;
    }
    if (!g_ascii_isxdigit(*value) || qemu_strtoul(value, &end, 16, &base)) {
        goto malformed;
    }
    if (*end == ':') {
        const char *part = end + 1;

        if (!g_ascii_isxdigit(*part) || qemu_strtoul(part, &end, 16, &width) ||
            *end != ':') {
            goto malformed;
        }
        part = end + 1;
        if (!g_ascii_isxdigit(*part) || qemu_strtoul(part, &end, 16, &csr)) {
            goto malformed;
        }
        if (*end == ':') {
            tfwr_explicit = true;
            part = end + 1;
            if (!g_ascii_isxdigit(*part) || qemu_strtoul(part, &end, 16, &tfwr)) {
                goto malformed;
            }
        }
    }
    if (!tfwr_explicit) {
        tfwr = width;
    }
    if (*end || base & 3 || base < MSM5XXX_POC_MSM_BASE ||
        base > MSM5XXX_POC_MSM_BASE + MSM5XXX_POC_MSM_SIZE - 0x24 ||
        !((width == 2 && (csr == 0x99 || csr == 0xdd || csr == 0xff)) ||
          (width == 1 && csr == 0xff)) ||
        !(tfwr == width || (width == 1 && csr == 0xff && tfwr == 2))) {
        goto malformed;
    }
    s->uart_console_base = base;
    s->uart_console_register_width = width;
    s->uart_console_tfwr_width = tfwr;
    s->uart_console_expected_csr = csr;
    s->uart_console_enabled = true;
    return;

malformed:
    error_setg(errp, "uart-console requires hexadecimal BASE[:WIDTH:CSR[:TFWR_WIDTH]], "
                     "aligned in MSM with class 2:99, 2:dd or 1:ff");
}
/* split-source-end: b447ad5eebd2c4c1 */
/* split-source: 94f17b36b999f3c3 */


char *msm5xxx_poc_get_uart_register_file(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    return s->uart_console_register_file ? g_strdup_printf("%x", s->uart_console_base) : g_strdup("");
}
/* split-source-end: 94f17b36b999f3c3 */
/* split-source: 39005b1c9a988306 */


void msm5xxx_poc_set_uart_register_file(Object *obj, const char *value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    if ((strcmp(value, "30007ac") && strcmp(value, "3000f0c")) ||
        s->uart_console_enabled || s->uart_console_realized) {
        error_setg(errp, "experimental-uart-register-file requires 30007ac or 3000f0c before initialization");
        return;
    }
    msm5xxx_poc_set_uart_console(obj, !strcmp(value, "30007ac") ? "30007ac:2:ff" : "3000f0c:2:ff", errp);
    s->uart_console_register_file = true;
}
/* split-source-end: 39005b1c9a988306 */
/* split-source: 6cb882d17ccb5023 */


/* The source-qualified ready bridge already identifies these classic UART
 * aliases. Existing UART owners keep their admission and status semantics. */
void msm5xxx_poc_uart_register_file_from_ready(MSM5xxxPOCMachineState *s)
{
    if (s->uart_console_enabled || s->uart2_tx_ready_enabled ||
        !s->ready_poll_enabled ||
        s->ready_poll_lcd_enabled || s->ready_status_mask != 8 ||
        (s->ready_status_address != 0x030007b4 &&
         s->ready_status_address != 0x03000f14)) {
        return;
    }
    msm5xxx_poc_set_uart_register_file(OBJECT(s),
        s->ready_status_address == 0x030007b4 ? "30007ac" : "3000f0c",
        &error_fatal);
}
/* split-source-end: 6cb882d17ccb5023 */
/* split-source: 09db89a721c20e87 */


char *msm5xxx_poc_get_uart_console_probe(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    return s->uart_console_probe_enabled ?
        g_strdup_printf(s->uart_console_probe_ffcc ? "%x:ff:cc:99" : "%x:ff:dd",
                        s->uart_console_base) : g_strdup("");
}
/* split-source-end: 09db89a721c20e87 */
/* split-source: 7ec922fa09e65912 */


void msm5xxx_poc_set_uart_console_probe(Object *obj, const char *value,
                                               Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    const char *part = value, *end;
    unsigned long values[4];
    unsigned count = 0;

    if (s->uart_console_realized || s->uart_console_enabled || !part) {
        goto malformed;
    }
    while (count < 4) {
        if (!g_ascii_isxdigit(*part) || qemu_strtoul(part, &end, 16, &values[count])) {
            goto malformed;
        }
        count++;
        if (!*end) {
            break;
        }
        if (*end != ':' || count == 4) {
            goto malformed;
        }
        part = end + 1;
    }
    if ((count != 3 && count != 4) || values[0] != 0x03000f0c || values[1] != 0xff ||
        !((count == 3 && values[2] == 0xdd) ||
          (count == 4 && values[2] == 0xcc && values[3] == 0x99))) {
        goto malformed;
    }
    msm5xxx_poc_set_uart_console(obj, "3000f0c:2:ff", errp);
    if (s->uart_console_enabled) {
        s->uart_console_probe_enabled = true;
        s->uart_console_probe_ffcc = count == 4;
    }
    return;
malformed:
    error_setg(errp, "uart-console-probe requires 3000f0c:ff:dd or 3000f0c:ff:cc:99 before any UART configuration");
}
/* split-source-end: 7ec922fa09e65912 */
/* split-source: deb7845964b7d223 */


char *msm5xxx_poc_get_uart_console_rearm(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    return s->uart_console_rearm_enabled ? g_strdup_printf("%x:%x:%x:%x:%x",
        s->uart_console_rearm_pc[0], s->uart_console_rearm_pc[1], s->uart_console_rearm_sr,
        s->uart_console_rearm_root_lr, s->uart_console_rearm_config_lr) : g_strdup("");
}
/* split-source-end: deb7845964b7d223 */
/* split-source: db180919ef82e38b */


void msm5xxx_poc_set_uart_console_rearm(Object *obj, const char *value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint32_t v[5];
    const char *part = value, *end;
    unsigned long parsed;

    if (s->uart_console_realized || s->uart_console_rearm_enabled || !part) {
        goto malformed;
    }
    for (unsigned i = 0; i < 5; i++) {
        if (!g_ascii_isxdigit(*part) || qemu_strtoul(part, &end, 16, &parsed) ||
            parsed > UINT32_MAX || (i < 4 ? *end != ':' : *end != '\0')) {
            goto malformed;
        }
        v[i] = parsed;
        part = end + (i < 4);
    }
    if (!v[0] || ((v[0] | v[1] | v[2]) & 1) ||
        (uint64_t)v[0] + 2 != v[1] || (uint64_t)v[0] + 6 != v[2] ||
        !(v[3] & 1) || !(v[4] & 1) || v[3] == v[4]) {
        goto malformed;
    }
    memcpy(s->uart_console_rearm_pc, v, 2 * sizeof(v[0]));
    s->uart_console_rearm_sr = v[2];
    s->uart_console_rearm_root_lr = v[3];
    s->uart_console_rearm_config_lr = v[4];
    s->uart_console_rearm_enabled = true;
    return;
malformed:
    error_setg(errp, "uart-console-rearm requires ordered bounded PCs and Thumb caller LRs before realization");
}
/* split-source-end: db180919ef82e38b */
/* split-source: 6c47343d3037aaed */


bool msm5xxx_poc_uart_rearm_valid(MSM5xxxPOCMachineState *s)
{
    MemoryRegionSection section;
    bool valid;
    uint32_t code[5];

    if (!s->memory_profile_enabled || !s->uart_console_probe_enabled ||
        s->uart_console_probe_ffcc || s->uart_console_base != 0x03000f0c ||
        s->uart_console_register_width != 2 ||
        (uint64_t)s->uart_console_rearm_sr + 2 > s->primary_nor_size ||
        (s->uart_console_rearm_root_lr & ~1u) < 4 ||
        (s->uart_console_rearm_config_lr & ~1u) < 4 ||
        (s->uart_console_rearm_root_lr & ~1u) > s->primary_nor_size ||
        (s->uart_console_rearm_config_lr & ~1u) > s->primary_nor_size) {
        return false;
    }
    memory_region_set_enabled(&s->uart_console_region, false);
    if (s->uart_console_rearm_mapped) {
        memory_region_set_enabled(&s->uart_console_rearm_region, false);
    }
    code[0] = s->uart_console_rearm_pc[0];
    code[1] = s->uart_console_rearm_pc[1];
    code[2] = s->uart_console_rearm_sr;
    code[3] = (s->uart_console_rearm_root_lr & ~1u) - 4;
    code[4] = (s->uart_console_rearm_config_lr & ~1u) - 4;
    valid = memory_region_is_rom(&s->nor);
    for (unsigned i = 0; valid && i < 5; i++) {
        unsigned width = i < 3 ? 2 : 4;
        if ((uint64_t)code[i] + width > s->primary_nor_size) {
            valid = false;
            break;
        }
        section = memory_region_find(get_system_memory(), code[i], width);
        valid = section.mr == &s->nor && section.offset_within_region == code[i] &&
                int128_eq(section.size, int128_make64(width));
        if (section.mr) {
            memory_region_unref(section.mr);
        }
    }
    if (valid) {
        section = memory_region_find(get_system_memory(), s->uart_console_base + 0x10, 4);
        valid = section.mr == &s->msm &&
            section.offset_within_region == s->uart_console_base + 0x10 - MSM5XXX_POC_MSM_BASE &&
            int128_eq(section.size, int128_make64(4));
        if (section.mr) {
            memory_region_unref(section.mr);
        }
    }
    memory_region_set_enabled(&s->uart_console_region, !s->uart_console_rejected);
    if (s->uart_console_rearm_mapped) {
        memory_region_set_enabled(&s->uart_console_rearm_region, s->uart_console_rejected);
    }
    return valid;
}
/* split-source-end: 6c47343d3037aaed */
/* split-source: dddeaee099c81a6d */


char *msm5xxx_poc_get_uart_console_rearm_state(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    return g_strdup_printf("configured=%u step=%u pending=%u ready=%u count=%" G_GUINT64_FORMAT,
        s->uart_console_rearm_enabled, s->uart_console_rearm_step,
        s->uart_console_rearm_pending, s->uart_console_rearm_ready, s->uart_console_rearms);
}
/* split-source-end: dddeaee099c81a6d */
/* split-source: f62d9b5ecab3f828 */


char *msm5xxx_poc_get_uart_console_probe_state(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    return g_strdup_printf("configured=%u stage=%u step=%u drains=%u LF=%u RXempty=%u",
        s->uart_console_probe_enabled, s->uart_console_probe_stage,
        s->uart_console_probe_step, s->uart_console_probe_drains,
        s->uart_console_probe_lf, s->uart_console_probe_rx_empty);
}
/* split-source-end: f62d9b5ecab3f828 */
/* split-source: b08c62c3e70b9aac */


char *msm5xxx_poc_get_uart_console_status(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (s->uart_console_register_file) {
        msm5xxx_poc_uart_register_file_advance(s);
    }
    return g_strdup_printf(
        "{\"policy\":\"%s\","
        "\"configured\":%s,\"initialized\":%s,\"rejected\":%s,"
        "\"classwidth\":%u,\"expectedcsr\":%u,\"registerfile\":%s,\"csr\":%u,"
        "\"txenabled\":%s,\"rxenabled\":%s,\"empty\":%s,"
        "\"rxcount\":%u,\"txcount\":%u,\"txbusy\":%s,\"irqlevel\":%s,"
        "\"mr1\":%u,\"mr2\":%u,\"clock\":[%u,%u,%u,%u],"
        "\"character_ns\":%" G_GUINT64_FORMAT ","
        "\"acceptedcount\":%" G_GUINT64_FORMAT ",\"lastbyte\":%u,\"rejectreason\":\"%s\"}",
        s->uart_console_register_file ? "clocked-null-tx-disconnected-rx" :
            "provisional-uncalibrated-synchronous-null-tx-rx-empty",
        s->uart_console_enabled ? "true" : "false",
        s->uart_console_initialized ? "true" : "false",
        s->uart_console_rejected ? "true" : "false",
        s->uart_console_register_width, s->uart_console_expected_csr,
        s->uart_console_register_file ? "true" : "false", s->uart_console_csr,
        s->uart_console_tx_enabled ? "true" : "false",
        s->uart_console_rx_enabled ? "true" : "false",
        s->uart_console_empty ? "true" : "false",
        s->uart_registers.rx_count, s->uart_registers.tx_count,
        s->uart_registers.tx_busy ? "true" : "false",
        msm5xxx_uart_irq(&s->uart_registers) ? "true" : "false",
        s->uart_registers.mr1, s->uart_registers.mr2,
        s->uart_registers.clock[0], s->uart_registers.clock[1],
        s->uart_registers.clock[2], s->uart_registers.clock[3],
        msm5xxx_uart_character_ns(&s->uart_registers), s->uart_console_accepted,
        s->uart_console_last_byte,
        s->uart_console_reject_reason ? s->uart_console_reject_reason : "");
}
/* split-source-end: b08c62c3e70b9aac */
/* split-source: 2c0463b2f8a94391 */


bool msm5xxx_poc_uart2_tx_ready_conflict(const MSM5xxxPOCMachineState *s)
{
    return s->uart2_tx_ready_enabled &&
           (s->uart_console_enabled ||
            (s->ready_poll_enabled &&
             (s->ready_status_address == 0x030007c0 ||
              s->ready_pulse_address == 0x030007c0)) ||
            (s->board_status_input_enabled &&
             s->board_status_input_address <= 0x030007c0 &&
             (uint64_t)s->board_status_input_address + 4 > 0x030007c0));
}
/* split-source-end: 2c0463b2f8a94391 */
/* split-source: e21b14e6c7d97d54 */


/* This virtual TX sink drains synchronously. Source-bound readiness owns
 * one byte and one read PC; it never grants RX or configuration semantics. */
static uint64_t msm5xxx_poc_uart2_tx_ready_read(void *opaque, hwaddr offset,
                                               unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint32_t pc;
    uint8_t value = s->uart2_tx_ready_backing;
    if (offset || size != 1) {
        return 0;
    }
    if (s->uart2_tx_ready_enabled && msm5xxx_poc_mmio_access_pc(s, &pc) &&
        pc == s->uart2_tx_ready_pc) {
        value |= 1;
    }
    return value;
}
/* split-source-end: e21b14e6c7d97d54 */
/* split-source: d21583b71e50bf91 */


static void msm5xxx_poc_uart2_tx_ready_write(void *opaque, hwaddr offset,
                                            uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    if (!offset && size == 1) {
        s->uart2_tx_ready_backing = value;
    }
}
/* split-source-end: d21583b71e50bf91 */
/* split-source: 0d8c8650669dc1c0 */


const MemoryRegionOps msm5xxx_poc_uart2_tx_ready_ops = {
    .read = msm5xxx_poc_uart2_tx_ready_read,
    .write = msm5xxx_poc_uart2_tx_ready_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 1 },
    .impl = { .min_access_size = 1, .max_access_size = 1 },
};
/* split-source-end: 0d8c8650669dc1c0 */
/* split-source: 6d324af0a7fa7c8d */


static uint64_t msm5xxx_poc_external_uart_read(void *opaque, hwaddr offset,
                                               unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    (void)s;

    switch (offset) {
    case 4: return 1u << 3;          /* transmitter empty, no RX-ready bit */
    case 16: return 1;               /* transmit-level interrupt */
    default: return 0;
    }
}
/* split-source-end: 6d324af0a7fa7c8d */
/* split-source: abeb715faf3ae7e5 */


bool msm5xxx_poc_external_uart_configuration_valid(
    MSM5xxxPOCMachineState *s)
{
    const uint64_t external_start = 0x03000b10;
    const uint64_t external_end = external_start + 0x14;
    uint64_t console_start = s->uart_console_base;
    uint64_t console_end = console_start + 0x24;

    if (s->external_uart_tx_log && !s->external_uart) {
        return false;
    }
    return !s->external_uart || !s->uart_console_enabled ||
           console_start >= external_end || external_start >= console_end;
}
/* split-source-end: abeb715faf3ae7e5 */
/* split-source: c421dc5c486b5b67 */


static void msm5xxx_poc_external_uart_write(void *opaque, hwaddr offset,
                                            uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t byte = value;

    if (offset == 8 && s->external_uart_tx_log) {
        if (byte >= 0x20 && byte <= 0x7e) {
            qemu_log_mask(LOG_GUEST_ERROR, "external-uart tx '%c'\n", byte);
        } else {
            qemu_log_mask(LOG_GUEST_ERROR, "external-uart tx \\x%02x\n", byte);
        }
    }
}
/* split-source-end: c421dc5c486b5b67 */
/* split-source: 2aa28da1456d222c */


const MemoryRegionOps msm5xxx_poc_external_uart_ops = {
    .read = msm5xxx_poc_external_uart_read,
    .write = msm5xxx_poc_external_uart_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 1 },
};
/* split-source-end: 2aa28da1456d222c */
/* split-source: 419cedff7d1a18aa */


char *msm5xxx_poc_get_uart2_tx_ready(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    return s->uart2_tx_ready_enabled ?
        g_strdup_printf("%x", s->uart2_tx_ready_pc) : g_strdup("");
}
/* split-source-end: 419cedff7d1a18aa */
/* split-source: 5ce740ac49576873 */


static bool msm5xxx_poc_parse_uart2_tx_ready(const char *value, uint32_t *pc)
{
    unsigned long parsed;
    size_t i, length = value ? strlen(value) : 0;
    if (!length || length > 8) {
        return false;
    }
    for (i = 0; i < length; i++) {
        if (!g_ascii_isxdigit(value[i])) {
            return false;
        }
    }
    if (qemu_strtoul(value, NULL, 16, &parsed) || parsed < 2 ||
        parsed > 0x01fffffe || (parsed & 1)) {
        return false;
    }
    *pc = parsed;
    return true;
}
/* split-source-end: 5ce740ac49576873 */
/* split-source: 50f15ec65d6f26a1 */


void msm5xxx_poc_set_uart2_tx_ready(Object *obj, const char *value,
                                           Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint32_t pc;
    if (!msm5xxx_poc_parse_uart2_tx_ready(value, &pc)) {
        error_setg(errp, "uart2-tx-ready requires an even ROM read PC in hex");
        return;
    }
    s->uart2_tx_ready_pc = pc;
    s->uart2_tx_ready_enabled = true;
}
/* split-source-end: 50f15ec65d6f26a1 */


/* Independently clocked UART instances selected by source-proven layouts. */
typedef struct POCUARTBlock {
    MemoryRegion region;
    QEMUTimer *timer;
    MSM5xxxPOCMachineState *machine;
    MSM5xxxUART registers;
    uint64_t last_ns, accepted;
    uint8_t last_byte;
    bool enabled, irq;
} POCUARTBlock;

static POCUARTBlock poc_uart_blocks[2];
static const hwaddr poc_uart_bases[2] = { 0x030007ac, 0x03000f0c };

static void poc_uart_update_irq(POCUARTBlock *u)
{
    bool irq = msm5xxx_uart_irq(&u->registers);
    MSM5xxxPOCMachineState *s = u->machine;

    if (u->irq == irq) {
        return;
    }
    u->irq = irq;
    if (u == &poc_uart_blocks[0] && s->rex_irq_enabled &&
        s->rex_irq_status_address == 0x03000620) {
        if (irq) {
            s->rex_irq_pending[0] |= 1U << 10;
        } else {
            s->rex_irq_pending[0] &= ~(1U << 10);
        }
        msm5xxx_poc_rex_irq_update(s);
    }
}

static void poc_uart_tick(POCUARTBlock *u)
{
    uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    msm5xxx_uart_advance(&u->registers, now - u->last_ns);
    u->last_ns = now;
    poc_uart_update_irq(u);
    if (u->registers.tx_busy && u->registers.tx_enabled &&
        !(u->registers.mr1 & 0x40)) {
        timer_mod_ns(u->timer, now + u->registers.remaining_ns);
    } else {
        timer_del(u->timer);
    }
}

static void poc_uart_timer(void *opaque)
{
    poc_uart_tick(opaque);
}

static uint64_t poc_uart_read(void *opaque, hwaddr offset, unsigned size)
{
    POCUARTBlock *u = opaque;
    uint16_t value = 0;
    poc_uart_tick(u);
    msm5xxx_uart_read(&u->registers, offset, &value);
    poc_uart_update_irq(u);
    return size == 1 ? value & 0xff : value;
}

static void poc_uart_write(void *opaque, hwaddr offset, uint64_t value,
                           unsigned size)
{
    POCUARTBlock *u = opaque;
    poc_uart_tick(u);
    if (offset != 0 && offset != 24 && offset != 28 && offset != 32 &&
        offset != 36) {
        value &= 0xff;
    }
    if (msm5xxx_uart_write(&u->registers, offset,
                           value & (size == 1 ? 0xff : 0xffff)) && offset == 12) {
        if (u->accepted != UINT64_MAX) {
            u->accepted++;
        }
        u->last_byte = value;
    }
    poc_uart_tick(u);
}

static const MemoryRegionOps poc_uart_ops = {
    .read = poc_uart_read,
    .write = poc_uart_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
    .impl.min_access_size = 1,
    .impl.max_access_size = 4,
};

static char *poc_uart_get_layouts(Object *obj, Error **errp)
{
    return g_strdup_printf("%u", (unsigned)poc_uart_blocks[0].enabled |
                                 ((unsigned)poc_uart_blocks[1].enabled << 1));
}

static char *poc_uart_get_state(Object *obj, Error **errp)
{
    GString *state = g_string_new("[");
    for (unsigned i = 0; i < ARRAY_SIZE(poc_uart_blocks); i++) {
        POCUARTBlock *u = &poc_uart_blocks[i];
        if (!u->enabled) {
            continue;
        }
        if (state->len > 1) {
            g_string_append_c(state, ',');
        }
        g_string_append_printf(state,
            "{\"base\":%u,\"txcount\":%u,\"rxcount\":%u,"
            "\"txbusy\":%s,\"irqlevel\":%s,\"acceptedcount\":%" G_GUINT64_FORMAT
            ",\"lastbyte\":%u}", (unsigned)poc_uart_bases[i], u->registers.tx_count,
            u->registers.rx_count, u->registers.tx_busy ? "true" : "false",
            u->irq ? "true" : "false", u->accepted, u->last_byte);
    }
    g_string_append_c(state, ']');
    return g_string_free(state, false);
}

static void poc_uart_set_layouts(Object *obj, const char *value, Error **errp)
{
    if (strlen(value) != 1 || value[0] < '0' || value[0] > '3') {
        error_setg(errp, "uart-block requires a layout mask from 0 to 3");
        return;
    }
    poc_uart_blocks[0].enabled = (value[0] - '0') & 1;
    poc_uart_blocks[1].enabled = (value[0] - '0') & 2;
}

static void poc_uart_block_class_init(ObjectClass *oc)
{
    object_class_property_add_str(oc, "uart-block", poc_uart_get_layouts,
                                  poc_uart_set_layouts);
    object_class_property_add_str(oc, "uart-block-state", poc_uart_get_state,
                                  NULL);
}

static void poc_uart_block_init(MSM5xxxPOCMachineState *s)
{
    for (unsigned i = 0; i < ARRAY_SIZE(poc_uart_blocks); i++) {
        POCUARTBlock *u = &poc_uart_blocks[i];
        if (!u->enabled) {
            continue;
        }
        u->machine = s;
        u->timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, poc_uart_timer, u);
        memory_region_init_io(&u->region, OBJECT(s), &poc_uart_ops, u,
                              "msm5xxx-poc.uart-block", 0x38);
        memory_region_add_subregion_overlap(get_system_memory(), poc_uart_bases[i],
                                            &u->region, 4);
    }
}

static void poc_uart_block_reset(MSM5xxxPOCMachineState *s)
{
    for (unsigned i = 0; i < ARRAY_SIZE(poc_uart_blocks); i++) {
        POCUARTBlock *u = &poc_uart_blocks[i];
        if (u->enabled) {
            timer_del(u->timer);
            msm5xxx_uart_reset(&u->registers);
            poc_uart_update_irq(u);
            u->accepted = 0;
            u->last_byte = 0;
            u->last_ns = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
        }
    }
}

static MSM5xxxPOCBlock poc_uart_block = {
    .name = "uart",
    .class_init = poc_uart_block_class_init,
    .init = poc_uart_block_init,
    .reset = poc_uart_block_reset,
};
MSM5XXX_POC_BLOCK(poc_uart_block)
