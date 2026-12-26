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
static MemTxResult msm5xxx_poc_uart_console_read_fixed(void *opaque, hwaddr offset,
                                                uint64_t *value, unsigned size,
                                                MemTxAttrs attrs);
static MemTxResult msm5xxx_poc_uart_console_write_fixed(void *opaque, hwaddr offset,
                                                 uint64_t value, unsigned size,
                                                 MemTxAttrs attrs);
static MemTxResult msm5xxx_poc_uart_console_read(void *opaque, hwaddr offset,
                                                uint64_t *value, unsigned size,
                                                MemTxAttrs attrs);
static MemTxResult msm5xxx_poc_uart_console_write(void *opaque, hwaddr offset,
                                                 uint64_t value, unsigned size,
                                                 MemTxAttrs attrs);
/* split-source: 5710e13bad1d71d0 */


static uint64_t msm5xxx_poc_external_uart_read(void *opaque, hwaddr offset,
                                               unsigned size);
static void msm5xxx_poc_external_uart_write(void *opaque, hwaddr offset,
                                            uint64_t value, unsigned size);

/* split-source-end: 5710e13bad1d71d0 */
/* split-source: 1eafeec9a10ec7a3 */


/* Provisional isolated console: synchronous null TX sink, no physical baud,
 * FIFO depth, RX input or interrupt delivery is inferred. */
void msm5xxx_poc_uart_console_reset(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;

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
    if (s->uart_console_mapped) {
        memory_region_set_enabled(&s->uart_console_region, true);
    }
}
/* split-source-end: 1eafeec9a10ec7a3 */
/* split-source: 0a6cd08bc17baead */


static void msm5xxx_poc_uart_console_reject(MSM5xxxPOCMachineState *s,
                                           const char *reason)
{
    s->uart_console_rejected = true;
    s->uart_console_reject_reason = reason;
    /* Disable only this overlay before replaying the original bus access. */
    memory_region_set_enabled(&s->uart_console_region, false);
}
/* split-source-end: 0a6cd08bc17baead */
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
/* split-source: 8d54f790b3628ba3 */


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
    passive = section.mr == &s->msm &&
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
/* split-source-end: 8d54f790b3628ba3 */
/* split-source: e0760e643fac6c4e */


static uint8_t msm5xxx_poc_uart_console_isr(MSM5xxxPOCMachineState *s)
{
    unsigned pending = !s->uart_console_empty;

    return s->uart_console_tx_enabled && s->uart_console_empty &&
           pending <= s->uart_console_tfwr ? 1 : 0;
}
/* split-source-end: e0760e643fac6c4e */
/* split-source: 62751892d6f23d09 */


/* The register-file dialect owns occupancy and baud-clock transitions. */
/* split-source-end: 62751892d6f23d09 */


/* split-source: 4a2e69fbe0828dfd */


static MemTxResult msm5xxx_poc_uart_console_read_fixed(void *opaque, hwaddr offset,
                                                uint64_t *value, unsigned size,
                                                MemTxAttrs attrs)
{
    MSM5xxxPOCMachineState *s = opaque;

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
/* split-source-end: 4a2e69fbe0828dfd */
/* split-source: dc66e7ecbd2b9f02 */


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
/* split-source-end: dc66e7ecbd2b9f02 */










/* split-source: 66e16cd21149b53c */


static MemTxResult msm5xxx_poc_uart_console_read(void *opaque, hwaddr offset,
                                                uint64_t *value, unsigned size,
                                                MemTxAttrs attrs)
{
    return msm5xxx_poc_uart_console_read_fixed(opaque, offset, value, size, attrs);
}
/* split-source-end: 66e16cd21149b53c */
/* split-source: 24f6a9b1fa233f99 */


static MemTxResult msm5xxx_poc_uart_console_write(void *opaque, hwaddr offset,
                                                 uint64_t value, unsigned size,
                                                 MemTxAttrs attrs)
{
    return msm5xxx_poc_uart_console_write_fixed(opaque, offset, value, size, attrs);
}
/* split-source-end: 24f6a9b1fa233f99 */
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


/* split-source: 0ca2576cec9e1e7e */


/* The source-qualified ready bridge already identifies these classic UART
 * aliases. Existing UART owners keep their admission and status semantics. */
/* split-source-end: 0ca2576cec9e1e7e */







/* split-source: 8b52c554f9ded250 */


char *msm5xxx_poc_get_uart_console_status(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    return g_strdup_printf(
        "{\"policy\":\"provisional-uncalibrated-synchronous-null-tx-rx-empty\","
        "\"configured\":%s,\"initialized\":%s,\"rejected\":%s,"
        "\"classwidth\":%u,\"expectedcsr\":%u,\"registerfile\":false,\"csr\":%u,"
        "\"txenabled\":%s,\"rxenabled\":%s,\"empty\":%s,"
        "\"rxcount\":0,\"txcount\":0,\"txbusy\":false,\"irqlevel\":false,"
        "\"mr1\":0,\"mr2\":0,\"clock\":[0,0,0,0],\"character_ns\":0,"
        "\"acceptedcount\":%" G_GUINT64_FORMAT ",\"lastbyte\":%u,\"rejectreason\":\"%s\"}",
        s->uart_console_enabled ? "true" : "false",
        s->uart_console_initialized ? "true" : "false",
        s->uart_console_rejected ? "true" : "false",
        s->uart_console_register_width, s->uart_console_expected_csr,
        s->uart_console_csr,
        s->uart_console_tx_enabled ? "true" : "false",
        s->uart_console_rx_enabled ? "true" : "false",
        s->uart_console_empty ? "true" : "false", s->uart_console_accepted,
        s->uart_console_last_byte, s->uart_console_reject_reason ? s->uart_console_reject_reason : "");
}
/* split-source-end: 8b52c554f9ded250 */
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


/* One independently clocked UART selected by the detected chip layout. */
/* shortcut: current chip-layout UART variants only; extend when it recognizes another. */
static const struct {
    const char *variant;
    hwaddr base;
} poc_uart_layouts[] = {
    { "7ac", 0x030007ac },
    { "3ac", 0x030003ac },
    { "f0c", 0x03000f0c },
    { "b0c", 0x03000b0c },
    { "b8c", 0x03000b8c },
    { "e8c", 0x03000e8c },
    { "800-f0c", 0x80000f0c },
};

static bool poc_uart_layout_base(const MSM5xxxPOCBlockLayout *layout,
                                 hwaddr *base)
{
    if (!layout || !layout->present || !layout->has_base) {
        return false;
    }
    for (unsigned i = 0; i < ARRAY_SIZE(poc_uart_layouts); i++) {
        if (!strcmp(layout->variant, poc_uart_layouts[i].variant) &&
            layout->base == poc_uart_layouts[i].base) {
            *base = layout->base;
            return true;
        }
    }
    return false;
}

static void poc_uart_update_irq(MSM5xxxPOCUARTBlock *u)
{
    bool irq = msm5xxx_uart_irq(&u->registers);
    MSM5xxxPOCMachineState *s = u->machine;

    if (u->irq == irq) {
        return;
    }
    u->irq = irq;
    if (u->uim) {
        msm5xxx_poc_chip_irq_set_level(1, 0x200, irq);
    } else if (u->base == 0x030007ac && s->rex_irq_enabled &&
        s->rex_irq_status_address == 0x03000620) {
        if (irq) {
            s->rex_irq_pending[0] |= 1U << 10;
        } else {
            s->rex_irq_pending[0] &= ~(1U << 10);
        }
        msm5xxx_poc_rex_irq_update(s);
    }
}

static void poc_uart_tick(MSM5xxxPOCUARTBlock *u)
{
    uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    uint64_t elapsed = now - u->last_ns;
    uint64_t next = 0;
    if (u->uim) {
        next = msm5xxx_uim_advance(u->uim, &u->registers, elapsed);
    } else {
        msm5xxx_uart_advance(&u->registers, elapsed);
        if (u->registers.tx_busy && u->registers.tx_enabled &&
            !(u->registers.mr1 & 0x40)) {
            next = u->registers.remaining_ns;
        }
    }
    u->last_ns = now;
    poc_uart_update_irq(u);
    if (next) {
        timer_mod_ns(u->timer, now + next);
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
    MSM5xxxPOCUARTBlock *u = opaque;
    uint16_t value = 0;
    poc_uart_tick(u);
    msm5xxx_uart_read(&u->registers, offset, &value);
    poc_uart_update_irq(u);
    return size == 1 ? value & 0xff : value;
}

static void poc_uart_write(void *opaque, hwaddr offset, uint64_t value,
                           unsigned size)
{
    MSM5xxxPOCUARTBlock *u = opaque;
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

static char *poc_uart_get_state(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    GString *state = g_string_new("[");
    bool comma = false;

    for (unsigned i = 0; i < ARRAY_SIZE(s->uart_blocks); i++) {
        MSM5xxxPOCUARTBlock *u = &s->uart_blocks[i];
        if (!u->enabled) {
            continue;
        }
        if (comma) {
            g_string_append_c(state, ',');
        }
        g_string_append_printf(state,
            "{\"base\":%u,\"txcount\":%u,\"rxcount\":%u,"
            "\"txbusy\":%s,\"irqlevel\":%s,\"acceptedcount\":%" G_GUINT64_FORMAT
            ",\"lastbyte\":%u}", (unsigned)u->base, u->registers.tx_count,
            u->registers.rx_count, u->registers.tx_busy ? "true" : "false",
            u->irq ? "true" : "false", u->accepted, u->last_byte);
        comma = true;
    }
    g_string_append_c(state, ']');
    return g_string_free(state, false);
}

static bool poc_uim_get_present(Object *obj, Error **errp)
{
    return MSM5XXX_POC_MACHINE(obj)->uim_present;
}

static void poc_uim_set_present(Object *obj, bool present, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    if (s->cpu) {
        error_setg(errp, "uim-card must be set before realization");
        return;
    }
    s->uim_present = present;
}

static char *poc_uim_get_storage(Object *obj, Error **errp)
{
    return g_strdup(MSM5XXX_POC_MACHINE(obj)->uim_storage);
}

static void poc_uim_set_storage(Object *obj, const char *path, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    if (s->cpu || !path || !*path) {
        error_setg(errp, "uim-storage requires a path before realization");
        return;
    }
    g_free(s->uim_storage);
    s->uim_storage = g_strdup(path);
}

static bool poc_uim_save(void *opaque, const MSM5xxxUIMImage *image)
{
    MSM5xxxPOCMachineState *s = opaque;
    return g_file_set_contents(s->uim_storage, (const char *)image,
                               sizeof(*image), NULL);
}

static void poc_uim_gpio(MSM5xxxPOCUARTBlock *u, unsigned address,
                         uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = u->machine;
    poc_uart_tick(u);
    msm5xxx_poc_bank_ram_write(s, address, value, size);
    bool powered = !(msm5xxx_poc_bank_ram_read(s, 0x724, 1) & 0x40);
    bool released = msm5xxx_poc_bank_ram_read(s, 0x721, 1) & 2;
    msm5xxx_uim_lines(u->uim, &u->registers, powered && released);
    poc_uart_tick(u);
}

static void poc_uim_reset_write(void *opaque, uint32_t offset, uint64_t value,
                                unsigned size)
{
    poc_uim_gpio(opaque, 0x721 + offset, value, size);
}

static void poc_uim_power_write(void *opaque, uint32_t offset, uint64_t value,
                                unsigned size)
{
    poc_uim_gpio(opaque, 0x724 + offset, value, size);
}

static void poc_uim_attach(MSM5xxxPOCMachineState *s)
{
    MSM5xxxPOCUARTBlock *u = &s->uart_blocks[1];
    MSM5xxxUIM *card = &s->uim_slot.card;
    g_autofree char *image = NULL;
    gsize size = 0;

    if (!u->enabled || u->base != 0x03000e8c || !s->uim_storage ||
        !g_file_get_contents(s->uim_storage, &image, &size, NULL) ||
        size != sizeof(card->image) || memcmp(image, "UIM1", 4) ||
        (uint8_t)image[12] > 3) {
        error_report("uim-card requires UART2 and a valid card image");
        exit(EXIT_FAILURE);
    }
    memcpy(&card->image, image, size);
    card->save = poc_uim_save;
    card->opaque = s;
    u->uim = &s->uim_slot;
    /* The adjacent low GPIO byte can belong to an existing board input. */
    const MSM5xxxPOCBankRangeDesc reset = {
        .offset = 0x721, .size = 1, .name = "uim.reset",
        .write = poc_uim_reset_write, .opaque = u,
    };
    const MSM5xxxPOCBankRangeDesc power = {
        .offset = 0x724, .size = 1, .name = "uim.power",
        .write = poc_uim_power_write, .opaque = u,
    };
    msm5xxx_poc_bank_register(s, &reset);
    msm5xxx_poc_bank_register(s, &power);
}

static void poc_uart_finalize(MSM5xxxPOCMachineState *s)
{
    g_free(s->uim_storage);
}

static void poc_uart_block_class_init(ObjectClass *oc)
{
    object_class_property_add_bool(oc, "uim-card", poc_uim_get_present,
                                   poc_uim_set_present);
    object_class_property_add_str(oc, "uim-storage", poc_uim_get_storage,
                                  poc_uim_set_storage);
    object_class_property_add_str(oc, "uart-block-state", poc_uart_get_state,
                                  NULL);
}

static void poc_uart_block_init(MSM5xxxPOCMachineState *s)
{
    const MSM5xxxPOCBlockLayout *layouts[] = {
        s->chip_layout ? &s->chip_layout->uart : NULL,
        s->chip_layout ? &s->chip_layout->uart_secondary : NULL,
    };

    for (unsigned i = 0; i < ARRAY_SIZE(layouts); i++) {
        MSM5xxxPOCUARTBlock *u = &s->uart_blocks[i];
        u->enabled = poc_uart_layout_base(layouts[i], &u->base);
        if (!u->enabled) {
            continue;
        }
        u->machine = s;
        u->timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, poc_uart_timer, u);
        memory_region_init_io(&u->region, OBJECT(s), &poc_uart_ops, u,
                              "msm5xxx-poc.uart-block", 0x38);
        memory_region_add_subregion_overlap(get_system_memory(), u->base,
                                            &u->region, 4);
    }
    if (s->uim_present) {
        poc_uim_attach(s);
    }
}

static void poc_uart_block_reset(MSM5xxxPOCMachineState *s)
{
    for (unsigned i = 0; i < ARRAY_SIZE(s->uart_blocks); i++) {
        MSM5xxxPOCUARTBlock *u = &s->uart_blocks[i];
        if (!u->enabled) {
            continue;
        }
        timer_del(u->timer);
        msm5xxx_uart_reset(&u->registers);
        if (u->uim) {
            msm5xxx_uim_lines(u->uim, &u->registers, false);
        }
        poc_uart_update_irq(u);
        u->accepted = 0;
        u->last_byte = 0;
        u->last_ns = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    }
}

static MSM5xxxPOCBlock poc_uart_block = {
    .name = "uart",
    .class_init = poc_uart_block_class_init,
    .init = poc_uart_block_init,
    .reset = poc_uart_block_reset,
    .finalize = poc_uart_finalize,
};
MSM5XXX_POC_BLOCK(poc_uart_block)
