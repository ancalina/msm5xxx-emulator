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
/* split-source-end: f119c596c03bbbf6 */
/* split-source: 759758ed660af8e2 */


static void msm5xxx_poc_uart_console_reject(MSM5xxxPOCMachineState *s,
                                           const char *reason)
{
    s->uart_console_rejected = true;
    s->uart_console_reject_reason = reason;
    /* Disable only this overlay before replaying the original bus access. */
    memory_region_set_enabled(&s->uart_console_region, false);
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
/* split-source-end: 8312cde253da2bd3 */
/* split-source: ef273f2e324cd0af */


/* split-source-end: ef273f2e324cd0af */
/* split-source: 52750ffa69a32956 */


/* split-source-end: 52750ffa69a32956 */
/* split-source: a5c3abb0775c3198 */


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




/* split-source-end: a5e6ecddb3b815d2 */
/* split-source: 352f91c6733a29c1 */


/* split-source-end: 352f91c6733a29c1 */
/* split-source: b5bbe96aba1bf6d5 */


/* split-source-end: b5bbe96aba1bf6d5 */
/* split-source: 26eb1c990dd9b311 */


/* split-source-end: 26eb1c990dd9b311 */
/* split-source: 364f4525df7469dd */


/* split-source-end: 364f4525df7469dd */
/* split-source: 12fcfa37e8dcf539 */


/* split-source-end: 12fcfa37e8dcf539 */
/* split-source: 4076c486834fea80 */


/* split-source-end: 4076c486834fea80 */
/* split-source: 869586ad312a7274 */


/* split-source-end: 869586ad312a7274 */
/* split-source: 96992797d459a620 */


static MemTxResult msm5xxx_poc_uart_console_read(void *opaque, hwaddr offset,
                                                uint64_t *value, unsigned size,
                                                MemTxAttrs attrs)
{
    return msm5xxx_poc_uart_console_read_fixed(opaque, offset, value, size, attrs);
}
/* split-source-end: 96992797d459a620 */
/* split-source: 5d24f0173b0b2788 */


static MemTxResult msm5xxx_poc_uart_console_write(void *opaque, hwaddr offset,
                                                 uint64_t value, unsigned size,
                                                 MemTxAttrs attrs)
{
    return msm5xxx_poc_uart_console_write_fixed(opaque, offset, value, size, attrs);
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


/* split-source-end: 94f17b36b999f3c3 */
/* split-source: 39005b1c9a988306 */


/* split-source-end: 39005b1c9a988306 */
/* split-source: 6cb882d17ccb5023 */


/* The source-qualified ready bridge already identifies these classic UART
 * aliases. Existing UART owners keep their admission and status semantics. */
/* split-source-end: 6cb882d17ccb5023 */
/* split-source: 09db89a721c20e87 */


/* split-source-end: 09db89a721c20e87 */
/* split-source: 7ec922fa09e65912 */


/* split-source-end: 7ec922fa09e65912 */
/* split-source: deb7845964b7d223 */


/* split-source-end: deb7845964b7d223 */
/* split-source: db180919ef82e38b */


/* split-source-end: db180919ef82e38b */
/* split-source: 6c47343d3037aaed */


/* split-source-end: 6c47343d3037aaed */
/* split-source: dddeaee099c81a6d */


/* split-source-end: dddeaee099c81a6d */
/* split-source: f62d9b5ecab3f828 */


/* split-source-end: f62d9b5ecab3f828 */
/* split-source: b08c62c3e70b9aac */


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
