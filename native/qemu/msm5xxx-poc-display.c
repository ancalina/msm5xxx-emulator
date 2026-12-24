#include "msm5xxx-poc-internal.h"

static uint32_t msm5xxx_poc_dmd5100_read_base(MSM5xxxPOCMachineState *s);
static bool msm5xxx_poc_dmd5100_active(MSM5xxxPOCMachineState *s);
static void msm5xxx_poc_dmd5100_regions(MSM5xxxPOCMachineState *s, bool forwarding);
static void msm5xxx_poc_dmd5100_record_rejection(MSM5xxxPOCMachineState *s,
    bool write, unsigned port, hwaddr offset, unsigned size, uint64_t value,
    MemTxResult result, unsigned phase, unsigned pairs);
static void msm5xxx_poc_dmd5100_reject(MSM5xxxPOCMachineState *s);
static bool msm5xxx_poc_dmd5100_pc(MSM5xxxPOCMachineState *s, unsigned offset);
static MemTxResult msm5xxx_poc_dmd5100_forward(MSM5xxxPOCDMD5100Port *port,
    hwaddr offset, uint64_t *value, unsigned size, MemTxAttrs attrs, bool write);
static bool msm5xxx_poc_dmd5000_descriptors_valid(MSM5xxxPOCMachineState *s);
static bool msm5xxx_poc_dmd5000_write_next(MSM5xxxPOCMachineState *s,
    unsigned port, uint64_t value, unsigned size);
static bool msm5xxx_poc_dmd5000_read_context(MSM5xxxPOCMachineState *s, bool even,
                                            unsigned index);
static bool msm5xxx_poc_dmd5100_write_next(MSM5xxxPOCMachineState *s,
                                          unsigned port, uint64_t value, unsigned size);
static MemTxResult msm5xxx_poc_dmd5100_write(void *opaque, hwaddr offset,
                                            uint64_t value, unsigned size, MemTxAttrs attrs);
static MemTxResult msm5xxx_poc_dmd5100_read(void *opaque, hwaddr offset,
    uint64_t *value, unsigned size, MemTxAttrs attrs);
static uint64_t msm5xxx_poc_dmd_5500_start_read(void *opaque,
                                                hwaddr offset,
                                                unsigned size);
static bool msm5xxx_poc_dmd_5500_pc_is(MSM5xxxPOCMachineState *s,
                                        uint32_t offset);
static void msm5xxx_poc_dmd_5500_start_write(void *opaque, hwaddr offset,
                                              uint64_t value, unsigned size);
static uint64_t msm5xxx_poc_dmd_5500_completion_read(void *opaque,
                                                      hwaddr offset,
                                                      unsigned size);
static void msm5xxx_poc_dmd_5500_completion_write(void *opaque,
                                                   hwaddr offset,
                                                   uint64_t value,
                                                   unsigned size);
static uint64_t msm5xxx_poc_dc0_read(void *opaque, hwaddr offset,
                                     unsigned size);
static void msm5xxx_poc_dc0_write(void *opaque, hwaddr offset,
                                  uint64_t value, unsigned size);
static uint64_t msm5xxx_poc_lcd029_read(void *opaque, hwaddr offset,
                                      unsigned size);
static void msm5xxx_poc_lcd029_write(void *opaque, hwaddr offset,
                                    uint64_t value, unsigned size);
static uint64_t msm5xxx_poc_lcd_aperture_read(void *opaque, hwaddr offset,
                                              unsigned size);
static void msm5xxx_poc_lcd_aperture_write(void *opaque, hwaddr offset,
                                           uint64_t value, unsigned size);
static uint64_t msm5xxx_poc_lcd_read(void *opaque, hwaddr offset,
                                     unsigned size);
static void msm5xxx_poc_lcd_write(void *opaque, hwaddr offset,
                                  uint64_t value, unsigned size);
static int msm5xxx_poc_ma5_shared_lcd_route(MSM5xxxPOCLCDPort *port,
                                           hwaddr offset, unsigned size);
static MemTxResult msm5xxx_poc_ma5_shared_lcd_read(
    void *opaque, hwaddr offset, uint64_t *value, unsigned size,
    MemTxAttrs attrs);
static MemTxResult msm5xxx_poc_ma5_shared_lcd_write(
    void *opaque, hwaddr offset, uint64_t value, unsigned size,
    MemTxAttrs attrs);
static uint64_t msm5xxx_poc_direct_lcd_read(void *opaque, hwaddr offset,
                                             unsigned size);
static void msm5xxx_poc_direct_lcd_write(void *opaque, hwaddr offset,
                                        uint64_t value, unsigned size);
static uint64_t msm5xxx_poc_direct_lcd_control_read(void *opaque,
                                                  hwaddr offset, unsigned size);
static void msm5xxx_poc_direct_lcd_control_write(void *opaque, hwaddr offset,
                                                uint64_t value, unsigned size);
static uint64_t msm5xxx_poc_indexed_18_read(void *opaque, hwaddr offset,
                                          unsigned size);
static void msm5xxx_poc_indexed_18_write(void *opaque, hwaddr offset,
                                       uint64_t value, unsigned size);
static void msm5xxx_poc_external_lcd_18_window_command(
    MSM5xxxPOCMachineState *s, uint16_t value);
static void msm5xxx_poc_external_lcd_18_window_advance(
    MSM5xxxPOCMachineState *s);
static uint64_t msm5xxx_poc_external_lcd_18_window_read(
    void *opaque, hwaddr offset, unsigned size);
static void msm5xxx_poc_external_lcd_18_window_write(
    void *opaque, hwaddr offset, uint64_t value, unsigned size);
static uint64_t msm5xxx_poc_external_lcd_read(void *opaque, hwaddr offset,
                                              unsigned size);
static void msm5xxx_poc_external_lcd_write(void *opaque, hwaddr offset,
                                           uint64_t value, unsigned size);
static uint64_t msm5xxx_poc_boot_lcd_read(void *opaque, hwaddr offset,
                                         unsigned size);
static void msm5xxx_poc_boot_lcd_write(void *opaque, hwaddr offset,
                                      uint64_t value, unsigned size);
/* split-source: 0d2ecc01b0c3107b */


const hwaddr msm5xxx_poc_lcd_bases[MSM5XXX_POC_LCD_PORTS] = {
    0x02000000, 0x02800000, 0x02c00000, 0x02200000,
};
/* split-source-end: 0d2ecc01b0c3107b */
/* split-source: 6db6c6eb05710fb1 */

static const hwaddr dmd5100_ports[] = {
    0x0300004c, 0x03000050, 0x0300005c, 0x030007e8, 0x030007ec
};
/* split-source-end: 6db6c6eb05710fb1 */
/* split-source: 49e3205026a700ab */


bool msm5xxx_poc_lcd_stream_append(MSM5xxxPOCMachineState *s,
                                          uint8_t kind, uint8_t size,
                                          uint32_t address, uint32_t value,
                                          uint32_t auxiliary)
{
    uint8_t record[MSM5XXX_POC_LCD_STREAM_RECORD_SIZE] = { kind, size };

    msm5xxx_poc_backing_write(record, 4, address, 4);
    msm5xxx_poc_backing_write(record, 8, value, 4);
    msm5xxx_poc_backing_write(record, 12, auxiliary, 4);
    if (msm5xxx_display_bridge_record(s->display_bridge, record)) {
        return true;
    }
    if (s->lcd_trace_buffer->len + sizeof(record) >
        (s->boot_nand_word ? 8u : 1u) * MSM5XXX_POC_LCD_STREAM_SIZE +
        (s->display_bridge ? MSM5XXX_DISPLAY_MAX_MESSAGE : 0)) {
        if (s->verification_lossless) {
            int written = qemu_chr_fe_write_all(&s->lcd_trace_chr,
                s->lcd_trace_buffer->data, s->lcd_trace_buffer->len);
            if (written < 0 || (size_t)written != s->lcd_trace_buffer->len) {
                error_report("verification LCD stream failed");
                exit(EXIT_FAILURE);
            }
            msm5xxx_display_bridge_sent(s->display_bridge, written);
            g_byte_array_remove_range(s->lcd_trace_buffer, 0, written);
        } else {
            s->lcd_trace_overflow = true;
            s->verification_stream_drops++;
            return false;
        }
    }
    g_byte_array_append(s->lcd_trace_buffer, record, sizeof(record));
    return true;
}
/* split-source-end: 49e3205026a700ab */
/* split-source: 2e5635744971a25d */


int msm5xxx_poc_lcd_trace_drain(MSM5xxxPOCMachineState *s)
{
    int written;
    if (!s->lcd_trace_buffer || !s->lcd_trace_buffer->len) {
        return 0;
    }
    written = qemu_chr_fe_write(&s->lcd_trace_chr,
                                s->lcd_trace_buffer->data,
                                s->lcd_trace_buffer->len);
    if (written > 0) {
        msm5xxx_display_bridge_sent(s->display_bridge, written);
        g_byte_array_remove_range(s->lcd_trace_buffer, 0, written);
    }
    return written;
}

void msm5xxx_poc_lcd_trace_flush(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;
    CPUClass *cc = CPU_GET_CLASS(s->cpu);
    uint64_t instructions = icount_get_raw();
    int written;

    msm5xxx_poc_audio_stream_status(s);
    msm5xxx_poc_lcd_stream_append(
        s, MSM5XXX_POC_LCD_STREAM_TELEMETRY, 0,
        cc->get_pc(CPU(s->cpu)), instructions, instructions >> 32
    );
    msm5xxx_poc_lcd_stream_append(
        s, MSM5XXX_POC_DEVICE_STREAM_TELEMETRY, s->ready_poll_status,
        s->ready_poll_phase | (s->ready_poll_cycles << 8),
        s->ready_poll_reads, s->ready_poll_responses
    );
    msm5xxx_poc_audio_pcm_telemetry(s);
    msm5xxx_display_bridge_checkpoint(s->display_bridge);
    written = msm5xxx_poc_lcd_trace_drain(s);
    if (written > 0) {
        msm5xxx_poc_audio_stream_status(s);
    }
    timer_mod(s->lcd_trace_timer,
              qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + 33);
}
/* split-source-end: 2e5635744971a25d */
/* split-source: 4be6a93bfe9cc991 */


static uint32_t msm5xxx_poc_dmd5100_read_base(MSM5xxxPOCMachineState *s)
{
    /* The dual-descriptor legacy driver reads back at 768/76c (base 760). */
    return s->dmd5100_read_base ? s->dmd5100_read_base : s->dmd5000_dual ? 0x03000760 : 0x030007e0;
}
/* split-source-end: 4be6a93bfe9cc991 */
/* split-source: 503a6bb7105ec5e9 */


hwaddr msm5xxx_poc_dmd5100_port_address(MSM5xxxPOCMachineState *s, unsigned index)
{
    return index < 3 ? dmd5100_ports[index] :
        msm5xxx_poc_dmd5100_read_base(s) + (index == 3 ? 8 : 12);
}
/* split-source-end: 503a6bb7105ec5e9 */
/* split-source: 8a620f3b73d5a99c */


static bool msm5xxx_poc_dmd5100_active(MSM5xxxPOCMachineState *s)
{
    return s->dmd5100_phase >= DMD5100_HOLD && s->dmd5100_phase <= DMD5100_ODD_DONE;
}
/* split-source-end: 8a620f3b73d5a99c */
/* split-source: ecd8d31340234298 */


static void msm5xxx_poc_dmd5100_regions(MSM5xxxPOCMachineState *s, bool forwarding)
{
    if (s->dmd5100_mapped) {
        for (unsigned i = 0; i < 5; i++) {
            memory_region_set_enabled(&s->dmd5100_region[i],
                !forwarding && (i == 2 || msm5xxx_poc_dmd5100_active(s)));
        }
    }
}
/* split-source-end: ecd8d31340234298 */
/* split-source: f2f01f4ada47f5b8 */


static void msm5xxx_poc_dmd5100_record_rejection(MSM5xxxPOCMachineState *s,
    bool write, unsigned port, hwaddr offset, unsigned size, uint64_t value,
    MemTxResult result, unsigned phase, unsigned pairs)
{
    if (s->dmd5100_first_rejection || !s->cpu || !msm5xxx_poc_boot_storage_guest(s)) {
        return;
    }
    s->dmd5100_rejection_write = write;
    s->dmd5100_rejection_port = port;
    s->dmd5100_rejection_offset = offset;
    s->dmd5100_rejection_size = size;
    s->dmd5100_rejection_result = result;
    s->dmd5100_rejection_value_valid = write || result == MEMTX_OK;
    s->dmd5100_rejection_value = value;
    s->dmd5100_rejection_phase = phase;
    s->dmd5100_rejection_pairs = pairs;
    s->dmd5100_rejection_pc = s->cpu->env.regs[15];
    uint32_t recovered_pc = 0;
    s->dmd5100_rejection_recovered_pc_valid = msm5xxx_poc_mmio_access_pc(s, &recovered_pc);
    s->dmd5100_rejection_recovered_pc = s->dmd5100_rejection_recovered_pc_valid ? recovered_pc : 0;
    s->dmd5100_rejection_lr = s->cpu->env.regs[14];
    memcpy(s->dmd5100_rejection_regs, s->cpu->env.regs, sizeof(s->dmd5100_rejection_regs));
    s->dmd5100_rejection_cpsr = cpsr_read(&s->cpu->env);
    s->dmd5100_rejection_sctlr = s->cpu->env.cp15.sctlr_el[1];
    s->dmd5100_rejection_fcse_ns = s->cpu->env.cp15.fcseidr_ns;
    s->dmd5100_rejection_fcse_s = s->cpu->env.cp15.fcseidr_s;
    s->dmd5100_first_rejection = true;
}
/* split-source-end: f2f01f4ada47f5b8 */
/* split-source: d1317babf0bf2422 */


static void msm5xxx_poc_dmd5100_reject(MSM5xxxPOCMachineState *s)
{
    s->dmd5100_phase = DMD5100_REJECTED;
    s->dmd5100_barrier = s->dmd5100_half_pending = false;
    if (s->dmd5100_rejections != UINT64_MAX) {
        s->dmd5100_rejections++;
    }
    msm5xxx_poc_dmd5100_regions(s, false);
}
/* split-source-end: d1317babf0bf2422 */
/* split-source: 967a1dc487e5d190 */


void msm5xxx_poc_dmd5100_reset(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;
    s->dmd5100_phase = DMD5100_IDLE;
    s->dmd5100_reset_released = false;
    s->dmd5000_released = false;
    s->dmd5000_selected = 2;
    s->dmd5100_pairs = s->dmd5100_even_reads = s->dmd5100_odd_reads = 0;
    s->dmd5100_rejections = 0;
    s->dmd5100_first_rejection = false;
    s->dmd5100_rejection_write = s->dmd5100_rejection_value_valid = false;
    s->dmd5100_rejection_port = s->dmd5100_rejection_size = s->dmd5100_rejection_result = 0;
    s->dmd5100_rejection_phase = s->dmd5100_rejection_pairs = 0;
    s->dmd5100_rejection_pc = s->dmd5100_rejection_lr = 0;
    s->dmd5100_rejection_recovered_pc_valid = false;
    s->dmd5100_rejection_recovered_pc = 0;
    memset(s->dmd5100_rejection_regs, 0, sizeof(s->dmd5100_rejection_regs));
    s->dmd5100_rejection_cpsr = s->dmd5100_rejection_fcse_ns = s->dmd5100_rejection_fcse_s = 0;
    s->dmd5100_rejection_offset = s->dmd5100_rejection_value = s->dmd5100_rejection_sctlr = 0;
    s->dmd5100_barrier = s->dmd5100_half_pending = false;
    msm5xxx_poc_dmd5100_regions(s, false);
}
/* split-source-end: 967a1dc487e5d190 */
/* split-source: c398fc616e87ff5b */


static bool msm5xxx_poc_dmd5100_pc(MSM5xxxPOCMachineState *s, unsigned offset)
{
    uint32_t pc;
    if ((s->dmd5100_layout == 1 || s->dmd5100_layout == 2) &&
        offset >= 0x5e && offset <= 0xb8) {
        offset += 6;
    }
    return msm5xxx_poc_boot_storage_guest(s) && s->cpu->env.thumb &&
        !(s->cpu->env.cp15.sctlr_el[1] & 1) && !s->cpu->env.cp15.fcseidr_ns &&
        !s->cpu->env.cp15.fcseidr_s && msm5xxx_poc_mmio_access_pc(s, &pc) &&
        pc == s->dmd5100_entry + offset;
}
/* split-source-end: c398fc616e87ff5b */
/* split-source: aa7838cb5acca6a6 */


static MemTxResult msm5xxx_poc_dmd5100_forward(MSM5xxxPOCDMD5100Port *port,
    hwaddr offset, uint64_t *value, unsigned size, MemTxAttrs attrs, bool write)
{
    MSM5xxxPOCMachineState *s = port->machine;
    uint8_t bytes[8] = {0};
    MemTxResult result;
    if (port->index >= 5 || !size || size > sizeof(bytes) ||
        offset > UINT64_MAX - msm5xxx_poc_dmd5100_port_address(s, port->index)) {
        return MEMTX_ERROR;
    }
    if (s->dmd5100_ram_verified && offset < 4 && size <= 4 - offset) {
        uint8_t *ram = memory_region_get_ram_ptr(&s->msm);
        uint64_t at = msm5xxx_poc_dmd5100_port_address(s, port->index) - MSM5XXX_POC_MSM_BASE + offset;
        if (write) {
            msm5xxx_poc_backing_write(ram, at, *value, size);
            memory_region_set_dirty(&s->msm, at, size);
        } else {
            *value = msm5xxx_poc_backing_read(ram, at, size);
        }
        return MEMTX_OK;
    }
    msm5xxx_poc_dmd5100_regions(s, true);
    if (write) {
        msm5xxx_poc_backing_write(bytes, 0, *value, size);
        result = address_space_write(&address_space_memory,
            msm5xxx_poc_dmd5100_port_address(s, port->index) + offset, attrs, bytes, size);
    } else {
        result = address_space_read(&address_space_memory,
            msm5xxx_poc_dmd5100_port_address(s, port->index) + offset, attrs, bytes, size);
        if (result == MEMTX_OK) {
            *value = msm5xxx_poc_backing_read(bytes, 0, size);
        }
    }
    msm5xxx_poc_dmd5100_regions(s, false);
    return result;
}
/* split-source-end: aa7838cb5acca6a6 */
/* split-source: a5579bc2aca0d3f6 */


/* Loader devices fill ROM after machine initialization. Validate content only
 * at a qualified guest hold, while topology was already checked at init. */
static bool msm5xxx_poc_dmd5000_descriptors_valid(MSM5xxxPOCMachineState *s)
{
    const uint8_t *rom = memory_region_get_ram_ptr(&s->nor);
    for (unsigned i = 0; i < 2; i++) {
        uint64_t desc = s->dmd5000_descriptor[i], payload = s->dmd5000_payload[i];
        if (desc + 8 > s->primary_nor_size ||
            payload + 4ULL * s->dmd5100_count > s->primary_nor_size ||
            ldl_le_p(rom + desc) != payload || lduw_le_p(rom + desc + 4) != 0 ||
            lduw_le_p(rom + desc + 6) != 2 * s->dmd5100_count) {
            return false;
        }
    }
    return true;
}
/* split-source-end: a5579bc2aca0d3f6 */
/* split-source: d7c40ad0bf055d0b */


static bool msm5xxx_poc_dmd5000_write_next(MSM5xxxPOCMachineState *s,
    unsigned port, uint64_t value, unsigned size)
{
    /* Mode, pair (and its second branch), release, readback, rewinds, close. */
    static const struct DMD5000Layout {
        uint16_t mode, odd, even, branch, release, readback, rewind, second, close;
    } layouts[] = {
        {0x32, 0x52, 0x58, 0x20, 0x8a, 0x98, 0x9c, 0xfa, 0x160},
        {0x34, 0x56, 0x5c, 0x22, 0x90, 0x9e, 0xa2, 0xf4, 0x150},
    };
    const struct DMD5000Layout *pc = &layouts[s->dmd5000_layout];
    uint32_t *r = s->cpu->env.regs;
    unsigned p = s->dmd5100_phase, n = s->dmd5100_count;
    uint32_t descriptor = r[s->dmd5000_layout ? 2 : 3];
    if (port == 2 && size == 1 && value == 0 && r[7] == 0 &&
        msm5xxx_poc_dmd5100_pc(s, 0x1a)) {
        if (!msm5xxx_poc_dmd5000_descriptors_valid(s)) {
            return false;
        }
        s->dmd5100_phase = DMD5100_HOLD;
        s->dmd5100_pairs = s->dmd5100_even_reads = s->dmd5100_odd_reads = 0;
        s->dmd5100_barrier = s->dmd5100_half_pending = false;
        s->dmd5000_released = false;
        s->dmd5000_selected = 2;
        return true;
    }
    bool mode = port == 0 && size == 2 && value == 0 && p == DMD5100_HOLD &&
        r[7] == 0 && msm5xxx_poc_dmd5100_pc(s, pc->mode);
    if (mode && s->dmd5000_layout) {
        /* The descriptor pointer is gone here; the first pair selects it. */
        s->dmd5100_phase = DMD5100_PROGRAM;
        return true;
    }
    if (mode || (s->dmd5000_layout && port == 1 && p == DMD5100_PROGRAM &&
                 s->dmd5000_selected > 1)) {
        for (unsigned i = 0; i < 2; i++) {
            if (descriptor == s->dmd5000_descriptor[i]) {
                s->dmd5000_selected = i;
                s->dmd5100_descriptor = s->dmd5000_descriptor[i];
                s->dmd5100_payload = s->dmd5000_payload[i];
            }
        }
        if (mode && s->dmd5000_selected < 2) {
            s->dmd5100_phase = DMD5100_PROGRAM;
            return true;
        }
    }
    if (s->dmd5000_selected > 1) {
        return false;
    }
    unsigned branch = s->dmd5000_selected == 0 ? pc->branch : 0;
    if (port == 1 && size == 2 && value <= UINT16_MAX && p == DMD5100_PROGRAM &&
        descriptor == s->dmd5100_descriptor && r[7] == 2 * s->dmd5100_pairs &&
        s->dmd5100_pairs < n) {
        if (!s->dmd5100_half_pending && msm5xxx_poc_dmd5100_pc(s, pc->odd + branch)) {
            s->dmd5100_odd[s->dmd5100_pairs] = value;
            s->dmd5100_half_pending = true;
            return true;
        }
        if (s->dmd5100_half_pending && msm5xxx_poc_dmd5100_pc(s, pc->even + branch) &&
            r[s->dmd5000_layout ? 1 : 2] == s->dmd5100_payload) {
            s->dmd5100_even[s->dmd5100_pairs++] = value;
            s->dmd5100_half_pending = false;
            if (s->dmd5100_pairs == n) {
                s->dmd5100_phase = DMD5100_FULL;
            }
            return true;
        }
        return false;
    }
    if (port == 2 && size == 1 && value == 1 && p == DMD5100_FULL &&
        !s->dmd5000_released && msm5xxx_poc_dmd5100_pc(s, pc->release)) {
        s->dmd5000_released = true;
    } else if (port == 3 && size == 1 && value == 0x0e && p == DMD5100_FULL &&
        s->dmd5000_released && msm5xxx_poc_dmd5100_pc(s, pc->readback)) {
        s->dmd5100_phase = DMD5100_MODE;
    } else if (port == 4 && size == 1 && value == 0 && p == DMD5100_MODE &&
        msm5xxx_poc_dmd5100_pc(s, pc->rewind)) {
        s->dmd5100_phase = DMD5100_EVEN;
        s->dmd5100_barrier = false;
    } else if (port == 4 && size == 1 && value == 0 && p == DMD5100_EVEN_DONE &&
        msm5xxx_poc_dmd5100_pc(s, pc->second)) {
        s->dmd5100_phase = DMD5100_ODD;
        s->dmd5100_barrier = false;
    } else if (port == 3 && size == 1 && value == 0 && p == DMD5100_ODD_DONE &&
        msm5xxx_poc_dmd5100_pc(s, pc->close)) {
        s->dmd5100_phase = DMD5100_CLOSED;
    } else {
        return false;
    }
    return true;
}
/* split-source-end: d7c40ad0bf055d0b */
/* split-source: 43b4d6018e34062b */


static bool msm5xxx_poc_dmd5000_read_context(MSM5xxxPOCMachineState *s, bool even,
                                            unsigned index)
{
    uint32_t *r = s->cpu->env.regs;
    unsigned branch = s->dmd5000_selected == 0 ? 0x24 : 0;
    if (s->dmd5000_layout) {
        branch = s->dmd5000_selected == 0 ? (even ? 0x20 : 0x22) : 0;
        return s->dmd5000_selected < 2 && r[0] == index &&
            r[even ? 4 : 7] == 2 * index && r[even ? 6 : 4] == 0x03000760 &&
            r[2] == s->dmd5100_payload && r[3] == s->dmd5100_count &&
            msm5xxx_poc_dmd5100_pc(s, (even ? 0xc0 : 0x11a) + branch);
    }
    if (s->dmd5000_selected > 1 || r[0] != index ||
        !msm5xxx_poc_dmd5100_pc(s, (even ? 0xbc : 0x120) +
                                     (even ? branch : (branch ? 0x28 : 0)))) {
        return false;
    }
    if (even) {
        return r[7] == 0x03000760 && r[4] == 2 * index &&
            (s->dmd5000_selected == 0 ?
             r[1] == s->dmd5100_payload && r[2] == s->dmd5100_count :
             r[2] == s->dmd5100_payload && r[1] == s->dmd5100_count);
    }
    return r[6] == 2 * index && r[2] == s->dmd5100_payload &&
        r[1] == s->dmd5100_count;
}
/* split-source-end: 43b4d6018e34062b */
/* split-source: 71316d1b2bf31bee */


static bool msm5xxx_poc_dmd5100_write_next(MSM5xxxPOCMachineState *s,
                                          unsigned port, uint64_t value, unsigned size)
{
    uint32_t *r = s->cpu->env.regs;
    uint32_t n = s->dmd5100_count, p = s->dmd5100_phase;
    if (s->dmd5000_dual) {
        return msm5xxx_poc_dmd5000_write_next(s, port, value, size);
    }
    if (port == 2 && size == 1 && value == 0 &&
        msm5xxx_poc_dmd5100_pc(s, 0x1a) && r[7] == 0) {
        s->dmd5100_phase = DMD5100_HOLD;
        s->dmd5100_reset_released = false;
        s->dmd5100_pairs = s->dmd5100_even_reads = s->dmd5100_odd_reads = 0;
        s->dmd5100_barrier = s->dmd5100_half_pending = false;
    } else if (port == 0 && size == 2 && value == 0 && p == DMD5100_HOLD &&
               msm5xxx_poc_dmd5100_pc(s, 0x24) && !r[7] &&
               (s->dmd5100_layout >= 2 ? !r[0] : r[3] == s->dmd5100_descriptor)) {
        s->dmd5100_phase = DMD5100_PROGRAM;
    } else if (port == 1 && size == 2 && value <= UINT16_MAX && p == DMD5100_PROGRAM &&
               r[3] == s->dmd5100_descriptor && r[7] == 2 * s->dmd5100_pairs &&
               s->dmd5100_pairs < n) {
        if (!s->dmd5100_half_pending && msm5xxx_poc_dmd5100_pc(s, 0x3c)) {
            s->dmd5100_odd[s->dmd5100_pairs] = value;
            s->dmd5100_half_pending = true;
        } else if (s->dmd5100_half_pending && msm5xxx_poc_dmd5100_pc(s, 0x42) &&
                   r[2] == s->dmd5100_payload) {
            s->dmd5100_even[s->dmd5100_pairs++] = value;
            s->dmd5100_half_pending = false;
            if (s->dmd5100_pairs == n) {
                s->dmd5100_phase = DMD5100_FULL;
            }
        } else {
            return false;
        }
    } else if (port == 2 && size == 1 && value == 1 && p == DMD5100_FULL &&
               (s->dmd5100_layout == 1 || s->dmd5100_layout == 2) &&
               !s->dmd5100_reset_released && msm5xxx_poc_dmd5100_pc(s, 0x56) && r[7] == 2 * n) {
        s->dmd5100_reset_released = true;
    } else if (port == 3 && size == 1 && value == 0x0e && p == DMD5100_FULL &&
               ((s->dmd5100_layout != 1 && s->dmd5100_layout != 2) || s->dmd5100_reset_released) &&
               msm5xxx_poc_dmd5100_pc(s, 0x5e) && r[7] == 2 * n && r[6] == msm5xxx_poc_dmd5100_read_base(s)) {
        s->dmd5100_phase = DMD5100_MODE;
    } else if (port == 4 && size == 1 && value == 0 && p == DMD5100_MODE &&
               msm5xxx_poc_dmd5100_pc(s, 0x62) && r[7] == 2 * n && r[6] == msm5xxx_poc_dmd5100_read_base(s)) {
        s->dmd5100_phase = DMD5100_EVEN;
        s->dmd5100_barrier = false;
    } else if (port == 4 && size == 1 && value == 0 && p == DMD5100_EVEN_DONE &&
               msm5xxx_poc_dmd5100_pc(s, 0x8e) && r[7] == s->dmd5100_descriptor &&
               r[4] == 2 * n && r[2] == msm5xxx_poc_dmd5100_read_base(s)) {
        s->dmd5100_phase = DMD5100_ODD;
        s->dmd5100_barrier = false;
    } else if (port == 3 && size == 1 && value == 0 && p == DMD5100_ODD_DONE &&
               msm5xxx_poc_dmd5100_pc(s, 0xb8) && r[7] == n &&
               r[4] == s->dmd5100_payload && r[1] == 2 * n &&
               (s->dmd5100_layout == 2 ? (!r[3] && r[0] == n) : !r[0]) &&
               r[2] == msm5xxx_poc_dmd5100_read_base(s)) {
        s->dmd5100_phase = DMD5100_CLOSED;
    } else if (!(port == 2 && size == 1 && value == 1 && p == DMD5100_CLOSED &&
                 s->dmd5100_layout != 1 && s->dmd5100_layout != 2 &&
                 msm5xxx_poc_dmd5100_pc(s, 0xc8) && r[7] == n && r[4] == s->dmd5100_payload)) {
        return false;
    }
    return true;
}
/* split-source-end: 71316d1b2bf31bee */
/* split-source: fcbb07f6e137d3cd */


static MemTxResult msm5xxx_poc_dmd5100_write(void *opaque, hwaddr offset,
                                            uint64_t value, unsigned size, MemTxAttrs attrs)
{
    MSM5xxxPOCDMD5100Port *port = opaque;
    MSM5xxxPOCMachineState *s = port->machine;
    unsigned old_phase = s->dmd5100_phase, old_pairs = s->dmd5100_pairs;
    MemTxResult result = msm5xxx_poc_dmd5100_forward(port, offset, &value, size, attrs, true);
    if (msm5xxx_poc_boot_storage_guest(s)) {
        if (result != MEMTX_OK || offset ||
            !msm5xxx_poc_dmd5100_write_next(s, port->index, value, size)) {
            msm5xxx_poc_dmd5100_record_rejection(s, true, port->index, offset, size,
                value, result, old_phase, old_pairs);
            msm5xxx_poc_dmd5100_reject(s);
        }
        msm5xxx_poc_dmd5100_regions(s, false);
    }
    return result;
}
/* split-source-end: fcbb07f6e137d3cd */
/* split-source: 9398f01b772ec8ec */


static MemTxResult msm5xxx_poc_dmd5100_read(void *opaque, hwaddr offset,
    uint64_t *value, unsigned size, MemTxAttrs attrs)
{
    MSM5xxxPOCDMD5100Port *port = opaque;
    MSM5xxxPOCMachineState *s = port->machine;
    unsigned p = s->dmd5100_phase, i = s->dmd5100_even_reads, j = s->dmd5100_odd_reads;
    unsigned old_pairs = s->dmd5100_pairs;
    uint32_t *r = s->cpu->env.regs;
    bool guest = msm5xxx_poc_boot_storage_guest(s);
    bool even = p == DMD5100_EVEN && port->index == 3 && i < s->dmd5100_count;
    bool odd = p == DMD5100_ODD && port->index == 4 && j < s->dmd5100_count;
    if (!offset && size == 2 && s->dmd5100_pairs == s->dmd5100_count && (even || odd)) {
        if (!guest) {
            *value = even ? s->dmd5100_even[i] : s->dmd5100_odd[j];
            return MEMTX_OK;
        }
        if (s->dmd5100_barrier &&
            ((s->dmd5000_dual && msm5xxx_poc_dmd5000_read_context(s, even, even ? i : j)) ||
             (!s->dmd5000_dual && ((even && msm5xxx_poc_dmd5100_pc(s, 0x78) && r[7] == s->dmd5100_descriptor &&
              r[2] == s->dmd5100_payload && r[4] == 2 * i && r[0] == i && r[3] == s->dmd5100_count) ||
             (odd && msm5xxx_poc_dmd5100_pc(s, 0xa4) && r[7] == s->dmd5100_count &&
              r[4] == s->dmd5100_payload && r[1] == 2 * j && r[0] == j && r[2] == msm5xxx_poc_dmd5100_read_base(s)))))) {
            *value = even ? s->dmd5100_even[i++] : s->dmd5100_odd[j++];
            s->dmd5100_even_reads = i;
            s->dmd5100_odd_reads = j;
            if (even && i == s->dmd5100_count) {
                s->dmd5100_phase = DMD5100_EVEN_DONE;
            } else if (odd && j == s->dmd5100_count) {
                s->dmd5100_phase = DMD5100_ODD_DONE;
            }
            return MEMTX_OK;
        }
    }
    MemTxResult result = msm5xxx_poc_dmd5100_forward(port, offset, value, size, attrs, false);
    if (guest && msm5xxx_poc_dmd5100_active(s)) {
        bool barrier = !offset && size == 1 && port->index == 3 && !s->dmd5100_barrier &&
            ((s->dmd5000_dual &&
              ((p == DMD5100_EVEN && !i && msm5xxx_poc_dmd5100_pc(s, s->dmd5000_layout ? 0xa4 : 0x9e)) ||
               (p == DMD5100_ODD && !j && msm5xxx_poc_dmd5100_pc(s, s->dmd5000_layout ? 0xf8 : 0xfc)))) ||
             (!s->dmd5000_dual && ((p == DMD5100_EVEN && !i && msm5xxx_poc_dmd5100_pc(s, 0x64) &&
              r[7] == 2 * s->dmd5100_count && r[6] == msm5xxx_poc_dmd5100_read_base(s)) ||
             (p == DMD5100_ODD && !j && msm5xxx_poc_dmd5100_pc(s, 0x90) &&
              r[7] == s->dmd5100_descriptor && r[2] == msm5xxx_poc_dmd5100_read_base(s)))));
        if (result == MEMTX_OK && barrier) {
            s->dmd5100_barrier = true;
        } else {
            msm5xxx_poc_dmd5100_record_rejection(s, false, port->index, offset, size,
                result == MEMTX_OK ? *value : 0, result, p, old_pairs);
            msm5xxx_poc_dmd5100_reject(s);
        }
    }
    return result;
}
/* split-source-end: 9398f01b772ec8ec */
/* split-source: b0c5698d4a31200d */


const MemoryRegionOps msm5xxx_poc_dmd5100_ops = {
    .read_with_attrs = msm5xxx_poc_dmd5100_read,
    .write_with_attrs = msm5xxx_poc_dmd5100_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1, .valid.max_access_size = 4, .valid.unaligned = true,
    .impl.min_access_size = 1, .impl.max_access_size = 4, .impl.unaligned = true,
};
/* split-source-end: b0c5698d4a31200d */
/* split-source: f9bd012ce9a25e3d */


char *msm5xxx_poc_get_dmd5100(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    return s->dmd5100_enabled ? g_strdup_printf("%x:%x:%x:%x", s->dmd5100_entry,
        s->dmd5100_descriptor, s->dmd5100_payload, s->dmd5100_count) : g_strdup("");
}
/* split-source-end: f9bd012ce9a25e3d */
/* split-source: 72e2f8fdaff04d0e */


void msm5xxx_poc_set_dmd5100(Object *obj, const char *value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint32_t v[4];
    const char *part = value, *end;
    unsigned long parsed;
    if (s->cpu || s->dmd5100_enabled || !part) {
        goto malformed;
    }
    for (unsigned i = 0; i < 4; i++) {
        if (!g_ascii_isxdigit(*part) || qemu_strtoul(part, &end, 16, &parsed) || parsed > UINT32_MAX ||
            (i < 3 ? *end != ':' : *end != '\0')) {
            goto malformed;
        }
        v[i] = parsed;
        part = end + (i < 3);
    }
    if (!v[0] || v[0] & 1 || v[1] & 3 || v[2] & 1 || !v[3] || v[3] > 0x7fff) {
        goto malformed;
    }
    s->dmd5100_entry = v[0]; s->dmd5100_descriptor = v[1];
    s->dmd5100_payload = v[2]; s->dmd5100_count = v[3]; s->dmd5100_enabled = true;
    return;
malformed:
    error_setg(errp, "dmd5100-program requires bounded ENTRY:DESCRIPTOR:PAYLOAD:PAIR_COUNT before realization");
}
/* split-source-end: 72e2f8fdaff04d0e */
/* split-source: 402d7167ef114bc8 */


void msm5xxx_poc_set_dmd5100_760(Object *obj, const char *value, Error **errp)
{
    Error *local_error = NULL;
    msm5xxx_poc_set_dmd5100(obj, value, &local_error);
    if (local_error) {
        error_propagate(errp, local_error);
        return;
    }
    MSM5XXX_POC_MACHINE(obj)->dmd5100_read_base = 0x03000760;
}
/* split-source-end: 402d7167ef114bc8 */
/* split-source: 9de1294b94959731 */


char *msm5xxx_poc_get_dmd5100_760_layout(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    return s->dmd5100_enabled ? g_strdup_printf("%x:%x:%x:%x:%x", s->dmd5100_entry,
        s->dmd5100_descriptor, s->dmd5100_payload, s->dmd5100_count, s->dmd5100_layout) : g_strdup("");
}
/* split-source-end: 9de1294b94959731 */
/* split-source: 58fe29bd25ffcf11 */


void msm5xxx_poc_set_dmd5100_760_layout(Object *obj, const char *value, Error **errp)
{
    uint32_t v[5];
    const char *part = value, *end;
    unsigned long parsed;
    if (!part) {
        goto malformed;
    }
    for (unsigned i = 0; i < 5; i++) {
        if (!g_ascii_isxdigit(*part) || qemu_strtoul(part, &end, 16, &parsed) || parsed > UINT32_MAX ||
            (i < 4 ? *end != ':' : *end != '\0')) {
            goto malformed;
        }
        v[i] = parsed;
        part = end + (i < 4);
    }
    if (v[4] > 3) {
        goto malformed;
    }
    char *legacy = g_strdup_printf("%x:%x:%x:%x", v[0], v[1], v[2], v[3]);
    Error *local_error = NULL;
    msm5xxx_poc_set_dmd5100_760(obj, legacy, &local_error);
    g_free(legacy);
    if (local_error) {
        error_propagate(errp, local_error);
        return;
    }
    MSM5XXX_POC_MACHINE(obj)->dmd5100_layout = v[4];
    return;
malformed:
    error_setg(errp, "dmd5100-program-760-layout requires ENTRY:DESCRIPTOR:PAYLOAD:PAIR_COUNT:LAYOUT(0..3)");
}
/* split-source-end: 58fe29bd25ffcf11 */
/* split-source: 4644e1bebe21b2ef */


char *msm5xxx_poc_get_dmd5000(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    return s->dmd5000_dual ? g_strdup_printf("%x:%x:%x:%x:%x:%x%s", s->dmd5100_entry,
        s->dmd5000_descriptor[0], s->dmd5000_payload[0], s->dmd5000_descriptor[1],
        s->dmd5000_payload[1], s->dmd5100_count, s->dmd5000_layout ? ":1" : "") : g_strdup("");
}
/* split-source-end: 4644e1bebe21b2ef */
/* split-source: bc61b01a7cc2a34b */


void msm5xxx_poc_set_dmd5000(Object *obj, const char *value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint32_t v[6];
    const char *part = value, *end;
    unsigned long parsed;
    if (s->cpu || s->dmd5100_enabled || !part) {
        goto malformed;
    }
    for (unsigned i = 0; i < 6; i++) {
        if (!g_ascii_isxdigit(*part) || qemu_strtoul(part, &end, 16, &parsed) ||
            parsed > UINT32_MAX ||
            (i < 5 ? *end != ':' : *end != '\0' && strcmp(end, ":1"))) {
            goto malformed;
        }
        v[i] = parsed;
        part = end + (i < 5);
    }
    if (!v[0] || v[0] & 1 || v[0] > 0x02000000 - 0x184 ||
        v[1] & 3 || v[3] & 3 || v[2] & 1 || v[4] & 1 ||
        v[1] == v[3] || !v[5] || v[5] > 0x7fff) {
        goto malformed;
    }
    s->dmd5100_entry = v[0];
    s->dmd5100_descriptor = s->dmd5000_descriptor[0] = v[1];
    s->dmd5100_payload = s->dmd5000_payload[0] = v[2];
    s->dmd5000_descriptor[1] = v[3]; s->dmd5000_payload[1] = v[4];
    s->dmd5100_count = v[5];
    s->dmd5000_layout = *end == ':';
    s->dmd5000_dual = s->dmd5100_enabled = true;
    return;
malformed:
    error_setg(errp, "dmd5000-program requires ENTRY:DESC0:PAYLOAD0:DESC1:PAYLOAD1:PAIR_COUNT[:1]");
}
/* split-source-end: bc61b01a7cc2a34b */
/* split-source: 20d20237b6d8ef19 */


char *msm5xxx_poc_get_dmd5100_stats(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    return g_strdup_printf("phase=%u pairs=%u even=%u odd=%u rejections=%" G_GUINT64_FORMAT,
        s->dmd5100_phase, s->dmd5100_pairs, s->dmd5100_even_reads,
        s->dmd5100_odd_reads, s->dmd5100_rejections);
}
/* split-source-end: 20d20237b6d8ef19 */
/* split-source: cd488ebe289e4f92 */


char *msm5xxx_poc_get_dmd5100_rejection(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    if (!s->dmd5100_first_rejection) {
        return g_strdup("recorded=0");
    }
    return g_strdup_printf("recorded=1 op=%s port=%u offset=0x%" PRIx64
        " size=%u value_valid=%u value=0x%" PRIx64 " result=%u phase=%u pairs=%u"
        " pc=%08x recovered_pc_valid=%u recovered_pc=%08x lr=%08x"
        " r0=%08x r1=%08x r2=%08x r3=%08x r4=%08x r5=%08x r6=%08x r7=%08x"
        " cpsr=%08x sctlr=0x%" PRIx64 " fcse_ns=%08x fcse_s=%08x",
        s->dmd5100_rejection_write ? "write" : "read", s->dmd5100_rejection_port,
        s->dmd5100_rejection_offset, s->dmd5100_rejection_size,
        s->dmd5100_rejection_value_valid, s->dmd5100_rejection_value,
        s->dmd5100_rejection_result, s->dmd5100_rejection_phase, s->dmd5100_rejection_pairs,
        s->dmd5100_rejection_pc, s->dmd5100_rejection_recovered_pc_valid,
        s->dmd5100_rejection_recovered_pc, s->dmd5100_rejection_lr,
        s->dmd5100_rejection_regs[0], s->dmd5100_rejection_regs[1],
        s->dmd5100_rejection_regs[2], s->dmd5100_rejection_regs[3],
        s->dmd5100_rejection_regs[4], s->dmd5100_rejection_regs[5],
        s->dmd5100_rejection_regs[6], s->dmd5100_rejection_regs[7],
        s->dmd5100_rejection_cpsr, s->dmd5100_rejection_sctlr,
        s->dmd5100_rejection_fcse_ns, s->dmd5100_rejection_fcse_s);
}
/* split-source-end: cd488ebe289e4f92 */
/* split-source: b78c8dc6d4539d08 */


bool msm5xxx_poc_dmd5100_topology(MSM5xxxPOCMachineState *s)
{
    const uint32_t bases[] = {s->dmd5100_entry, s->dmd5100_descriptor, s->dmd5100_payload};
    const uint32_t lengths[] = {s->dmd5000_dual ? 0x184 : 244, 8, 4 * s->dmd5100_count};
    if (!s->memory_profile_enabled || !memory_region_is_rom(&s->nor)) {
        return false;
    }
    for (unsigned i = 0; i < 8; i++) {
        uint64_t address = i < 3 ? bases[i] : msm5xxx_poc_dmd5100_port_address(s, i - 3);
        unsigned length = i < 3 ? lengths[i] : 4;
        if (i < 3 && address + length > s->primary_nor_size) {
            return false;
        }
        MemoryRegionSection section = memory_region_find(get_system_memory(), address, length);
        bool valid = section.mr == (i < 3 ? &s->nor : &s->msm) &&
            section.offset_within_region == (i < 3 ? address : address - MSM5XXX_POC_MSM_BASE) &&
            int128_eq(section.size, int128_make64(length));
        if (section.mr) {
            memory_region_unref(section.mr);
        }
        if (!valid) {
            return false;
        }
    }
    if (s->dmd5000_dual) {
        for (unsigned i = 0; i < 2; i++) {
            const uint64_t addresses[] = {s->dmd5000_descriptor[i], s->dmd5000_payload[i]};
            const unsigned sizes[] = {8, 4 * s->dmd5100_count};
            for (unsigned j = 0; j < 2; j++) {
                if (addresses[j] + sizes[j] > s->primary_nor_size) {
                    return false;
                }
                MemoryRegionSection section = memory_region_find(get_system_memory(), addresses[j], sizes[j]);
                bool valid = section.mr == &s->nor &&
                    section.offset_within_region == addresses[j] &&
                    int128_eq(section.size, int128_make64(sizes[j]));
                if (section.mr) {
                    memory_region_unref(section.mr);
                }
                if (!valid) {
                    return false;
                }
            }
        }
    }
    return true;
}
/* split-source-end: b78c8dc6d4539d08 */
/* split-source: f570f874e6bbaca2 */


uint32_t msm5xxx_poc_dmd_5500_start_address(MSM5xxxPOCMachineState *s)
{
    return s->dmd_5500_moved ? MSM5XXX_POC_DMD5500_MOVED_START :
                               MSM5XXX_POC_DMD5500_START;
}
/* split-source-end: f570f874e6bbaca2 */
/* split-source: 2eb4cd75ed14a499 */


uint32_t msm5xxx_poc_dmd_5500_completion_address(
    MSM5xxxPOCMachineState *s)
{
    return s->dmd_5500_moved ? MSM5XXX_POC_DMD5500_MOVED_COMPLETION :
                               MSM5XXX_POC_DMD5500_COMPLETION;
}
/* split-source-end: 2eb4cd75ed14a499 */
/* split-source: de0f0ed930acccca */


static uint64_t msm5xxx_poc_dmd_5500_start_read(void *opaque,
                                                hwaddr offset,
                                                unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t *msm = memory_region_get_ram_ptr(&s->msm);

    return msm5xxx_poc_backing_read(
        msm, msm5xxx_poc_dmd_5500_start_address(s) - MSM5XXX_POC_MSM_BASE +
             offset, size
    );
}
/* split-source-end: de0f0ed930acccca */
/* split-source: cccb889dce3f17b1 */


static bool msm5xxx_poc_dmd_5500_pc_is(MSM5xxxPOCMachineState *s,
                                        uint32_t offset)
{
    CPUState *cpu = current_cpu;
    CPUClass *cc;

    if (!qemu_in_vcpu_thread() || cpu != CPU(s->cpu) || !cpu->running ||
        !cpu->neg.can_do_io) {
        return false;
    }
    cc = CPU_GET_CLASS(cpu);
    return (cc->get_pc(cpu) & ~1U) == s->dmd_5500_entry + offset;
}
/* split-source-end: cccb889dce3f17b1 */
/* split-source: 6b1d153eb074f6ca */


static void msm5xxx_poc_dmd_5500_start_write(void *opaque, hwaddr offset,
                                              uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t *msm = memory_region_get_ram_ptr(&s->msm);
    uint8_t *start = msm + msm5xxx_poc_dmd_5500_start_address(s) -
                     MSM5XXX_POC_MSM_BASE;
    uint16_t old = msm5xxx_poc_backing_read(start, 0, 2);

    msm5xxx_poc_backing_write(start, offset, value, size);
    if (!msm5xxx_poc_dmd_5500_pc_is(s, s->dmd_5500_diagnostic ? 0x48 :
                                    s->dmd_5500_moved ? 0x36 : 0x20)) {
        return;
    }
    if (!offset && size == 2 && value == 0 && old == UINT16_MAX &&
        msm5xxx_poc_backing_read(
            msm, MSM5XXX_POC_DMD5500_FIRST - MSM5XXX_POC_MSM_BASE, 2
        ) == s->dmd_5500_expected_first &&
        msm5xxx_poc_backing_read(
            msm, msm5xxx_poc_dmd_5500_completion_address(s) -
                 MSM5XXX_POC_MSM_BASE, 2
        ) == 0 && !s->dmd_5500_pending) {
        s->dmd_5500_pending = true;
        s->dmd_5500_starts++;
    } else {
        s->dmd_5500_rejections++;
    }
}
/* split-source-end: 6b1d153eb074f6ca */
/* split-source: b3faa40cd0b95b57 */


static uint64_t msm5xxx_poc_dmd_5500_completion_read(void *opaque,
                                                      hwaddr offset,
                                                      unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t *msm = memory_region_get_ram_ptr(&s->msm);
    uint8_t *completion = msm + msm5xxx_poc_dmd_5500_completion_address(s) -
                          MSM5XXX_POC_MSM_BASE;

    if (msm5xxx_poc_dmd_5500_pc_is(s, s->dmd_5500_diagnostic ? 0x5a :
                                   s->dmd_5500_moved ? 0x48 : 0x32)) {
        if (!offset && size == 2 && s->dmd_5500_pending) {
            msm5xxx_poc_backing_write(completion, 0, UINT16_MAX, 2);
            s->dmd_5500_pending = false;
            s->dmd_5500_responses++;
        } else {
            s->dmd_5500_rejections++;
        }
    }
    return msm5xxx_poc_backing_read(completion, offset, size);
}
/* split-source-end: b3faa40cd0b95b57 */
/* split-source: f73b6af0ed10d812 */


static void msm5xxx_poc_dmd_5500_completion_write(void *opaque,
                                                   hwaddr offset,
                                                   uint64_t value,
                                                   unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t *msm = memory_region_get_ram_ptr(&s->msm);

    msm5xxx_poc_backing_write(
        msm, msm5xxx_poc_dmd_5500_completion_address(s) -
             MSM5XXX_POC_MSM_BASE + offset,
        value, size
    );
}
/* split-source-end: f73b6af0ed10d812 */
/* split-source: 586034bcf02a6dd4 */


const MemoryRegionOps msm5xxx_poc_dmd_5500_start_ops = {
    .read = msm5xxx_poc_dmd_5500_start_read,
    .write = msm5xxx_poc_dmd_5500_start_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
    .impl.min_access_size = 1,
    .impl.max_access_size = 4,
};
/* split-source-end: 586034bcf02a6dd4 */
/* split-source: 045858d249ddb951 */


const MemoryRegionOps msm5xxx_poc_dmd_5500_completion_ops = {
    .read = msm5xxx_poc_dmd_5500_completion_read,
    .write = msm5xxx_poc_dmd_5500_completion_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 2,
    .impl.min_access_size = 1,
    .impl.max_access_size = 2,
};
/* split-source-end: 045858d249ddb951 */
/* split-source: 89cf1b44dfb7b475 */


static uint64_t msm5xxx_poc_dc0_read(void *opaque, hwaddr offset,
                                     unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (offset + size > MSM5XXX_POC_DC0_SIZE) {
        return 0;
    }
    return msm5xxx_poc_backing_read(s->dc0_backing, offset, size);
}
/* split-source-end: 89cf1b44dfb7b475 */
/* split-source: c45d40c1b2b0f1eb */


static void msm5xxx_poc_dc0_write(void *opaque, hwaddr offset,
                                  uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint16_t old_start = msm5xxx_poc_backing_read(
        s->dc0_backing, MSM5XXX_POC_DC0_START_OFFSET, 2);

    if (offset + size > MSM5XXX_POC_DC0_SIZE) {
        return;
    }
    msm5xxx_poc_backing_write(s->dc0_backing, offset, value, size);
    if (size != 2) {
        return;
    }
    if (offset == 0) {
        s->dc0_board_adc_phase = value == 0x887e;
    } else if (offset == MSM5XXX_POC_DC0_DATA_OFFSET) {
        if ((value & 0xff00) == 0x3100 &&
            msm5xxx_poc_backing_read(s->dc0_backing, 0, 2) == 0x887e) {
            s->dc0_adc_mux_write = value;
        }
        s->dc0_board_adc_phase =
            s->dc0_board_adc_phase == 1 && value == 0xb200 ? 2 : 0;
    } else if (offset == MSM5XXX_POC_DC0_START_OFFSET) {
        if (old_start == 0 && value == 1 && s->rex_irq_enabled &&
            s->rex_irq_status_address == 0x03000c80) {
            s->rex_irq_pending[1] |= 1;
            msm5xxx_poc_rex_irq_update(s);
        }
        if (s->dc0_board_adc_phase == 2 && value == 0) {
            s->dc0_board_adc_phase = 3;
        } else if (s->dc0_board_adc_phase == 3 && value == 1) {
            msm5xxx_poc_backing_write(
                s->dc0_backing, MSM5XXX_POC_DC0_DATA_OFFSET,
                0xb200 | (s->dc0_adc_mux_write ==
                          (0x3100 + s->dc0_battery_mux) ?
                          UINT8_MAX : s->dc0_board_adc_value), 2
            );
            s->dc0_board_adc_phase = 0;
            s->dc0_board_adc_responses++;
        } else {
            s->dc0_board_adc_phase = 0;
        }
    }
}
/* split-source-end: c45d40c1b2b0f1eb */
/* split-source: e3b702893085e9b6 */


const MemoryRegionOps msm5xxx_poc_dc0_ops = {
    .read = msm5xxx_poc_dc0_read,
    .write = msm5xxx_poc_dc0_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 2,
    .impl.min_access_size = 1,
    .impl.max_access_size = 2,
};
/* split-source-end: e3b702893085e9b6 */
/* split-source: 168517a05545daab */


void msm5xxx_poc_lcd_trace_write(MSM5xxxPOCMachineState *s,
                                        hwaddr address, uint64_t value,
                                        unsigned size)
{
    CPUState *cpu = current_cpu;
    uint8_t record[MSM5XXX_POC_LCD_TRACE_RECORD_SIZE] = { 0 };
    uint32_t caller_lr = 0;

    if (!s->lcd_trace_enabled && !s->lcd_trace_buffer) {
        return;
    }
    if (qemu_in_vcpu_thread() && cpu == CPU(s->cpu) && cpu->running &&
        cpu->neg.can_do_io) {
        caller_lr = s->cpu->env.regs[14];
    }
    msm5xxx_poc_backing_write(record, 0, address, 4);
    msm5xxx_poc_backing_write(record, 4, value, 4);
    record[8] = size;
    if (s->lcd_trace_enabled) {
        if (s->lcd_trace_count < MSM5XXX_POC_LCD_TRACE_CAPACITY) {
            memcpy(s->lcd_trace_backing +
                   s->lcd_trace_count * MSM5XXX_POC_LCD_TRACE_RECORD_SIZE,
                   record, sizeof(record));
        } else {
            s->lcd_trace_overflow = true;
            s->verification_stream_drops++;
        }
    }
    if (s->lcd_trace_buffer) {
        /* Observer-only caller attribution; stream consumers may ignore it. */
        msm5xxx_poc_lcd_stream_append(
            s, MSM5XXX_POC_LCD_STREAM_WRITE, size, address, value,
            caller_lr
        );
    }
    s->lcd_trace_count++;
}
/* split-source-end: 168517a05545daab */
/* split-source: a8f3320f408fce03 */


/* Source-qualified diagnostic experiment. No status or incoming data is
 * synthesized; all reads return the register backing written by the guest. */
static uint64_t msm5xxx_poc_lcd029_read(void *opaque, hwaddr offset,
                                      unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    if (size != 2 || offset & 1 || offset > 0x36) {
        return 0;
    }
    s->lcd029_reads++;
    return msm5xxx_poc_backing_read(s->lcd029_backing, offset, size);
}
/* split-source-end: a8f3320f408fce03 */
/* split-source: 4cc75abf48185e66 */


static void msm5xxx_poc_lcd029_write(void *opaque, hwaddr offset,
                                    uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    if (size != 2 || offset & 1 || offset > 0x36) {
        return;
    }
    s->lcd029_writes++;
    msm5xxx_poc_backing_write(s->lcd029_backing, offset, value, size);
    msm5xxx_poc_lcd_trace_write(s, 0x02900000 + offset, value & UINT16_MAX, size);
}
/* split-source-end: 4cc75abf48185e66 */
/* split-source: fa424f8ae3ee0efa */


const MemoryRegionOps msm5xxx_poc_lcd029_ops = {
    .read = msm5xxx_poc_lcd029_read,
    .write = msm5xxx_poc_lcd029_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 2, .max_access_size = 2 },
    .impl = { .min_access_size = 2, .max_access_size = 2 },
};
/* split-source-end: fa424f8ae3ee0efa */
/* split-source: ee21dc783063c93e */


char *msm5xxx_poc_get_lcd029(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    return g_strdup(s->lcd029_enabled ? "1" : "");
}
/* split-source-end: ee21dc783063c93e */
/* split-source: 882c4d5db0605303 */


void msm5xxx_poc_set_lcd029(Object *obj, const char *value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    if (s->lcd029_enabled || s->lcd029_realized || strcmp(value, "1")) {
        error_setg(errp, "experimental-lcd029 requires 1 before initialization");
        return;
    }
    s->lcd029_enabled = true;
}
/* split-source-end: 882c4d5db0605303 */
/* split-source: 24989fe99aab8fb8 */


static uint64_t msm5xxx_poc_lcd_aperture_read(void *opaque, hwaddr offset,
                                              unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    hwaddr address = MSM5XXX_POC_LCD_APERTURE_BASE + offset;
    uint64_t value;

    if (offset + size > MSM5XXX_POC_LCD_APERTURE_SIZE) {
        return 0;
    }
    if (msm5xxx_poc_audio_packet_read(s, address, size, &value)) {
        return value;
    }
    if (s->audio_enabled && address >= s->audio_base &&
        address <= s->audio_base + s->audio_data_offset &&
        msm5xxx_poc_audio_read_owned(s, address - s->audio_base, size,
                                     &value)) {
        return value;
    }
    s->lcd_aperture_reads++;
    return msm5xxx_poc_backing_read(s->lcd_aperture_backing, offset, size);
}
/* split-source-end: 24989fe99aab8fb8 */
/* split-source: e8c9dbce4c566451 */


static void msm5xxx_poc_lcd_aperture_write(void *opaque, hwaddr offset,
                                           uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    hwaddr address = MSM5XXX_POC_LCD_APERTURE_BASE + offset;

    if (offset + size > MSM5XXX_POC_LCD_APERTURE_SIZE) {
        return;
    }
    if (msm5xxx_poc_audio_packet_write(s, address, value, size)) {
        return;
    }
    if (s->audio_enabled && address >= s->audio_base &&
        address <= s->audio_base + s->audio_data_offset &&
        msm5xxx_poc_audio_write_owned(s, address - s->audio_base,
                                      value, size)) {
        return;
    }
    s->lcd_aperture_writes++;
    msm5xxx_poc_lcd_trace_write(
        s, address, value, size
    );
    msm5xxx_poc_backing_write(
        s->lcd_aperture_backing, offset, value, size
    );
}
/* split-source-end: e8c9dbce4c566451 */
/* split-source: b935b2929b0ee33e */


const MemoryRegionOps msm5xxx_poc_lcd_aperture_ops = {
    .read = msm5xxx_poc_lcd_aperture_read,
    .write = msm5xxx_poc_lcd_aperture_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
    .impl.min_access_size = 1,
    .impl.max_access_size = 4,
};
/* split-source-end: b935b2929b0ee33e */
/* split-source: 0970148bc32fb124 */


static uint64_t msm5xxx_poc_lcd_read(void *opaque, hwaddr offset,
                                     unsigned size)
{
    MSM5xxxPOCLCDPort *port = opaque;
    MSM5xxxPOCMachineState *s = port->machine;
    uint64_t value;
    uint32_t address;
    CPUClass *cc;
    uint64_t now;

    if (offset + size > MSM5XXX_POC_LCD_SIZE) {
        return 0;
    }
    s->lcd_reads[port->index]++;
    value = msm5xxx_poc_backing_read(
        s->lcd_backing[port->index], offset, size
    );
    address = msm5xxx_poc_lcd_bases[port->index] + offset;
    if (!s->ready_poll_lcd_enabled || size != 2 ||
        address != s->ready_status_address || s->ready_poll_phase != 1) {
        return value;
    }
    cc = CPU_GET_CLASS(s->cpu);
    if (cc->get_pc(CPU(s->cpu)) !=
        s->ready_poll_entry + s->ready_status_pc_offset) {
        return value;
    }
    s->ready_poll_phase = 0;
    s->ready_poll_reads++;
    if (!(value & s->ready_status_mask)) {
        return value;
    }
    s->ready_poll_cycles++;
    now = icount_get_raw();
    if (s->ready_poll_status == MSM5XXX_POC_READY_OBSERVING) {
        s->ready_poll_status = MSM5XXX_POC_READY_CANDIDATE;
        s->ready_poll_first_icount = now;
    } else if (s->ready_poll_status == MSM5XXX_POC_READY_CANDIDATE &&
               now - s->ready_poll_first_icount >=
                   MSM5XXX_POC_READY_POLL_DELAY) {
        s->ready_poll_status = MSM5XXX_POC_READY_ACCEPTED;
    }
    if (s->ready_poll_status == MSM5XXX_POC_READY_ACCEPTED) {
        s->ready_poll_responses++;
        return value & ~s->ready_status_mask;
    }
    return value;
}
/* split-source-end: 0970148bc32fb124 */
/* split-source: 1abdc7ecedad3766 */


static void msm5xxx_poc_lcd_write(void *opaque, hwaddr offset,
                                  uint64_t value, unsigned size)
{
    MSM5xxxPOCLCDPort *port = opaque;
    MSM5xxxPOCMachineState *s = port->machine;
    uint32_t address;

    if (offset + size > MSM5XXX_POC_LCD_SIZE) {
        return;
    }
    address = msm5xxx_poc_lcd_bases[port->index] + offset;
    if (s->ready_poll_lcd_enabled && size == 2 &&
        address == s->ready_control_address &&
        value == s->ready_control_value &&
        s->ready_poll_status != MSM5XXX_POC_READY_REJECTED) {
        CPUClass *cc = CPU_GET_CLASS(s->cpu);

        if (cc->get_pc(CPU(s->cpu)) ==
            s->ready_poll_entry + s->ready_control_pc_offset) {
            s->ready_poll_phase = 1;
        }
    }
    s->lcd_writes[port->index]++;
    msm5xxx_poc_lcd_trace_write(
        s, msm5xxx_poc_lcd_bases[port->index] + offset, value, size
    );
    msm5xxx_poc_backing_write(
        s->lcd_backing[port->index], offset, value, size
    );
}
/* split-source-end: 1abdc7ecedad3766 */
/* split-source: e92ad018a8a75a3e */


/* Return the unique LCD window containing a source-gated audio aperture. */
int msm5xxx_poc_ma5_shared_lcd_port(const MSM5xxxPOCMachineState *s)
{
    uint64_t first = s->audio_base;
    uint64_t end = first + (uint64_t)s->audio_data_offset + 1;
    int selected = -1;
    unsigned index;

    if (!s->audio_enabled ||
        !((s->audio_ma5 && s->ma5_byte_ns) || s->audio_ma3 || s->audio_ma2) ||
        end <= first) {
        return -1;
    }
    for (index = 0; index < MSM5XXX_POC_LCD_PORTS; index++) {
        uint64_t base = msm5xxx_poc_lcd_bases[index];

        if (first < base + MSM5XXX_POC_LCD_SIZE && end > base) {
            if (first < base || end > base + MSM5XXX_POC_LCD_SIZE ||
                selected != -1) {
                return -1;
            }
            selected = index;
        }
    }
    return selected;
}
/* split-source-end: e92ad018a8a75a3e */
/* split-source: 1ddfdf695950dbe9 */


/* 0: unchanged LCD fallback; 1: declared audio PC; -1: unattributable port I/O. */
static int msm5xxx_poc_ma5_shared_lcd_route(MSM5xxxPOCLCDPort *port,
                                           hwaddr offset, unsigned size)
{
    MSM5xxxPOCMachineState *s = port->machine;
    CPUState *cpu = current_cpu;
    uint64_t address = msm5xxx_poc_lcd_bases[port->index] + offset;
    uint64_t end = address + size;
    uint32_t pc = 0;
    unsigned index;

    if (!s->audio_shared_lcd ||
        !qemu_in_vcpu_thread() || cpu != CPU(s->cpu) || !cpu->running) {
        return 0;
    }
    if (!msm5xxx_poc_mmio_access_pc(s, &pc)) {
        return end > address && address < (uint64_t)s->audio_base +
               s->audio_data_offset + 1 && end > s->audio_base ? -1 : 0;
    }
    pc &= ~1U;
    for (index = 0; index < s->audio_site_count; index++) {
        if (s->audio_site_pc[index] == pc) {
            return 1;
        }
    }
    return 0;
}
/* split-source-end: 1ddfdf695950dbe9 */
/* split-source: 239649b698e7b4ce */


static MemTxResult msm5xxx_poc_ma5_shared_lcd_read(
    void *opaque, hwaddr offset, uint64_t *value, unsigned size,
    MemTxAttrs attrs)
{
    MSM5xxxPOCLCDPort *port = opaque;
    MSM5xxxPOCMachineState *s = port->machine;
    int route = msm5xxx_poc_ma5_shared_lcd_route(port, offset, size);

    if (route < 0) {
        return MEMTX_ERROR;
    }
    if (route > 0) {
        if (s->audio_ma2) {
            hwaddr audio_offset = msm5xxx_poc_lcd_bases[port->index] +
                                  offset - s->audio_base;
            if (msm5xxx_poc_audio_read_owned(s, audio_offset, size, value)) {
                return MEMTX_OK;
            }
            *value = msm5xxx_poc_lcd_read(opaque, offset, size);
            return MEMTX_OK;
        }
        return msm5xxx_poc_audio_opaque_read(s,
            msm5xxx_poc_lcd_bases[port->index] + offset - s->audio_base,
            value, size, attrs);
    }
    *value = msm5xxx_poc_lcd_read(opaque, offset, size);
    return MEMTX_OK;
}
/* split-source-end: 239649b698e7b4ce */
/* split-source: 199fadc50950d1ee */


static MemTxResult msm5xxx_poc_ma5_shared_lcd_write(
    void *opaque, hwaddr offset, uint64_t value, unsigned size,
    MemTxAttrs attrs)
{
    MSM5xxxPOCLCDPort *port = opaque;
    MSM5xxxPOCMachineState *s = port->machine;
    int route = msm5xxx_poc_ma5_shared_lcd_route(port, offset, size);

    if (route < 0) {
        return MEMTX_ERROR;
    }
    if (route > 0) {
        if (s->audio_ma2) {
            hwaddr audio_offset = msm5xxx_poc_lcd_bases[port->index] +
                                  offset - s->audio_base;
            if (!msm5xxx_poc_audio_write_owned(s, audio_offset, value, size)) {
                msm5xxx_poc_lcd_write(opaque, offset, value, size);
            }
            return MEMTX_OK;
        }
        return msm5xxx_poc_audio_opaque_write(s,
            msm5xxx_poc_lcd_bases[port->index] + offset - s->audio_base,
            value, size, attrs);
    }
    msm5xxx_poc_lcd_write(opaque, offset, value, size);
    return MEMTX_OK;
}
/* split-source-end: 199fadc50950d1ee */
/* split-source: 386e3837fa94e5db */


const MemoryRegionOps msm5xxx_poc_ma5_shared_lcd_ops = {
    .read_with_attrs = msm5xxx_poc_ma5_shared_lcd_read,
    .write_with_attrs = msm5xxx_poc_ma5_shared_lcd_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
    .impl.min_access_size = 1,
    .impl.max_access_size = 4,
};
/* split-source-end: 386e3837fa94e5db */
/* split-source: 3199b5943bab4d43 */


bool msm5xxx_poc_direct_lcd_audio_conflict(const MSM5xxxPOCMachineState *s)
{
    uint64_t first = s->audio_base;
    uint64_t end = first + (uint64_t)s->audio_data_offset + 1;
    return s->direct_lcd_enabled && s->audio_enabled &&
           (end <= first ||
            (first < 0x02812e80 && end > 0x02800000) ||
            (first < 0x02820028 && end > 0x02820000));
}
/* split-source-end: 3199b5943bab4d43 */
/* split-source: c2bf0597c979d7f4 */


void msm5xxx_poc_direct_lcd_reset(MSM5xxxPOCMachineState *s)
{
    memset(s->direct_lcd_pixels, 0, sizeof(s->direct_lcd_pixels));
    memset(s->direct_lcd_registers, 0, sizeof(s->direct_lcd_registers));
}
/* split-source-end: c2bf0597c979d7f4 */
/* split-source: ac12270881c60bec */


static uint64_t msm5xxx_poc_direct_lcd_read(void *opaque, hwaddr offset,
                                             unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    if (!s->direct_lcd_enabled || size < 1 || size > 4) {
        return 0;
    }
    if (offset < sizeof(s->direct_lcd_pixels) &&
        size <= sizeof(s->direct_lcd_pixels) - offset) {
        return msm5xxx_poc_backing_read(s->direct_lcd_pixels, offset, size);
    }
    if (offset >= 0x20000 && offset < 0x20028 &&
        size <= 0x20028 - offset) {
        return msm5xxx_poc_backing_read(s->direct_lcd_registers,
                                      offset - 0x20000, size);
    }
    return 0;
}
/* split-source-end: ac12270881c60bec */
/* split-source: 5d74f31cbaffab2a */


static void msm5xxx_poc_direct_lcd_write(void *opaque, hwaddr offset,
                                        uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    if (!s->direct_lcd_enabled || size < 1 || size > 4) {
        return;
    }
    if (offset < sizeof(s->direct_lcd_pixels) &&
        size <= sizeof(s->direct_lcd_pixels) - offset) {
        msm5xxx_poc_backing_write(s->direct_lcd_pixels, offset, value, size);
    } else if (offset >= 0x20000 && offset < 0x20028 &&
               size <= 0x20028 - offset) {
        msm5xxx_poc_backing_write(s->direct_lcd_registers,
                                offset - 0x20000, value, size);
    } else {
        return;
    }
    msm5xxx_poc_lcd_trace_write(s, 0x02800000 + offset, value, size);
}
/* split-source-end: 5d74f31cbaffab2a */
/* split-source: 15630b9a61c14262 */


static uint64_t msm5xxx_poc_direct_lcd_control_read(void *opaque,
                                                  hwaddr offset, unsigned size)
{
    return msm5xxx_poc_direct_lcd_read(opaque, offset + 0x20000, size);
}
/* split-source-end: 15630b9a61c14262 */
/* split-source: 514eec97576655a3 */


static void msm5xxx_poc_direct_lcd_control_write(void *opaque, hwaddr offset,
                                                uint64_t value, unsigned size)
{
    msm5xxx_poc_direct_lcd_write(opaque, offset + 0x20000, value, size);
}
/* split-source-end: 514eec97576655a3 */
/* split-source: f104c542d9188fb2 */


const MemoryRegionOps msm5xxx_poc_direct_lcd_ops = {
    .read = msm5xxx_poc_direct_lcd_read,
    .write = msm5xxx_poc_direct_lcd_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
};
/* split-source-end: f104c542d9188fb2 */
/* split-source: a3d5254d6241516e */


const MemoryRegionOps msm5xxx_poc_direct_lcd_control_ops = {
    .read = msm5xxx_poc_direct_lcd_control_read,
    .write = msm5xxx_poc_direct_lcd_control_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
};
/* split-source-end: a3d5254d6241516e */
/* split-source: 93b2ae73cdafc60a */


const MemoryRegionOps msm5xxx_poc_lcd_ops = {
    .read = msm5xxx_poc_lcd_read,
    .write = msm5xxx_poc_lcd_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
    .impl.min_access_size = 1,
    .impl.max_access_size = 4,
};
/* split-source-end: 93b2ae73cdafc60a */
/* split-source: f9594866984fce80 */


static uint64_t msm5xxx_poc_indexed_18_read(void *opaque, hwaddr offset,
                                          unsigned size)
{
    typeof(((MSM5xxxPOCMachineState *)0)->external_indexed_18_context[0]) *port = opaque;
    MSM5xxxPOCMachineState *s = port->machine;

    if (offset || size != 2) {
        return 0;
    }
    return port->data ? s->external_indexed_18_registers[s->external_indexed_18_selector]
                      : s->external_indexed_18_selector;
}
/* split-source-end: f9594866984fce80 */
/* split-source: 7c7efc3c1ffc1bfb */


static void msm5xxx_poc_indexed_18_write(void *opaque, hwaddr offset,
                                       uint64_t value, unsigned size)
{
    typeof(((MSM5xxxPOCMachineState *)0)->external_indexed_18_context[0]) *port = opaque;
    MSM5xxxPOCMachineState *s = port->machine;

    if (offset || size != 2) {
        return;
    }
    if (port->data) {
        s->external_indexed_18_registers[s->external_indexed_18_selector] = value;
    } else {
        s->external_indexed_18_selector = value;
    }
}
/* split-source-end: 7c7efc3c1ffc1bfb */
/* split-source: 1ad33323a52daa3e */


const MemoryRegionOps msm5xxx_poc_indexed_18_ops = {
    .read = msm5xxx_poc_indexed_18_read,
    .write = msm5xxx_poc_indexed_18_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 2, .max_access_size = 2 },
    .impl = { .min_access_size = 2, .max_access_size = 2 },
};
/* split-source-end: 1ad33323a52daa3e */
/* split-source: 0be1def2d387d5db */


void msm5xxx_poc_indexed_18_reset(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;

    s->external_indexed_18_selector = 0;
    memset(s->external_indexed_18_registers, 0,
           sizeof(s->external_indexed_18_registers));
}
/* split-source-end: 0be1def2d387d5db */
/* split-source: 560e4c0049a71aad */


void msm5xxx_poc_external_lcd_18_window_reset(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;

    memset(s->external_lcd_18_bounds, 0, sizeof(s->external_lcd_18_bounds));
    s->external_lcd_18_bounds_seen = 0;
    s->external_lcd_18_cursor_x = 0;
    s->external_lcd_18_cursor_y = 0;
    s->external_lcd_18_command = 0;
    s->external_lcd_18_parameter_index = 0;
    s->external_lcd_18_parameters_left = 0;
    s->external_lcd_18_parameter_valid = false;
    s->external_lcd_18_window_valid = false;
}
/* split-source-end: 560e4c0049a71aad */
/* split-source: 5d574c4ca8e9df99 */


void msm5xxx_poc_external_lcd_register_reset(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;

    s->external_lcd_18_register_selector = 0;
    s->external_lcd_18_update_deadline = 0;
    memset(s->external_lcd_18_registers, 0, sizeof(s->external_lcd_18_registers));
}
/* split-source-end: 5d574c4ca8e9df99 */
/* split-source: d86b578b9da94629 */


static void msm5xxx_poc_external_lcd_18_window_command(
    MSM5xxxPOCMachineState *s, uint16_t value)
{
    if (s->external_lcd_18_parameters_left) {
        if (s->external_lcd_18_command == 0x42) {
            unsigned index = 2 + s->external_lcd_18_parameter_index;

            if (value > UINT8_MAX) {
                s->external_lcd_18_parameter_valid = false;
            } else {
                s->external_lcd_18_bounds[index] = value;
            }
        } else if (s->external_lcd_18_command == 0x43) {
            unsigned index = s->external_lcd_18_parameter_index;

            if (value > UINT8_MAX) {
                s->external_lcd_18_parameter_valid = false;
            } else {
                s->external_lcd_18_bounds[index] = value;
            }
        }
        s->external_lcd_18_parameter_index++;
        s->external_lcd_18_parameters_left--;
        if (!s->external_lcd_18_parameters_left) {
            if (s->external_lcd_18_command != 0x42 &&
                s->external_lcd_18_command != 0x43) {
                return;
            }
            if (s->external_lcd_18_command == 0x42) {
                if (s->external_lcd_18_parameter_valid) {
                    s->external_lcd_18_bounds_seen |= 2;
                } else {
                    s->external_lcd_18_bounds_seen &= ~2;
                }
            } else if (s->external_lcd_18_command == 0x43) {
                if (s->external_lcd_18_parameter_valid) {
                    s->external_lcd_18_bounds_seen |= 1;
                } else {
                    s->external_lcd_18_bounds_seen &= ~1;
                }
            }
            if (s->external_lcd_18_bounds_seen == 3 &&
                s->external_lcd_18_bounds[0] <= s->external_lcd_18_bounds[1] &&
                s->external_lcd_18_bounds[2] <= s->external_lcd_18_bounds[3]) {
                s->external_lcd_18_window_valid = true;
                s->external_lcd_18_cursor_x = s->external_lcd_18_bounds[0];
                s->external_lcd_18_cursor_y = s->external_lcd_18_bounds[2];
            } else {
                s->external_lcd_18_window_valid = false;
            }
        }
        return;
    }

    s->external_lcd_18_command = value;
    s->external_lcd_18_parameter_index = 0;
    switch (value) {
    case 0x42:
    case 0x43:
        s->external_lcd_18_parameters_left = 2;
        s->external_lcd_18_parameter_valid = true;
        break;
    case 0x60:
    case 0x61:
        s->external_lcd_18_parameters_left = 1;
        break;
    case 0x51:
        s->external_lcd_18_parameters_left = 0;
        if (s->external_lcd_18_window_valid) {
            s->external_lcd_18_cursor_x = s->external_lcd_18_bounds[0];
            s->external_lcd_18_cursor_y = s->external_lcd_18_bounds[2];
        }
        break;
    default:
        s->external_lcd_18_parameters_left = 0;
        break;
    }
}
/* split-source-end: d86b578b9da94629 */
/* split-source: 29d740ac386377d5 */


static void msm5xxx_poc_external_lcd_18_window_advance(
    MSM5xxxPOCMachineState *s)
{
    if (s->external_lcd_18_cursor_x < s->external_lcd_18_bounds[1]) {
        s->external_lcd_18_cursor_x++;
    } else {
        s->external_lcd_18_cursor_x = s->external_lcd_18_bounds[0];
        if (s->external_lcd_18_cursor_y < s->external_lcd_18_bounds[3]) {
            s->external_lcd_18_cursor_y++;
        } else {
            s->external_lcd_18_cursor_y = s->external_lcd_18_bounds[2];
        }
    }
}
/* split-source-end: 29d740ac386377d5 */
/* split-source: 328265c9f75ae944 */


static uint64_t msm5xxx_poc_external_lcd_18_window_read(
    void *opaque, hwaddr offset, unsigned size)
{
    /* The selected source contracts establish pixel writes only. */
    return 0;
}
/* split-source-end: 328265c9f75ae944 */
/* split-source: f5d80dc2615d0bb0 */


static void msm5xxx_poc_external_lcd_18_window_write(
    void *opaque, hwaddr offset, uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (s->external_lcd_18_dcs) {
        if (offset || size != 2) {
            return;
        }
        msm5xxx_poc_lcd_trace_write(s, 0x02000002,
                                    (uint16_t)value, 2);
        return;
    }
    if (offset || size != 2 || !s->external_lcd_18_window_valid) {
        return;
    }
    msm5xxx_poc_lcd_trace_write(s, 0x02000002, (uint16_t)value, 2);
    msm5xxx_poc_external_lcd_18_window_advance(s);
}
/* split-source-end: f5d80dc2615d0bb0 */
/* split-source: 008eedacaabf4a08 */


const MemoryRegionOps msm5xxx_poc_external_lcd_18_window_ops = {
    .read = msm5xxx_poc_external_lcd_18_window_read,
    .write = msm5xxx_poc_external_lcd_18_window_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 2, .max_access_size = 2 },
    .impl = { .min_access_size = 2, .max_access_size = 2 },
};
/* split-source-end: 008eedacaabf4a08 */
/* split-source: b853ccd4fba4bcaa */


static uint64_t msm5xxx_poc_external_lcd_read(void *opaque, hwaddr offset,
                                              unsigned size)
{
    typeof(((MSM5xxxPOCMachineState *)0)->external_lcd_context[0]) *lcd = opaque;

    if (offset >= 0x1000 || size > 0x1000 - offset) {
        return 0;
    }
    if (lcd->index == 0 && lcd->machine->external_lcd_18_register_offset && size == 2) {
        MSM5xxxPOCMachineState *s = lcd->machine;

        if (offset == 0) {
            return s->external_lcd_18_register_selector;
        }
        if (offset == s->external_lcd_18_register_offset) {
            uint16_t *reg = &s->external_lcd_18_registers[
                s->external_lcd_18_register_selector];

            /* Indexed44 update requests complete after one modeled scan period.
             * Bit 8 is busy; retain the guest's other control bits. */
            if (s->external_lcd_18_register_offset == 0x10 &&
                s->external_lcd_18_register_selector == 0x0a &&
                (*reg & 0x100) &&
                qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) >=
                    s->external_lcd_18_update_deadline) {
                *reg &= ~0x100;
            }
            return *reg;
        }
    }
    return msm5xxx_poc_backing_read(
        lcd->machine->external_lcd_backing[lcd->index], offset, size);
}
/* split-source-end: b853ccd4fba4bcaa */
/* split-source: 7fbbe840c96011eb */


static void msm5xxx_poc_external_lcd_write(void *opaque, hwaddr offset,
                                           uint64_t value, unsigned size)
{
    typeof(((MSM5xxxPOCMachineState *)0)->external_lcd_context[0]) *lcd = opaque;
    hwaddr traced;
    uint8_t *backing = lcd->machine->external_lcd_backing[lcd->index];

    if (offset >= 0x1000 || size > 0x1000 - offset || size > 4) {
        return;
    }
    if (lcd->index == 0 && lcd->machine->external_lcd_18_window &&
        offset == 0 && size == 2) {
        msm5xxx_poc_external_lcd_18_window_command(lcd->machine,
                                                    (uint16_t)value);
    }
    msm5xxx_poc_backing_write(backing, offset, value, size);
    if (lcd->index == 0 && lcd->machine->external_lcd_18_register_offset) {
        MSM5xxxPOCMachineState *s = lcd->machine;

        if (size == 2 && offset == 0) {
            s->external_lcd_18_register_selector = value;
        } else if (size == 2 && offset == s->external_lcd_18_register_offset) {
            s->external_lcd_18_registers[s->external_lcd_18_register_selector] = value;
            if (s->external_lcd_18_register_offset == 0x10 &&
                s->external_lcd_18_register_selector == 0x0a) {
                s->external_lcd_18_update_deadline = (value & 0x100) ?
                    qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 16666667 : 0;
            }
        } else {
            return;
        }
        msm5xxx_poc_lcd_trace_write(s, 0x18000000 + offset, value, size);
        return;
    }
    if (lcd->index == 1 && lcd->machine->external_lcd_1c_trace_addresses &&
        offset <= 4 && size <= 2) {
        msm5xxx_poc_lcd_trace_write(lcd->machine, 0x1c000000 + offset,
                                    value, size);
        return;
    }
    if (lcd->index == 1 &&
        lcd->machine->experimental_contract_lcd_1c_selector) {
        uint64_t selector;

        if (offset == 0 && (size == 1 || size == 2)) {
            return;
        }
        if (offset != 2 || (size != 1 && size != 2)) {
            return;
        }
        selector = msm5xxx_poc_backing_read(backing, 0, 2);
        if (selector > 1) {
            return;
        }
        traced = selector == 0 ? 0x02000000 : 0x02000002;
        msm5xxx_poc_lcd_trace_write(lcd->machine, traced, value, size);
        return;
    }
    if (size > 2 || !(offset <= 4 ||
                      offset == 0x78 || offset == 0x80 ||
                      offset == 0x82 || offset == 0xfa)) {
        return;
    }
    traced = 0x02000000 + offset;
    if (offset == 0x78) {
        traced = 0x02000000;
    } else if (offset == 0x80 || offset == 0x82 || offset == 0xfa) {
        traced = 0x02000002;
    }
    msm5xxx_poc_lcd_trace_write(lcd->machine, traced, value, size);
}
/* split-source-end: 7fbbe840c96011eb */
/* split-source: 9a49f70a079df28c */


const MemoryRegionOps msm5xxx_poc_external_lcd_ops = {
    .read = msm5xxx_poc_external_lcd_read,
    .write = msm5xxx_poc_external_lcd_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
};
/* split-source-end: 9a49f70a079df28c */
/* split-source: 37b69b97c1a2542f */


static uint64_t msm5xxx_poc_boot_lcd_read(void *opaque, hwaddr offset,
                                         unsigned size)
{
    const typeof(((MSM5xxxPOCMachineState *)0)->boot_lcd_context[0]) *port = opaque;
    MSM5xxxPOCMachineState *s = port->machine;

    (void)size;
    if (!port->data && offset) {
        if (offset != 4) {
            return 0;
        }
        return s->boot_nand_word ?
            (s->boot_lcd_selector >> 1 == 0 && s->boot_nand_lcd_id ?
             s->boot_nand_lcd_id :
             s->boot_bridge_registers[s->boot_lcd_selector >> 1]) :
            s->boot_lcd_control;
    }
    return port->data ? s->boot_lcd_registers[s->boot_lcd_selector] :
                        s->boot_lcd_selector;
}
/* split-source-end: 37b69b97c1a2542f */
/* split-source: dbbcbaa2986e73e8 */


static void msm5xxx_poc_boot_lcd_write(void *opaque, hwaddr offset,
                                      uint64_t value, unsigned size)
{
    const typeof(((MSM5xxxPOCMachineState *)0)->boot_lcd_context[0]) *port = opaque;
    MSM5xxxPOCMachineState *s = port->machine;

    if (!port->data && offset) {
        if (offset == 4) {
            s->boot_lcd_control = value;
            if (s->boot_lcd_selector >> 1 || !s->boot_nand_lcd_id) {
                s->boot_bridge_registers[s->boot_lcd_selector >> 1] = value;
            }
            msm5xxx_poc_lcd_trace_write(s, s->boot_dual_nor_wide_lcd ?
                                        0x28000004 : 0x20000004, value, size);
        }
        return;
    } else if (port->data) {
        s->boot_lcd_registers[s->boot_lcd_selector] = value;
    } else {
        s->boot_lcd_selector = value;
    }
    msm5xxx_poc_lcd_trace_write(s, s->boot_nand_word ?
        (port->data ? s->boot_nand_data_port : 0x20000000) :
        (port->data ? (s->boot_dual_nor_low_lcd ? 0x30040000 :
                       s->boot_dual_nor_wide_lcd ? 0x28080000 :
                       msm5xxx_boot_byte_lcd_port(s->boot_nand_data_port, true)) :
                      (s->boot_dual_nor_low_lcd ? 0x30000000 :
                       msm5xxx_boot_byte_lcd_port(s->boot_nand_data_port, false))), value, size);
}
/* split-source-end: dbbcbaa2986e73e8 */
/* split-source: 34589adce481dd03 */


const MemoryRegionOps msm5xxx_poc_boot_lcd_ops = {
    .read = msm5xxx_poc_boot_lcd_read,
    .write = msm5xxx_poc_boot_lcd_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 2, .max_access_size = 2 },
    .impl = { .min_access_size = 2, .max_access_size = 2 },
};
/* split-source-end: 34589adce481dd03 */
/* split-source: 165a73275fd41e3d */


bool msm5xxx_poc_external_lcd_18_data_configuration_valid(
    MSM5xxxPOCMachineState *s)
{
    return (s->external_lcd_18_data_offset == 0 ||
            s->external_lcd_18_data_offset == 0x40000 ||
            s->external_lcd_18_data_offset == 0x80000) &&
           !(s->external_lcd_18_window && s->external_lcd_18_dcs) &&
           (!(s->external_lcd_18_window || s->external_lcd_18_dcs) ||
            s->external_lcd_18) &&
           (!s->external_lcd_18_data_offset ||
            s->external_lcd_18_window || s->external_lcd_18_dcs) &&
           (!s->external_lcd_18_register_offset ||
            (s->external_lcd_18 && !(s->external_lcd_18_register_offset & 1) &&
             s->external_lcd_18_register_offset <= 0xffe &&
             !s->external_lcd_18_window && !s->external_lcd_18_dcs &&
             !s->external_lcd_18_data_offset));
}
/* split-source-end: 165a73275fd41e3d */
/* split-source: 12ce538cccfc3d43 */


bool msm5xxx_poc_get_direct_lcd(Object *obj, Error **errp)
{
    return MSM5XXX_POC_MACHINE(obj)->direct_lcd_enabled;
}
/* split-source-end: 12ce538cccfc3d43 */
/* split-source: b152cceaadbfcf95 */


void msm5xxx_poc_set_direct_lcd(Object *obj, bool value, Error **errp)
{
    MSM5XXX_POC_MACHINE(obj)->direct_lcd_enabled = value;
}
/* split-source-end: b152cceaadbfcf95 */
/* split-source: df5a863fce41f82f */


bool msm5xxx_poc_get_display_native(Object *obj, Error **errp)
{
    return MSM5XXX_POC_MACHINE(obj)->display_native;
}
/* split-source-end: df5a863fce41f82f */
/* split-source: f92822f9bf50f3ac */


void msm5xxx_poc_set_display_native(Object *obj, bool value, Error **errp)
{
    MSM5XXX_POC_MACHINE(obj)->display_native = value;
}
/* split-source-end: f92822f9bf50f3ac */
/* split-source: 848d828abd411688 */


bool msm5xxx_poc_get_lcd_trace(Object *obj, Error **errp)
{
    return MSM5XXX_POC_MACHINE(obj)->lcd_trace_enabled;
}
/* split-source-end: 848d828abd411688 */
/* split-source: b437b6959a07e65a */


void msm5xxx_poc_set_lcd_trace(Object *obj, bool value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    if (value && s->verification_lossless) {
        error_setg(errp, "verification-lossless cannot use the bounded LCD trace");
        return;
    }
    s->lcd_trace_enabled = value;
}
/* split-source-end: b437b6959a07e65a */
/* split-source: 39b906423d427250 */


char *msm5xxx_poc_get_lcd_trace_chardev(Object *obj, Error **errp)
{
    return g_strdup(MSM5XXX_POC_MACHINE(obj)->lcd_trace_chardev);
}
/* split-source-end: 39b906423d427250 */
/* split-source: be3ab87bb55cad93 */


void msm5xxx_poc_set_lcd_trace_chardev(Object *obj, const char *value,
                                               Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    g_free(s->lcd_trace_chardev);
    s->lcd_trace_chardev = g_strdup(value);
}
/* split-source-end: be3ab87bb55cad93 */
/* split-source: 3e401aaef82be77c */


char *msm5xxx_poc_get_lcd_status_poll(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (!s->ready_poll_lcd_enabled) {
        return g_strdup("");
    }
    return g_strdup_printf("%x:%x:%x:%x:%x:%x:%x",
                           s->ready_status_address, s->ready_status_mask,
                           s->ready_control_address, s->ready_control_value,
                           s->ready_poll_entry, s->ready_status_pc_offset,
                           s->ready_control_pc_offset);
}
/* split-source-end: 3e401aaef82be77c */
/* split-source: f5fce87654854aa1 */


void msm5xxx_poc_set_lcd_status_poll(Object *obj, const char *value,
                                            Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned status, mask, command, command_value, entry;
    unsigned read_offset, write_offset, i;
    char trailing;

    if (s->ready_poll_enabled ||
        sscanf(value, "%x:%x:%x:%x:%x:%x:%x%c", &status, &mask,
               &command, &command_value, &entry, &read_offset,
               &write_offset, &trailing) != 7 ||
        (status & 1) || (command & 1) || status != command + 4 ||
        !mask || mask > UINT8_MAX || (mask & (mask - 1)) ||
        command_value > UINT16_MAX || (entry & 1) ||
        (read_offset & 1) || (write_offset & 1) ||
        write_offset >= read_offset || read_offset > 0x1000 ||
        read_offset + 2 > s->primary_nor_size ||
        entry > s->primary_nor_size - read_offset - 2) {
        error_setg(
            errp,
            "lcd-status-poll must be STATUS:ONE_BIT_MASK:COMMAND:"
            "COMMAND_VALUE:ENTRY:READ_OFF:WRITE_OFF"
        );
        return;
    }
    for (i = 0; i < MSM5XXX_POC_LCD_PORTS; i++) {
        hwaddr base = msm5xxx_poc_lcd_bases[i];

        if (command >= base && command <= base + MSM5XXX_POC_LCD_SIZE - 2 &&
            status >= base && status <= base + MSM5XXX_POC_LCD_SIZE - 2) {
            break;
        }
    }
    if (i == MSM5XXX_POC_LCD_PORTS) {
        error_setg(errp, "lcd-status-poll addresses must share one LCD port");
        return;
    }
    s->ready_status_address = status;
    s->ready_status_mask = mask;
    s->ready_control_address = command;
    s->ready_control_value = command_value;
    s->ready_poll_entry = entry;
    s->ready_status_pc_offset = read_offset;
    s->ready_control_pc_offset = write_offset;
    s->ready_poll_lcd_enabled = true;
    s->ready_poll_enabled = true;
}
/* split-source-end: f5fce87654854aa1 */
/* split-source: ec901c8d5f27c62c */


char *msm5xxx_poc_get_dmd_5500(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    return s->dmd_5500_enabled ?
        g_strdup_printf("%x:%x%s", s->dmd_5500_entry,
                        s->dmd_5500_expected_first,
                        s->dmd_5500_diagnostic ? ":1" :
                        s->dmd_5500_moved ? ":2" : "") : g_strdup("");
}
/* split-source-end: ec901c8d5f27c62c */
/* split-source: a03aa1d2a090e1f9 */


void msm5xxx_poc_set_dmd_5500(Object *obj, const char *value,
                                     Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    const char *separator = value ? strchr(value, ':') : NULL;
    const char *end;
    const char *variant = separator ? strchr(separator + 1, ':') : NULL;
    uint64_t entry;
    uint64_t expected_first;
    bool diagnostic = variant && !strcmp(variant, ":1");
    bool moved = variant && !strcmp(variant, ":2");
    uint32_t size = diagnostic ? MSM5XXX_POC_DMD5500_DIAGNOSTIC_SIZE :
                    moved ? MSM5XXX_POC_DMD5500_MOVED_SIZE :
                            MSM5XXX_POC_DMD5500_ROUTINE_SIZE;

    if (s->dmd_5500_enabled || !separator || separator == value ||
        !separator[1] || (variant && !diagnostic && !moved) ||
        qemu_strtou64(value, &end, 16, &entry) < 0 || end != separator ||
        qemu_strtou64(separator + 1, &end, 16, &expected_first) < 0 ||
        (variant ? end != variant : *end != '\0') ||
        entry > UINT32_MAX || expected_first > UINT16_MAX || (entry & 1) ||
        s->primary_nor_size < size || entry > s->primary_nor_size - size) {
        error_setg(errp, "dmd-5500 must be even ENTRY:EXPECTED_FIRST[:1|:2]");
        return;
    }
    s->dmd_5500_entry = entry;
    s->dmd_5500_diagnostic = diagnostic;
    s->dmd_5500_moved = moved;
    s->dmd_5500_expected_first = expected_first;
    s->dmd_5500_enabled = true;
}
/* split-source-end: a03aa1d2a090e1f9 */
/* split-source: 91aee2121a3549d2 */


void msm5xxx_poc_get_dc0_board_adc_value(Object *obj, Visitor *v,
                                                 const char *name,
                                                 void *opaque, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint32_t value = s->dc0_board_adc_value;

    visit_type_uint32(v, name, &value, errp);
}
/* split-source-end: 91aee2121a3549d2 */
/* split-source: f9f149dc50aaa4fd */


void msm5xxx_poc_set_dc0_board_adc_value(Object *obj, Visitor *v,
                                                 const char *name,
                                                 void *opaque, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint32_t value;

    if (!visit_type_uint32(v, name, &value, errp)) {
        return;
    }
    if (value > UINT8_MAX) {
        error_setg(errp, "dc0-board-adc-value must be between 0 and 255");
        return;
    }
    s->dc0_board_adc_value = value;
}
/* split-source-end: f9f149dc50aaa4fd */
/* split-source: 7d9a19c7961141e0 */


void msm5xxx_poc_get_dc0_battery_mux(Object *obj, Visitor *v,
                                                 const char *name,
                                                 void *opaque, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint32_t value = s->dc0_battery_mux;

    visit_type_uint32(v, name, &value, errp);
}
/* split-source-end: 7d9a19c7961141e0 */
/* split-source: df0dc70d0ffef338 */


void msm5xxx_poc_set_dc0_battery_mux(Object *obj, Visitor *v,
                                                 const char *name,
                                                 void *opaque, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint32_t value;

    if (!visit_type_uint32(v, name, &value, errp)) {
        return;
    }
    if (value > UINT8_MAX) {
        error_setg(errp, "dc0-battery-mux must be between 0 and 255");
        return;
    }
    s->dc0_battery_mux = value;
}
/* split-source-end: df0dc70d0ffef338 */

