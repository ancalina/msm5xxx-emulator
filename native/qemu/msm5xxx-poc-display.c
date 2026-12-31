#include "msm5xxx-poc-internal.h"

static uint64_t msm5xxx_poc_dc0_read(void *opaque, hwaddr offset,
                                     unsigned size);
#include "msm5xxx-poc-internal.h"

static uint64_t msm5xxx_poc_dc0_read(void *opaque, hwaddr offset,
                                     unsigned size);
/* split-source: 0d2ecc01b0c3107b */


const hwaddr msm5xxx_poc_lcd_bases[MSM5XXX_POC_LCD_PORTS] = {
    0x02000000, 0x02800000, 0x02c00000, 0x02200000,
};
/* split-source-end: 0d2ecc01b0c3107b */
#include "msm5xxx-poc-internal.h"/* split-source: 29cec4c302d84066 */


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
        int written = qemu_chr_fe_write_all(&s->lcd_trace_chr,
            s->lcd_trace_buffer->data, s->lcd_trace_buffer->len);
        if (written < 0 || (size_t)written != s->lcd_trace_buffer->len) {
            error_report("LCD stream failed");
            exit(EXIT_FAILURE);
        }
        msm5xxx_display_bridge_sent(s->display_bridge, written);
        g_byte_array_remove_range(s->lcd_trace_buffer, 0, written);
    }
    g_byte_array_append(s->lcd_trace_buffer, record, sizeof(record));
    return true;
}
/* split-source-end: 29cec4c302d84066 */
/* split-source: 7f14d00518eb6b72 */


static int msm5xxx_poc_lcd_trace_drain(MSM5xxxPOCMachineState *s)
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
/* split-source-end: 7f14d00518eb6b72 */
/* split-source: 959d5e8d89af614f */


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
        s, MSM5XXX_POC_DEVICE_STREAM_TELEMETRY, 0, 0, 0, 0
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
/* split-source-end: 959d5e8d89af614f */
/* split-source: b4017342e486ec5f */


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
            s->pmic.dc0_selection = value & 0xff;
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
            uint8_t raw = msm5xxx_pmic_adc(&s->pmic, MSM5XXX_PMIC_DC0,
                                           s->pmic.dc0_selection);
            msm5xxx_poc_backing_write(s->dc0_backing,
                                      MSM5XXX_POC_DC0_DATA_OFFSET,
                                      0xb200 | raw, 2);
            s->dc0_board_adc_phase = 0;
            s->dc0_board_adc_responses++;
        } else {
            s->dc0_board_adc_phase = 0;
        }
    }
}
/* split-source-end: b4017342e486ec5f */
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
/* split-source: 3ee8f8dbec95ba8a */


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
/* split-source-end: 3ee8f8dbec95ba8a */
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
/* split-source: b5f89a4ad8bbe491 */


static uint64_t msm5xxx_poc_lcd_read(void *opaque, hwaddr offset,
                                     unsigned size)
{
    MSM5xxxPOCLCDPort *port = opaque;
    MSM5xxxPOCMachineState *s = port->machine;
    uint64_t value;

    if (offset + size > MSM5XXX_POC_LCD_SIZE) {
        return 0;
    }
    s->lcd_reads[port->index]++;
    value = msm5xxx_poc_backing_read(
        s->lcd_backing[port->index], offset, size
    );
    if (port->index == 1 && offset == 0x0c && size == 2 &&
        s->lcd_status_active[port->index] &&
        s->lcd_status_read_pending[port->index]) {
        if (s->lcd_busy[port->index] && (value & 8u)) {
            uint64_t now = icount_get_raw();

            if (!s->lcd_busy_timing_started[port->index]) {
                s->lcd_busy_started[port->index] = now;
                s->lcd_busy_timing_started[port->index] = true;
            } else if (now - s->lcd_busy_started[port->index] >=
                       MSM5XXX_POC_LCD_BUSY_CYCLES) {
                s->lcd_busy[port->index] = false;
            }
        }
        if (!s->lcd_busy[port->index]) {
            value &= ~8u;
        }
        s->lcd_status_read_pending[port->index] = false;
    }
    return value;
}
/* split-source-end: b5f89a4ad8bbe491 */
/* split-source: f269aa3832bf05fb */


static void msm5xxx_poc_lcd_write(void *opaque, hwaddr offset,
                                  uint64_t value, unsigned size)
{
    MSM5xxxPOCLCDPort *port = opaque;
    MSM5xxxPOCMachineState *s = port->machine;

    if (offset + size > MSM5XXX_POC_LCD_SIZE) {
        return;
    }
    s->lcd_writes[port->index]++;
    msm5xxx_poc_lcd_trace_write(
        s, msm5xxx_poc_lcd_bases[port->index] + offset, value, size
    );
    msm5xxx_poc_backing_write(
        s->lcd_backing[port->index], offset, value, size
    );
    if (port->index == 1 && offset == 0x8 && size == 2 && value == 8) {
        s->lcd_status_read_pending[port->index] = true;
        if (!s->lcd_status_active[port->index]) {
            s->lcd_status_active[port->index] = true;
            s->lcd_busy[port->index] = true;
            s->lcd_busy_timing_started[port->index] = false;
        }
    }
}
/* split-source-end: f269aa3832bf05fb */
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
/* split-source: 3c81b1613f3a8baf */


/* Route exact byte accesses at the shared audio index/data ports. */
static int msm5xxx_poc_ma5_shared_lcd_route(MSM5xxxPOCLCDPort *port,
                                           hwaddr offset, unsigned size)
{
    MSM5xxxPOCMachineState *s = port->machine;
    uint64_t address = msm5xxx_poc_lcd_bases[port->index] + offset;

    if (!s->audio_shared_lcd || size != 1) {
        return 0;
    }
    return address == s->audio_base ||
           address == (uint64_t)s->audio_base + s->audio_data_offset;
}
/* split-source-end: 3c81b1613f3a8baf */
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
/* split-source: 3f2457b4322696c5 */


void msm5xxx_poc_set_lcd_trace(Object *obj, bool value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    if (value && s->verification_lossless) {
        error_setg(errp, "verification-lossless cannot use the bounded LCD trace");
        return;
    }
    s->lcd_trace_enabled = value;
}
/* split-source-end: 3f2457b4322696c5 */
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
/* split-source: 400b35bccaa0ecb8 */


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
    s->pmic.dc0_value = value;
}
/* split-source-end: 400b35bccaa0ecb8 */
/* split-source: 8359b9b384703fec */


void msm5xxx_poc_get_dc0_battery_mux(Object *obj, Visitor *v,
                                                 const char *name,
                                                 void *opaque, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint32_t value = s->pmic.dc0_battery_mux;

    visit_type_uint32(v, name, &value, errp);
}
/* split-source-end: 8359b9b384703fec */
/* split-source: abc2714c5a0540d7 */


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
    s->pmic.dc0_battery_mux = value;
}
/* split-source-end: abc2714c5a0540d7 */
/* split-source: d0fc91cc1d5ddbfe */


char *get_verification_lcd_pending(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (s->lcd_trace_buffer && s->lcd_trace_buffer->len && s->lcd_trace_timer) {
        if (s->verification_lossless) {
            msm5xxx_poc_lcd_trace_drain(s);
        } else {
            msm5xxx_poc_lcd_trace_flush(s);
        }
    }
    return g_strdup_printf("%u", s->lcd_trace_buffer ? s->lcd_trace_buffer->len : 0);
}
/* split-source-end: d0fc91cc1d5ddbfe */
/* split-source: f2127c12d4a36f80 */



static const hwaddr dmd_program_ports[] = {
    0x0300004c, 0x03000050, 0x0300005c,
};
/* split-source-end: f2127c12d4a36f80 */
/* split-source: d8282b6c74d41be4 */




hwaddr msm5xxx_poc_dmd_program_port_address(MSM5xxxPOCMachineState *s,
                                             unsigned index)
{
    if (index < ARRAY_SIZE(dmd_program_ports)) {
        return dmd_program_ports[index];
    }
    if (index < 5) {
        hwaddr base = s->dmd_program_readback_760 ? 0x03000760 : 0x030007e0;
        return base + (index == 3 ? 8 : 12);
    }
    return 0;
}
/* split-source-end: d8282b6c74d41be4 */
/* split-source: 14e35965005357fb */




static void msm5xxx_poc_dmd_program_regions(MSM5xxxPOCMachineState *s,
                                             bool forwarding)
{
    if (!s->dmd_programming_mapped) {
        return;
    }
    for (unsigned i = 0; i < ARRAY_SIZE(s->dmd_program_region); i++) {
        memory_region_set_enabled(&s->dmd_program_region[i], !forwarding);
    }
}
/* split-source-end: 14e35965005357fb */
/* split-source: 4dcdb6aa7446bef6 */




void msm5xxx_poc_dmd_program_reset(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;

    s->dmd_program_phase = DMD_PROGRAM_IDLE;
    s->dmd_program_word_count = 0;
    s->dmd_program_even_reads = 0;
    s->dmd_program_odd_reads = 0;
    s->dmd_program_data_port = 0;
    s->dmd_program_status_pending = false;
    msm5xxx_poc_dmd_program_regions(s, false);
}
/* split-source-end: 4dcdb6aa7446bef6 */
/* split-source: f12b219cb2508ff3 */




static MemTxResult msm5xxx_poc_dmd_program_forward(
    MSM5xxxPOCDMDProgramPort *port, hwaddr offset, uint64_t *value,
    unsigned size, MemTxAttrs attrs, bool write)
{
    uint8_t bytes[8] = {0};
    hwaddr address = msm5xxx_poc_dmd_program_port_address(port->machine,
                                                         port->index) + offset;
    MemTxResult result;

    if (!size || size > sizeof(bytes) || !address ||
        offset > UINT64_MAX - address) {
        return MEMTX_ERROR;
    }
    if (port->target && !(offset & (size - 1))) {
        MemOp op = size_memop(size) | MO_LE;

        if (memory_region_is_ram(port->target)) {
            uint8_t *data = (uint8_t *)memory_region_get_ram_ptr(port->target) +
                            port->target_offset + offset;

            if (write) {
                stn_le_p(data, size, *value);
                memory_region_set_dirty(port->target,
                                        port->target_offset + offset, size);
            } else {
                *value = ldn_le_p(data, size);
            }
            return MEMTX_OK;
        }
        return write ?
            memory_region_dispatch_write(port->target,
                port->target_offset + offset, *value, op, attrs) :
            memory_region_dispatch_read(port->target,
                port->target_offset + offset, value, op, attrs);
    }
    msm5xxx_poc_dmd_program_regions(port->machine, true);
    if (!port->target) {
        MemoryRegionSection section = memory_region_find(
            get_system_memory(), address - offset, 4);

        /* Hiding the ports takes milliseconds, so do it once per port. */
        if (section.mr && int128_get64(section.size) == 4) {
            port->target = section.mr;
            port->target_offset = section.offset_within_region;
        } else {
            memory_region_unref(section.mr);
        }
    }
    if (write) {
        msm5xxx_poc_backing_write(bytes, 0, *value, size);
        result = address_space_write(&address_space_memory, address, attrs,
                                     bytes, size);
    } else {
        result = address_space_read(&address_space_memory, address, attrs,
                                    bytes, size);
        if (result == MEMTX_OK) {
            *value = msm5xxx_poc_backing_read(bytes, 0, size);
        }
    }
    msm5xxx_poc_dmd_program_regions(port->machine, false);
    return result;
}
/* split-source-end: f12b219cb2508ff3 */
/* split-source: 5851519a37473db8 */




static MemTxResult msm5xxx_poc_dmd_program_write(
    void *opaque, hwaddr offset, uint64_t value, unsigned size,
    MemTxAttrs attrs)
{
    MSM5xxxPOCDMDProgramPort *port = opaque;
    MSM5xxxPOCMachineState *s = port->machine;
    MemTxResult result = msm5xxx_poc_dmd_program_forward(
        port, offset, &value, size, attrs, true);

    if (result != MEMTX_OK || offset) {
        return result;
    }
    if (port->index == 2 && size == 1 && value == 0) {
        s->dmd_program_phase = DMD_PROGRAM_HOLD;
        s->dmd_program_word_count = 0;
        s->dmd_program_even_reads = 0;
        s->dmd_program_odd_reads = 0;
        s->dmd_program_status_pending = false;
    } else if (port->index == 0 && size == 2 && value == 0 &&
               s->dmd_program_phase == DMD_PROGRAM_HOLD) {
        s->dmd_program_phase = DMD_PROGRAM_STREAM;
    } else if (port->index == 1 && size == 2 &&
               s->dmd_program_phase == DMD_PROGRAM_STREAM &&
               s->dmd_program_word_count < MSM5XXX_POC_DMD_PROGRAM_MAX_WORDS) {
        s->dmd_program_words[s->dmd_program_word_count++] = value;
    } else if (port->index == 3 && size == 1 &&
               value == 0x0e && s->dmd_program_phase == DMD_PROGRAM_STREAM &&
               s->dmd_program_word_count >= 2 &&
               !(s->dmd_program_word_count & 1)) {
        s->dmd_program_data_port = port->index;
        s->dmd_program_phase = DMD_PROGRAM_READ_SETUP;
        s->dmd_program_even_reads = 0;
        s->dmd_program_odd_reads = 0;
        s->dmd_program_status_pending = false;
    } else if (port->index == 4 && size == 1 &&
               value == 0 &&
               port->index == s->dmd_program_data_port + 1 &&
               s->dmd_program_phase == DMD_PROGRAM_READ_SETUP) {
        s->dmd_program_phase = DMD_PROGRAM_READ_EVEN;
        s->dmd_program_status_pending = true;
    } else if (port->index == 4 && (size == 1 || size == 2) &&
               value == 0 &&
               port->index == s->dmd_program_data_port + 1 &&
               s->dmd_program_phase == DMD_PROGRAM_READ_EVEN &&
               s->dmd_program_even_reads == s->dmd_program_word_count / 2) {
        s->dmd_program_phase = DMD_PROGRAM_READ_ODD;
        s->dmd_program_odd_reads = 0;
    }
    return result;
}
/* split-source-end: 5851519a37473db8 */
/* split-source: 2e34664b686ce862 */




static MemTxResult msm5xxx_poc_dmd_program_read(
    void *opaque, hwaddr offset, uint64_t *value, unsigned size,
    MemTxAttrs attrs)
{
    MSM5xxxPOCDMDProgramPort *port = opaque;
    MSM5xxxPOCMachineState *s = port->machine;
    unsigned pairs = s->dmd_program_word_count / 2;

    if (!offset && port->index == s->dmd_program_data_port && size == 1 &&
        s->dmd_program_phase == DMD_PROGRAM_READ_EVEN &&
        s->dmd_program_status_pending) {
        *value = 0;
        s->dmd_program_status_pending = false;
        return MEMTX_OK;
    }
    if (!offset && port->index == s->dmd_program_data_port && size == 2 &&
        s->dmd_program_phase == DMD_PROGRAM_READ_EVEN &&
        !s->dmd_program_status_pending && s->dmd_program_even_reads < pairs) {
        *value = s->dmd_program_words[2 * s->dmd_program_even_reads + 1];
        if (++s->dmd_program_even_reads == pairs) {
            s->dmd_program_phase = DMD_PROGRAM_READ_EVEN;
        }
        return MEMTX_OK;
    }
    if (!offset && port->index == s->dmd_program_data_port + 1 && size == 2 &&
        s->dmd_program_phase == DMD_PROGRAM_READ_ODD &&
        s->dmd_program_odd_reads < pairs) {
        *value = s->dmd_program_words[2 * s->dmd_program_odd_reads];
        if (++s->dmd_program_odd_reads == pairs) {
            s->dmd_program_phase = DMD_PROGRAM_DONE;
        }
        return MEMTX_OK;
    }
    return msm5xxx_poc_dmd_program_forward(port, offset, value, size,
                                            attrs, false);
}
/* split-source-end: 2e34664b686ce862 */
/* split-source: 76c5184031d97927 */




const MemoryRegionOps msm5xxx_poc_dmd_program_ops = {
    .read_with_attrs = msm5xxx_poc_dmd_program_read,
    .write_with_attrs = msm5xxx_poc_dmd_program_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
    .valid.unaligned = true,
    .impl.min_access_size = 1,
    .impl.max_access_size = 4,
    .impl.unaligned = true,
};
/* split-source-end: 76c5184031d97927 */
/* split-source: 7fc093dd2635f1ff */




static uint64_t msm5xxx_poc_dmd_5500_start_read(void *opaque,
                                                hwaddr offset,
                                                unsigned size)
{
    (void)opaque;
    (void)offset;
    (void)size;
    return 0;
}
/* split-source-end: 7fc093dd2635f1ff */
/* split-source: 4806be4b8ca155c6 */




static void msm5xxx_poc_dmd_5500_start_write(void *opaque, hwaddr offset,
                                              uint64_t value, unsigned size)
{
    MSM5xxxPOCDMD5500Port *port = opaque;
    MSM5xxxPOCMachineState *s = port->machine;

    if (port->completion) {
        return;
    }
    if (offset || size != 2 || value || s->dmd_5500_pending ||
        s->dmd_5500_complete) {
        s->dmd_5500_rejections++;
        return;
    }
    s->dmd_5500_pending = true;
    s->dmd_5500_moved = port->moved;
    s->dmd_5500_starts++;
    /* shortcut: 5 ms completion latency, replace when measured hardware timing exists. */
    timer_mod_ns(s->dmd_5500_timer,
                 qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) +
                 DMD5500_COMPLETION_NS);
}
/* split-source-end: 4806be4b8ca155c6 */
/* split-source: 3b2d51d3a39711b7 */




static uint64_t msm5xxx_poc_dmd_5500_completion_read(void *opaque,
                                                      hwaddr offset,
                                                      unsigned size)
{
    MSM5xxxPOCDMD5500Port *port = opaque;
    MSM5xxxPOCMachineState *s = port->machine;

    if (!port->completion || port->moved != s->dmd_5500_moved ||
        offset || size != 2) {
        return 0;
    }
    return s->dmd_5500_complete ? UINT16_MAX : 0;
}
/* split-source-end: 3b2d51d3a39711b7 */
/* split-source: c07efb3ce9ee5d6f */




static void msm5xxx_poc_dmd_5500_completion_write(void *opaque,
                                                   hwaddr offset,
                                                   uint64_t value,
                                                   unsigned size)
{
    MSM5xxxPOCDMD5500Port *port = opaque;
    MSM5xxxPOCMachineState *s = port->machine;

    if (port->completion && port->moved == s->dmd_5500_moved &&
        !offset && size == 2 && !value) {
        s->dmd_5500_complete = false;
    } else if (port->completion) {
        s->dmd_5500_rejections++;
    }
}
/* split-source-end: c07efb3ce9ee5d6f */
/* split-source: 43ebb1f5ae3207bf */




static uint64_t msm5xxx_poc_dmd_5500_status_read(void *opaque,
                                                 hwaddr offset,
                                                 unsigned size)
{
    (void)opaque;
    return !offset && size == 2 ? 0x6c : 0;
}
/* split-source-end: 43ebb1f5ae3207bf */
/* split-source: b9eac091eb02d0f6 */




static void msm5xxx_poc_dmd_5500_status_write(void *opaque, hwaddr offset,
                                              uint64_t value, unsigned size)
{
}
/* split-source-end: b9eac091eb02d0f6 */
/* split-source: 3c76259c365e3357 */




void msm5xxx_poc_dmd_5500_complete(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (!s->dmd_5500_pending) {
        return;
    }
    s->dmd_5500_pending = false;
    s->dmd_5500_complete = true;
    s->dmd_5500_responses++;
}
/* split-source-end: 3c76259c365e3357 */
/* split-source: 3e90d56061e190c0 */




const MemoryRegionOps msm5xxx_poc_dmd_5500_start_ops = {
    .read = msm5xxx_poc_dmd_5500_start_read,
    .write = msm5xxx_poc_dmd_5500_start_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
    .impl.min_access_size = 1,
    .impl.max_access_size = 4,
};
/* split-source-end: 3e90d56061e190c0 */
/* split-source: baba365d60801567 */




const MemoryRegionOps msm5xxx_poc_dmd_5500_completion_ops = {
    .read = msm5xxx_poc_dmd_5500_completion_read,
    .write = msm5xxx_poc_dmd_5500_completion_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 2,
    .impl.min_access_size = 1,
    .impl.max_access_size = 2,
};
/* split-source-end: baba365d60801567 */
/* split-source: d75bd16cb0269df9 */




const MemoryRegionOps msm5xxx_poc_dmd_5500_status_ops = {
    .read = msm5xxx_poc_dmd_5500_status_read,
    .write = msm5xxx_poc_dmd_5500_status_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 2,
    .impl.min_access_size = 1,
    .impl.max_access_size = 2,
};
/* split-source-end: d75bd16cb0269df9 */
/* split-source: 3b310b1245740ffb */




static uint64_t msm5xxx_poc_dc0_read(void *opaque, hwaddr offset,
                                     unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (offset + size > MSM5XXX_POC_DC0_SIZE) {
        return 0;
    }
    return msm5xxx_poc_backing_read(s->dc0_backing, offset, size);
}
/* split-source-end: 3b310b1245740ffb */
/* split-source: e877ae5e415a0345 */



bool msm5xxx_poc_get_dmd_programming(Object *obj, Error **errp)
{
    return MSM5XXX_POC_MACHINE(obj)->dmd_programming_enabled;
}
/* split-source-end: e877ae5e415a0345 */
/* split-source: 2162b4e760bc5450 */




void msm5xxx_poc_set_dmd_programming(Object *obj, bool value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    s->dmd_programming_enabled = value;
}
/* split-source-end: 2162b4e760bc5450 */
/* split-source: cb24c71f3696dac1 */




bool msm5xxx_poc_get_dmd_program_readback_760(Object *obj, Error **errp)
{
    return MSM5XXX_POC_MACHINE(obj)->dmd_program_readback_760;
}
/* split-source-end: cb24c71f3696dac1 */
/* split-source: cf4d510efd741edb */




void msm5xxx_poc_set_dmd_program_readback_760(Object *obj, bool value,
                                               Error **errp)
{
    MSM5XXX_POC_MACHINE(obj)->dmd_program_readback_760 = value;
}
/* split-source-end: cf4d510efd741edb */
/* split-source: f07b285fb3d2bfd7 */




bool msm5xxx_poc_get_dmd_5500_device(Object *obj, Error **errp)
{
    return MSM5XXX_POC_MACHINE(obj)->dmd_5500_enabled;
}
/* split-source-end: f07b285fb3d2bfd7 */
/* split-source: 22a7259d4a15f229 */




void msm5xxx_poc_set_dmd_5500_device(Object *obj, bool value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    s->dmd_5500_enabled = value;
}
/* split-source-end: 22a7259d4a15f229 */
/* split-source: eb4a8c5714e9d251 */




void msm5xxx_poc_get_dc0_board_adc_value(Object *obj, Visitor *v,
                                                 const char *name,
                                                 void *opaque, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint32_t value = s->pmic.dc0_value;

    visit_type_uint32(v, name, &value, errp);
}
/* split-source-end: eb4a8c5714e9d251 */
