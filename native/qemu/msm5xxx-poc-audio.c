#include "msm5xxx-poc-internal.h"

static bool msm5xxx_poc_ma2_irq_gate(MSM5xxxPOCMachineState *s);
static bool msm5xxx_poc_ma5_irq_ram(MSM5xxxPOCMachineState *s,
                                    uint32_t address, unsigned size,
                                    unsigned alignment);
static uint16_t msm5xxx_poc_ma5_irq_guest(MSM5xxxPOCMachineState *s,
                                         uint32_t address, unsigned size);
static unsigned msm5xxx_poc_ma5_irq_gate(MSM5xxxPOCMachineState *s);
static uint64_t msm5xxx_poc_ma5_trigger_read(void *opaque, hwaddr offset,
                                            unsigned size);
static void msm5xxx_poc_ma5_trigger_write(void *opaque, hwaddr offset,
                                         uint64_t value, unsigned size);
static void msm5xxx_poc_audio_pcm_prepare(MSM5xxxPOCMachineState *s);
static void msm5xxx_poc_audio_pcm_reject(MSM5xxxPOCMachineState *s);
static int msm5xxx_poc_audio_pcm_flush(MSM5xxxPOCMachineState *s);
static gboolean msm5xxx_poc_audio_pcm_writable(void *unused,
                                               GIOCondition condition,
                                               void *opaque);
static void msm5xxx_poc_ma_hw_emit(void *opaque, uint64_t ns,
    unsigned offset, unsigned size, unsigned value, bool write);
static uint64_t msm5xxx_poc_ma_hw_time(MSM5xxxPOCMachineState *s, uint64_t ns);
static void msm5xxx_poc_ma_hw_translation_result(MSM5xxxPOCMachineState *s,
                                                bool ok);
static void msm5xxx_poc_ma_hw_tick(void *opaque);
static void msm5xxx_poc_ma_hw_reset(MSM5xxxPOCMachineState *s);
static bool msm5xxx_poc_ma2_timbre(const MSM5xxxPOCMachineState *s,
                                   const MSM5xxxMA2FMChannel *channel,
                                   MSM5xxxAudioEvent *event);
static void msm5xxx_poc_ma2_pcm_mix(void *opaque, uint64_t frame, int16_t sample);
static bool msm5xxx_poc_ma2_pcm_advance(MSM5xxxPOCMachineState *s, uint64_t now);
static bool msm5xxx_poc_ma2_synth_output(MSM5xxxPOCMachineState *s,
                                         const MSM5xxxMA2Output *output);
static bool msm5xxx_poc_ma2_synth_stop(MSM5xxxPOCMachineState *s);
static bool msm5xxx_poc_ma2_direct_update(MSM5xxxPOCMachineState *s,
                                           uint8_t index, bool prior_key);
static void msm5xxx_poc_ma2_pending_clear(MSM5xxxPOCMachineState *s);
static bool msm5xxx_poc_ma2_pending_push(MSM5xxxPOCMachineState *s,
                                         unsigned fifo, uint8_t value);
static bool msm5xxx_poc_ma2_pending_refill(MSM5xxxPOCMachineState *s);
static void msm5xxx_poc_ma2_audio_kick(MSM5xxxPOCMachineState *s);
static void msm5xxx_poc_ma5_commit_trace(void *opaque,
                                        const MSM5xxxMA5Commit *commit);
static void msm5xxx_poc_ma5_commit_consume(void *opaque,
                                           const MSM5xxxMA5Commit *commit);
static void msm5xxx_poc_ma5_sram_observe(MSM5xxxPOCMachineState *s,
                                           uint32_t pc, uint64_t before,
                                           uint64_t control_before,
                                           uint64_t reads_before);
static void msm5xxx_poc_ma5_audio_kick(MSM5xxxPOCMachineState *s);
static bool msm5xxx_poc_audio_site_owned(const MSM5xxxPOCMachineState *s,
                                         bool write, hwaddr offset,
                                         uint32_t pc);
static bool msm5xxx_poc_ma3_stream_active(MSM5xxxPOCMachineState *s);
static bool msm5xxx_poc_ma3_stream_mix(void *opaque, uint64_t first,
                                       const int16_t *pcm, size_t frames);
static void msm5xxx_poc_ma3_pcm_advance(MSM5xxxPOCMachineState *s, uint64_t now);
static void msm5xxx_poc_ma3_operation(MSM5xxxPOCMachineState *s,
                                      const MSM5xxxMA3Operation *op);
static MemTxResult msm5xxx_poc_audio_ram_overlap_read(
    void *opaque, hwaddr offset, uint64_t *value, unsigned size,
    MemTxAttrs attrs);
static MemTxResult msm5xxx_poc_audio_ram_overlap_write(
    void *opaque, hwaddr offset, uint64_t value, unsigned size,
    MemTxAttrs attrs);
static bool msm5xxx_poc_ma3_ram_overlap_sites_valid(
    const MSM5xxxPOCMachineState *s);
static MemTxResult msm5xxx_poc_ma2_window_read(void *opaque, hwaddr offset,
                                               uint64_t *value, unsigned size,
                                               MemTxAttrs attrs);
static MemTxResult msm5xxx_poc_ma2_window_write(void *opaque, hwaddr offset,
                                                uint64_t value, unsigned size,
                                                MemTxAttrs attrs);
static uint64_t msm5xxx_poc_tone_read(void *opaque, hwaddr offset,
                                      unsigned size);
static void msm5xxx_poc_tone_write(void *opaque, hwaddr offset,
                                   uint64_t value, unsigned size);
static bool msm5xxx_poc_tone_source_owns_write(
    MSM5xxxPOCMachineState *s, uint32_t pc, unsigned size, bool thumb);
static uint64_t msm5xxx_poc_tone_source_read(void *opaque, hwaddr offset,
                                           unsigned size);
static void msm5xxx_poc_tone_source_write(void *opaque, hwaddr offset,
                                        uint64_t value, unsigned size);
static bool msm5xxx_poc_audio_packet_gate(MSM5xxxPOCMachineState *s,
                                         hwaddr address, unsigned size,
                                         bool write);
static void msm5xxx_poc_audio_packet_reject(MSM5xxxPOCMachineState *s,
                                           uint8_t value);
/* split-source: de4b4c8b8bef3400 */


void msm5xxx_poc_audio_stream_status(MSM5xxxPOCMachineState *s)
{
    uint8_t status = s->audio_stream_status_pending;
    bool hardware = s->ma_hw_output_started && msm5xxx_ma_hw_ready(s->ma_hw);

    /* The fallback renderer may reset its private queue while the hardware
     * stream continues. Such output-only notifications do not reset that
     * stream. Guest readback and interrupt state are never modified here. */
    if (hardware && ((status == MSM5XXX_POC_AUDIO_STATUS_RESET &&
                      s->ma_hw_sequence) ||
                    (status == MSM5XXX_POC_AUDIO_STATUS_REJECTED &&
                     s->ma5_pcm_output_failed && !s->ma5_device.reject))) {
        s->audio_stream_status_pending = 0;
        return;
    }
    if (s->ma_hw && status == MSM5XXX_POC_AUDIO_STATUS_RESET &&
        !s->ma_hw_sequence) {
        s->audio_stream_reset_epoch = MAX(s->ma_hw_epoch + 1,
                                           s->audio_stream_reset_epoch);
    }
    if (!status || !s->lcd_trace_buffer) {
        return;
    }
    if (msm5xxx_poc_lcd_stream_append(
            s, MSM5XXX_POC_AUDIO_STREAM_STATUS, status,
            status == MSM5XXX_POC_AUDIO_STATUS_RESET ?
                (uint32_t)s->audio_stream_reset_epoch :
            (status == MSM5XXX_POC_AUDIO_STATUS_OVERFLOW ||
             status == MSM5XXX_POC_AUDIO_STATUS_REJECTED) ?
                s->audio_stream_order : 0,
            status == MSM5XXX_POC_AUDIO_STATUS_RESET ?
                (uint32_t)(s->audio_stream_reset_epoch >> 32u) :
            (status == MSM5XXX_POC_AUDIO_STATUS_OVERFLOW ||
             status == MSM5XXX_POC_AUDIO_STATUS_REJECTED) ?
                s->audio_stream_dropped : 0,
            status == MSM5XXX_POC_AUDIO_STATUS_REJECTED ?
                s->audio_stream_reject_code : 0)) {
        s->audio_stream_status_pending = 0;
    }
}
/* split-source-end: de4b4c8b8bef3400 */
/* split-source: 504bd3c1329acde0 */


void msm5xxx_poc_audio_pcm_telemetry(MSM5xxxPOCMachineState *s)
{
    uint32_t underflow;
    uint32_t overflow;
    uint32_t epoch;
    uint32_t late_events;
    uint32_t collapsed_events;
    uint32_t max_lateness_ns;
    uint64_t hardware_dropped;
    uint64_t hardware_coalesced;

    if (!s->lcd_trace_buffer || !s->audio_synth_lock_initialized) {
        return;
    }
    qemu_mutex_lock(&s->audio_synth_lock);
    if (s->ma5_pcm_initialized) {
        underflow = s->ma5_pcm_output.underflow_frames > UINT32_MAX ?
                    UINT32_MAX : s->ma5_pcm_output.underflow_frames;
        overflow = s->ma5_pcm_output.dropped_frames > UINT32_MAX ?
                   UINT32_MAX : s->ma5_pcm_output.dropped_frames;
        epoch = s->ma5_pcm_output.queue.epoch > UINT32_MAX ?
                UINT32_MAX : s->ma5_pcm_output.queue.epoch;
    } else {
        underflow = s->audio_synth.underflow_frames > UINT32_MAX ?
                    UINT32_MAX : s->audio_synth.underflow_frames;
        overflow = s->audio_synth.overflow_frames > UINT32_MAX ?
                   UINT32_MAX : s->audio_synth.overflow_frames;
        epoch = s->audio_synth.epoch > UINT32_MAX ?
                UINT32_MAX : s->audio_synth.epoch;
    }
    late_events = s->audio_synth.late_events > UINT32_MAX ?
                  UINT32_MAX : s->audio_synth.late_events;
    collapsed_events = s->audio_synth.collapsed_events > UINT32_MAX ?
                       UINT32_MAX : s->audio_synth.collapsed_events;
    max_lateness_ns = s->audio_synth.max_lateness_ns > UINT32_MAX ?
                      UINT32_MAX : s->audio_synth.max_lateness_ns;
    hardware_dropped = msm5xxx_ma_hw_dropped(s->ma_hw);
    hardware_coalesced = msm5xxx_ma_hw_coalesced(s->ma_hw);
    qemu_mutex_unlock(&s->audio_synth_lock);
    msm5xxx_poc_lcd_stream_append(
        s, MSM5XXX_POC_AUDIO_PCM_TELEMETRY, 0,
        underflow, overflow, epoch
    );
    msm5xxx_poc_lcd_stream_append(
        s, MSM5XXX_POC_AUDIO_TIMING_TELEMETRY, 0,
        late_events, collapsed_events, max_lateness_ns
    );
    if (s->audio_wave_trace_dropped || hardware_dropped || hardware_coalesced) {
        msm5xxx_poc_lcd_stream_append(
            s, MSM5XXX_POC_AUDIO_DROP_TELEMETRY, 0,
            s->audio_wave_trace_dropped, MIN(hardware_dropped, UINT32_MAX),
            MIN(hardware_coalesced, UINT32_MAX)
        );
    }
}
/* split-source-end: 504bd3c1329acde0 */
/* split-source: a808481476c389cf */

/* Experimental occupancy model: inclusive half-full or empty threshold.
 * Physical fetch timing and pin latch semantics remain approximations. */
static bool msm5xxx_poc_ma2_irq_gate(MSM5xxxPOCMachineState *s)
{
    const uint32_t *r = s->audio_irq_route;
    uint64_t end = (uint64_t)s->ram_base + MACHINE(s)->ram_size;
    uint32_t state;
    unsigned i;

    s->audio_irq_gate_status = 1;
    if (!s->audio_irq_configured || !s->audio_ma2 || !s->audio_enabled ||
        s->rex_irq_c80 || s->rex_irq_read_consume ||
        s->rex_irq_bank_count != 2 || s->rex_irq_status_address != 0x03000620 ||
        s->rex_irq_enable_address != 0x03000628 || s->audio_stream_rejected ||
        s->ma2_audio.soft_reset_mask ||
        msm5xxx_ma2_rejected(&s->ma2_audio)) {
        return false;
    }
    if (r[0] < s->ram_base || (uint64_t)r[0] + 28 > end ||
        r[7] < s->ram_base || (uint64_t)r[7] + 8 > end ||
        r[8] < s->ram_base || (uint64_t)r[8] + 16 > end ||
        r[4] < s->ram_base || (uint64_t)r[4] + 2 > end ||
        r[5] < s->ram_base || (uint64_t)r[5] + 2 > end) {
        return false;
    }
    s->audio_irq_gate_status = 2;
    for (i = 0; i < 5; i++) {
        if (msm5xxx_poc_guest_u32(r[0] + i * 4) != r[i + 1]) {
            return false;
        }
    }
    /* Descriptor +24 low halfword is a wrapping guest IRQ counter. */
    if (msm5xxx_poc_guest_u32(r[0] + 20) != (r[6] | 1) ||
        (msm5xxx_poc_guest_u32(r[0] + 24) >> 16) != 0) {
        return false;
    }
    s->audio_irq_gate_status = 3;
    state = msm5xxx_poc_guest_u32(r[7] + 4);
    unsigned count = s->audio_irq_byte_count ? state & 0xff : (state >> 8) & 0xff;
    if (count < 1 || count > 4 || (state >> 16) & ~0xfu) {
        return false;
    }
    for (i = 0; i < 4; i++) {
        if ((state & (1u << (16 + i))) &&
            msm5xxx_poc_guest_u32(r[8] + i * 4) == (r[9] | 1)) {
            s->audio_irq_gate_status = 4;
            return true;
        }
    }
    return false;
}
/* split-source-end: a808481476c389cf */
/* split-source: bb9a82d3287cbe69 */


uint8_t msm5xxx_poc_ma2_fifo_flags(MSM5xxxPOCMachineState *s)
{
    unsigned point = s->ma2_audio.fm_irq_ctrl & 7;
    uint8_t flags = 0;
    unsigned i;

    if (point != 0 && point != 3) {
        return 0;
    }
    for (i = 0; i < 4; i++) {
        if (!s->audio_command_pending_count[i] &&
            s->ma2_audio.fifo_count[i] <= (point == 3 ? 48 : 0)) {
            flags |= 1u << i;
        }
    }
    return flags;
}
/* split-source-end: bb9a82d3287cbe69 */
/* split-source: 65061499a66c2d2f */


void msm5xxx_poc_ma2_irq_update(MSM5xxxPOCMachineState *s)
{
    bool level;
    uint16_t mask;

    if (!s->audio_irq_configured) {
        return;
    }
    mask = s->audio_irq_route[3];
    qemu_mutex_lock(&s->audio_core_lock);
    level = msm5xxx_poc_ma2_irq_gate(s) &&
            (((s->ma2_audio.control & MSM5XXX_MA2_FM_START) &&
              (msm5xxx_poc_ma2_fifo_flags(s) & (s->ma2_audio.fm_irq_ctrl >> 4))) ||
             ((s->ma2_audio.control & MSM5XXX_MA2_ADPCM_START) &&
              (((s->ma2_audio.adpcm_irq_ctrl & 0x80u) &&
                (msm5xxx_ma2_status1(&s->ma2_audio) & 0x10u)) ||
               ((s->ma2_audio.adpcm_irq_ctrl & 0x40u) &&
                (msm5xxx_ma2_wave_status(&s->ma2_audio) & 1u)) ||
               ((s->ma2_audio.adpcm_irq_ctrl & 0x20u) &&
                (s->ma2_audio.gend_status & 0x20u)))));
    qemu_mutex_unlock(&s->audio_core_lock);
    if (level) {
        s->rex_irq_pending[1] |= mask;
        if (!s->audio_irq_asserted) {
            s->audio_irq_assertions++;
        }
    } else if (s->audio_irq_asserted) {
        s->rex_irq_pending[1] &= ~mask;
    }
    s->audio_irq_asserted = level;
    msm5xxx_poc_rex_irq_update(s);
}
/* split-source-end: 65061499a66c2d2f */
/* split-source: 7292b87dcb9daed4 */


static bool msm5xxx_poc_ma5_irq_ram(MSM5xxxPOCMachineState *s,
                                    uint32_t address, unsigned size,
                                    unsigned alignment)
{
    uint64_t end = (uint64_t)s->ram_base + MACHINE(s)->ram_size;

    return !(address % alignment) && address >= s->ram_base &&
           (uint64_t)address + size <= end;
}
/* split-source-end: 7292b87dcb9daed4 */
/* split-source: b8b051c57760297b */


static uint16_t msm5xxx_poc_ma5_irq_guest(MSM5xxxPOCMachineState *s,
                                         uint32_t address, unsigned size)
{
    uint8_t bytes[2] = {0};

    (void)s;

    cpu_physical_memory_read(address, bytes, size);
    return bytes[0] | (uint16_t)bytes[1] << 8;
}
/* split-source-end: b8b051c57760297b */
/* split-source: 36a08fa72b286866 */


/* Returns a diagnostic gate, not a claim that auxiliary software is modeled. */
static unsigned msm5xxx_poc_ma5_irq_gate(MSM5xxxPOCMachineState *s)
{
    const uint32_t *r = s->ma5_irq_route;
    const unsigned fields[] = {MA5R_TABLE, MA5R_CALLBACKS, MA5R_DESCRIPTOR,
        MA5R_SHADOW, MA5R_PRIORITY, MA5R_EXCEPTION_SLOT, MA5R_INSTALLED,
        MA5R_CONTEXT};
    const unsigned sizes[] = {72, 192, 28, 2, 2, 4, 1, 4};
    const unsigned alignments[] = {4, 4, 4, 2, 2, 4, 1, 4};
    unsigned bank = r[MA5R_PIN] >> 4;
    uint16_t pin = 1u << (r[MA5R_PIN] & 15);
    uint32_t expected, context;
    uint16_t cached, hardware, parent;
    uint8_t *msm;

    if (!s->ma5_irq_configured || r[MA5R_PIN] >= 48 ||
        !s->ma5_byte_ns || (!s->ma5_clki_hz && !s->ma5_device.clki_hz) ||
        !s->rex_irq_enabled || !s->rex_irq_c80 || s->rex_irq_read_consume ||
        s->rex_irq_status_address != 0x03000c80 ||
        s->rex_irq_enable_address != 0x03000c94 ||
        (!msm5xxx_poc_chip_irq_active() &&
         (s->rex_irq_handler_address != (r[MA5R_SOC_DISPATCH] & ~1u) ||
          s->rex_irq_handler_slot != r[MA5R_EXCEPTION_SLOT])) ||
        (!r[MA5R_INSTALLED] &&
         (r[MA5R_DEFERRED] || r[MA5R_SELECT] || r[MA5R_OVERRIDE]))) {
        return 1;
    }
    for (unsigned i = 0; i < G_N_ELEMENTS(fields); i++) {
        if (fields[i] == MA5R_INSTALLED && !r[MA5R_INSTALLED]) {
            continue;
        }
        if (!msm5xxx_poc_ma5_irq_ram(s, r[fields[i]], sizes[i], alignments[i])) {
            return 2;
        }
    }
    if (r[MA5R_DEFERRED] &&
        (!msm5xxx_poc_ma5_irq_ram(s, r[MA5R_SELECT], 1, 1) ||
         !msm5xxx_poc_ma5_irq_ram(s, r[MA5R_OVERRIDE], 1, 1))) {
        return 2;
    }
    for (unsigned i = 0; i < 5; i++) {
        if (msm5xxx_poc_guest_u32(r[MA5R_DESCRIPTOR] + 4 * i) != r[MA5R_STATUS + i]) {
            return 3;
        }
    }
    for (unsigned b = 0; b < 3; b++) {
        const uint32_t row[] = {0x03000c88 + b * 4, 0x03000ca4 + b * 4,
                               0x03000cb0 + b * 4, 0x0300074c + b * 4};
        for (unsigned i = 0; i < 4; i++) {
            if (msm5xxx_poc_guest_u32(r[MA5R_TABLE] + b * 24 + i * 4) != row[i]) {
                return 3;
            }
        }
    }
    if (msm5xxx_poc_guest_u32(r[MA5R_DESCRIPTOR] + 20) != r[MA5R_GPIO_DISPATCH] ||
        msm5xxx_poc_guest_u32(r[MA5R_EXCEPTION_SLOT]) != r[MA5R_SOC_DISPATCH]) {
        return 4;
    }
    /* Direct callback registration need not own a separate installed byte. */
    if (r[MA5R_INSTALLED] &&
        msm5xxx_poc_ma5_irq_guest(s, r[MA5R_INSTALLED], 1) != 1) {
        return 5;
    }
    context = msm5xxx_poc_guest_u32(r[MA5R_CONTEXT]);
    if (!msm5xxx_poc_ma5_irq_ram(s, context, 0x483, 4)) {
        return 5;
    }
    expected = r[MA5R_DIRECT];
    if (r[MA5R_DEFERRED] &&
        msm5xxx_poc_ma5_irq_guest(s, r[MA5R_SELECT], 1) &&
        !msm5xxx_poc_ma5_irq_guest(s, r[MA5R_OVERRIDE], 1)) {
        expected = r[MA5R_DEFERRED];
    }
    if (msm5xxx_poc_guest_u32(r[MA5R_CALLBACKS] + r[MA5R_PIN] * 4) != expected) {
        return 6;
    }
    msm = memory_region_get_ram_ptr(&s->msm);
    cached = msm5xxx_poc_ma5_irq_guest(s, r[MA5R_TABLE] + bank * 24 + 16, 2);
    hardware = msm5xxx_poc_backing_read(s->rex_irq_backing, 0x24 + bank * 4, 2);
    if ((cached ^ hardware) & pin) {
        return 7;
    }
    if ((msm5xxx_poc_ma5_irq_guest(s, r[MA5R_TABLE] + bank * 24 + 18, 2) |
         msm5xxx_poc_backing_read(s->rex_irq_backing, 0x30 + bank * 4, 2) |
         msm5xxx_poc_ma5_irq_guest(s, r[MA5R_TABLE] + bank * 24 + 20, 2) |
         msm5xxx_poc_backing_read(msm, 0x74c + bank * 4, 2)) & pin) {
        return 8;
    }
    parent = msm5xxx_poc_ma5_irq_guest(s, r[MA5R_SHADOW], 2) &
             msm5xxx_poc_ma5_irq_guest(s, r[MA5R_PRIORITY], 2);
    if ((parent ^ msm5xxx_poc_backing_read(s->rex_irq_backing, 0x18, 2)) &
        r[MA5R_MASK]) {
        return 7;
    }
    return 0;
}
/* split-source-end: 36a08fa72b286866 */
/* split-source: b269ff5bbd26f8b2 */


void msm5xxx_poc_ma5_irq_update(MSM5xxxPOCMachineState *s)
{
    const uint32_t *r = s->ma5_irq_route;
    unsigned status;
    bool parent = false;

    if (!s->ma5_irq_configured) {
        return;
    }
    status = msm5xxx_poc_ma5_irq_gate(s);
    s->ma5_irq_qualified = status == 0;
    if (status != s->ma5_irq_gate_status) {
        qemu_log_mask(LOG_GUEST_ERROR, "MA5 IRQ gate=%u\n", status);
        s->ma5_irq_gate_status = status;
    }
    if (s->ma5_irq_qualified) {
        if (msm5xxx_ma5_device_irq(&s->ma5_device)) {
            s->ma5_gpio_pending[r[MA5R_PIN] >> 4] |= 1u << (r[MA5R_PIN] & 15);
        }
        for (unsigned bank = 0; bank < 3; bank++) {
            parent |= (s->ma5_gpio_pending[bank] &
                       msm5xxx_poc_backing_read(s->rex_irq_backing,
                                                0x24 + bank * 4, 2)) != 0;
        }
        if (parent) {
            s->ma5_parent_pending |= r[MA5R_MASK];
        }
    }
    parent = s->ma5_irq_qualified &&
             (s->ma5_parent_pending & r[MA5R_MASK] &
              msm5xxx_poc_backing_read(s->rex_irq_backing, 0x18, 2));
    if (parent && !s->ma5_irq_level) {
        s->ma5_irq_assertions++;
        if (s->ma5_irq_assertions <= 16) {
            qemu_log_mask(LOG_GUEST_ERROR, "MA5 IRQ parent assert=%u pin=%u fifo=%u\n",
                          s->ma5_irq_assertions, r[MA5R_PIN],
                          s->ma5_device.delayed_count);
        }
    }
    s->ma5_irq_level = parent;
    msm5xxx_poc_rex_irq_update(s);
}
/* split-source-end: b269ff5bbd26f8b2 */
/* split-source: 1f114ddca85cd694 */


/* This admitted class has two SoC banks and three separate GPIO banks. */
uint64_t msm5xxx_poc_ma5_irq_read(MSM5xxxPOCMachineState *s,
                                        hwaddr offset, unsigned size)
{
    uint64_t result = msm5xxx_poc_backing_read(s->rex_irq_backing, offset, size);

    msm5xxx_poc_ma5_irq_update(s);
    for (unsigned i = 0; i < size; i++) {
        hwaddr byte = offset + i;
        uint16_t pending = 0;
        unsigned shift = 0;
        bool status = false;

        if (byte < 2 || (byte >= 4 && byte < 6)) {
            unsigned bank = byte / 4;
            pending = s->rex_irq_pending[bank];
            if (bank == 1 && s->ma5_irq_qualified) {
                pending |= s->ma5_parent_pending;
            }
            shift = (byte % 4) * 8;
            status = true;
        } else {
            for (unsigned bank = 0; bank < 3; bank++) {
                hwaddr base = 8 + bank * 4;
                if (byte >= base && byte < base + 2) {
                    pending = s->ma5_gpio_pending[bank];
                    shift = (byte - base) * 8;
                    status = true;
                    break;
                }
            }
        }
        if (status) {
            result = (result & ~(UINT64_C(255) << (i * 8))) |
                     (uint64_t)((pending >> shift) & 255) << (i * 8);
        }
    }
    return result;
}
/* split-source-end: 1f114ddca85cd694 */
/* split-source: 90074f08b5815623 */


void msm5xxx_poc_ma5_irq_write(MSM5xxxPOCMachineState *s,
                                     hwaddr offset, uint64_t value, unsigned size)
{
    uint16_t before = s->rex_irq_pending[0];
    uint32_t gpio_before = s->ma5_gpio_acks, parent_before = s->ma5_parent_acks;

    for (unsigned i = 0; i < size; i++) {
        hwaddr byte = offset + i;
        unsigned incoming = (value >> (i * 8)) & 255;
        bool status = false;

        if (byte < 2 || (byte >= 4 && byte < 6)) {
            unsigned bank = byte / 4;
            uint16_t ack = incoming << ((byte % 4) * 8);
            s->rex_irq_pending[bank] &= ~ack;
            if (bank == 1) {
                if (s->ma5_parent_pending & ack) {
                    s->ma5_parent_acks++;
                }
                s->ma5_parent_pending &= ~ack;
            }
            status = true;
        } else {
            for (unsigned bank = 0; bank < 3; bank++) {
                hwaddr base = 8 + bank * 4;
                if (byte >= base && byte < base + 2) {
                    uint16_t ack = incoming << ((byte - base) * 8);
                    if (s->ma5_gpio_pending[bank] & ack) {
                        s->ma5_gpio_acks++;
                    }
                    s->ma5_gpio_pending[bank] &= ~ack;
                    status = true;
                    break;
                }
            }
        }
        if (!status) {
            s->rex_irq_backing[byte] = incoming;
        }
    }
    if ((before & s->rex_irq_mask) && !(s->rex_irq_pending[0] & s->rex_irq_mask)) {
        s->rex_irq_acks++;
    }
    if ((gpio_before != s->ma5_gpio_acks || parent_before != s->ma5_parent_acks) &&
        s->ma5_gpio_acks + s->ma5_parent_acks <= 32) {
        qemu_log_mask(LOG_GUEST_ERROR, "MA5 IRQ ACK gpio=%u parent=%u fifo=%u\n",
                      s->ma5_gpio_acks, s->ma5_parent_acks, s->ma5_device.delayed_count);
    }
    msm5xxx_poc_ma5_irq_update(s);
    msm5xxx_poc_rex_irq_schedule(s);
}
/* split-source-end: 90074f08b5815623 */
/* split-source: c180a5b223ebda01 */


static uint64_t msm5xxx_poc_ma5_trigger_read(void *opaque, hwaddr offset,
                                            unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (offset + size > 12) {
        return 0;
    }
    return msm5xxx_poc_backing_read(memory_region_get_ram_ptr(&s->msm),
                                    0x74c + offset, size);
}
/* split-source-end: c180a5b223ebda01 */
/* split-source: 4b7e34c524103ca1 */


static void msm5xxx_poc_ma5_trigger_write(void *opaque, hwaddr offset,
                                         uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (offset + size > 12) {
        return;
    }
    msm5xxx_poc_backing_write(memory_region_get_ram_ptr(&s->msm),
                             0x74c + offset, value, size);
    msm5xxx_poc_ma5_irq_update(s);
}
/* split-source-end: 4b7e34c524103ca1 */
/* split-source: 6ff229bbb9288db2 */


const MemoryRegionOps msm5xxx_poc_ma5_trigger_ops = {
    .read = msm5xxx_poc_ma5_trigger_read,
    .write = msm5xxx_poc_ma5_trigger_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
    .impl.min_access_size = 1,
    .impl.max_access_size = 4,
};
/* split-source-end: 6ff229bbb9288db2 */
/* split-source: 2bbed1af6ea3d9e1 */


void msm5xxx_poc_audio_backend_callback(void *opaque, int available)
{
    MSM5xxxPOCMachineState *s = opaque;

    while (available > 0) {
        unsigned remaining;
        size_t written;

        if (s->audio_backend_pcm_offset == s->audio_backend_pcm_length) {
            size_t frames = MSM5XXX_AUDIO_CHUNK_FRAMES;

            qemu_mutex_lock(&s->audio_synth_lock);
            if (s->tone_enabled) {
                MSM5xxxToneMetadata metadata;

                frames = msm5xxx_tone_read_pcm(&s->tone,
                    s->audio_backend_pcm, frames, &metadata);
            } else if (s->ma5_pcm_initialized) {
                size_t provided;
                MSM5xxxMA5PCMMetadata metadata;

                if (s->ma5_pcm_output_failed ||
                    msm5xxx_ma5_pcm_output_read(
                        &s->ma5_pcm_output, &s->audio_backend_pcm[0][0],
                        frames, &provided, &metadata) != MSM5XXX_MA5_PCM_OK) {
                    frames = 0;
                } else {
                    frames = provided;
                }
            } else {
                if (!msm5xxx_audio_synth_active(&s->audio_synth) &&
                    s->audio_synth.ring_count < frames) {
                    frames = s->audio_synth.ring_count;
                }
                if (frames != 0u) {
                    msm5xxx_audio_synth_read(
                        &s->audio_synth, s->audio_backend_pcm, frames,
                        NULL, NULL, NULL);
                }
            }
            /* Consume the fallback queue as usual so its renderer stays current. */
            if (msm5xxx_ma_hw_ready(s->ma_hw) &&
                (s->ma_hw_output_started ||
                 msm5xxx_ma_hw_available(s->ma_hw) >= MSM5XXX_AUDIO_TARGET_FRAMES)) {
                size_t provided = msm5xxx_ma_hw_read(s->ma_hw,
                    &s->audio_backend_pcm[0][0], MSM5XXX_AUDIO_CHUNK_FRAMES, NULL);
                if (provided == MSM5XXX_AUDIO_CHUNK_FRAMES) {
                    frames = provided;
                    s->ma_hw_output_started = true;
                }
                /* On underrun read() leaves the native chunk intact. */
            }
            qemu_mutex_unlock(&s->audio_synth_lock);
            memset(&s->audio_backend_pcm[frames], 0,
                   (MSM5XXX_AUDIO_CHUNK_FRAMES - frames) *
                   sizeof(s->audio_backend_pcm[0]));
            s->audio_backend_pcm_offset = 0u;
            s->audio_backend_pcm_length = sizeof(s->audio_backend_pcm);
        }
        remaining = s->audio_backend_pcm_length -
                    s->audio_backend_pcm_offset;
        remaining = MIN(remaining, (unsigned)available);
        written = AUD_write(s->audio_voice,
                            (uint8_t *)s->audio_backend_pcm +
                            s->audio_backend_pcm_offset,
                            remaining);
        if (written == 0u) {
            break;
        }
        s->audio_backend_pcm_offset += written;
        available -= written;
    }
}
/* split-source-end: 2bbed1af6ea3d9e1 */
/* split-source: 96dd3f68c7c5521f */


static void msm5xxx_poc_audio_pcm_prepare(MSM5xxxPOCMachineState *s)
{
    int16_t pcm[MSM5XXX_AUDIO_CHUNK_FRAMES][2];
    uint64_t epoch;
    uint64_t sequence;
    uint64_t start_frame;
    size_t frame;
    MSM5xxxMA5PCMMetadata metadata;
    bool hardware = msm5xxx_ma_hw_ready(s->ma_hw) &&
        (s->ma_hw_output_started ||
         msm5xxx_ma_hw_available(s->ma_hw) >= MSM5XXX_AUDIO_TARGET_FRAMES);

    if (s->audio_pcm_length || !s->audio_stream_chardev ||
        (!hardware && (s->audio_stream_rejected || !s->audio_output_started))) {
        return;
    }
    qemu_mutex_lock(&s->audio_synth_lock);
    if (hardware) {
        int16_t discarded[MSM5XXX_AUDIO_CHUNK_FRAMES][2];
        size_t available = msm5xxx_ma_hw_available(s->ma_hw);
        if (available < MSM5XXX_AUDIO_CHUNK_FRAMES ||
            msm5xxx_ma_hw_read(s->ma_hw, &pcm[0][0],
                MSM5XXX_AUDIO_CHUNK_FRAMES, &start_frame) !=
                MSM5XXX_AUDIO_CHUNK_FRAMES) {
            qemu_mutex_unlock(&s->audio_synth_lock);
            return;
        }
        /* Draining never advances the authoritative chip model or its IRQs. */
        if (s->ma5_pcm_initialized && !s->ma5_pcm_output_failed) {
            size_t provided;
            msm5xxx_ma5_pcm_output_read(&s->ma5_pcm_output,
                &discarded[0][0], MIN(MSM5XXX_AUDIO_CHUNK_FRAMES,
                s->ma5_pcm_output.queue.count), &provided, &metadata);
        } else if (!s->ma5_pcm_initialized) {
            msm5xxx_audio_synth_read(&s->audio_synth, discarded,
                MIN(MSM5XXX_AUDIO_CHUNK_FRAMES, s->audio_synth.ring_count),
                NULL, NULL, NULL);
        }
        s->ma_hw_output_started = true;
        epoch = 0;
        sequence = 0;
    } else if (s->tone_enabled) {
        MSM5xxxToneMetadata metadata;
        size_t provided;

        if (s->tone.ring_count < MSM5XXX_AUDIO_CHUNK_FRAMES) {
            qemu_mutex_unlock(&s->audio_synth_lock);
            return;
        }
        provided = msm5xxx_tone_read_pcm(&s->tone, pcm,
            MSM5XXX_AUDIO_CHUNK_FRAMES, &metadata);
        if (provided != MSM5XXX_AUDIO_CHUNK_FRAMES) {
            qemu_mutex_unlock(&s->audio_synth_lock);
            return;
        }
        epoch = metadata.epoch;
        sequence = metadata.sequence;
        start_frame = metadata.start_frame;
    } else if (s->ma5_pcm_initialized) {
        size_t provided;

        if (s->ma5_pcm_output_failed ||
            s->ma5_pcm_output.queue.count < MSM5XXX_AUDIO_CHUNK_FRAMES ||
            msm5xxx_ma5_pcm_output_read(
                &s->ma5_pcm_output, &pcm[0][0],
                MSM5XXX_AUDIO_CHUNK_FRAMES, &provided, &metadata) !=
                MSM5XXX_MA5_PCM_OK || provided != MSM5XXX_AUDIO_CHUNK_FRAMES) {
            qemu_mutex_unlock(&s->audio_synth_lock);
            return;
        }
        epoch = metadata.epoch;
        sequence = metadata.sequence;
        start_frame = metadata.start_frame;
    } else {
        if (s->audio_synth.ring_count < MSM5XXX_AUDIO_CHUNK_FRAMES) {
            qemu_mutex_unlock(&s->audio_synth_lock);
            return;
        }
        msm5xxx_audio_synth_read(&s->audio_synth, pcm,
                                 MSM5XXX_AUDIO_CHUNK_FRAMES,
                                 &epoch, &sequence, &start_frame);
    }
    if (s->ma_hw) {
        /* Source changes have different time origins. Give each a fresh stream
         * epoch; the receiver must never concatenate two unrelated timelines. */
        if (hardware != s->ma_hw_stream_source ||
            (!hardware && epoch != s->ma_hw_source_epoch) ||
            !s->ma_hw_sequence) {
            s->ma_hw_epoch = MAX(s->audio_stream_reset_epoch,
                                 MAX(s->ma_hw_epoch + 1, epoch + 1));
            s->ma_hw_sequence = 0;
            s->ma_hw_frame = 0;
            s->ma_hw_stream_source = hardware;
            s->ma_hw_source_epoch = epoch;
        }
        epoch = s->ma_hw_epoch;
        sequence = ++s->ma_hw_sequence;
        start_frame = s->ma_hw_frame;
        s->ma_hw_frame += MSM5XXX_AUDIO_CHUNK_FRAMES;
    }
    qemu_mutex_unlock(&s->audio_synth_lock);

    memcpy(s->audio_pcm_packet, "M5P2", 4u);
    msm5xxx_poc_backing_write(s->audio_pcm_packet, 4u, 2u, 4u);
    msm5xxx_poc_backing_write(s->audio_pcm_packet, 8u, epoch, 8u);
    msm5xxx_poc_backing_write(s->audio_pcm_packet, 16u, sequence, 8u);
    msm5xxx_poc_backing_write(s->audio_pcm_packet, 24u, start_frame, 8u);
    for (frame = 0u; frame < MSM5XXX_AUDIO_CHUNK_FRAMES; frame++) {
        msm5xxx_poc_backing_write(s->audio_pcm_packet,
                                  MSM5XXX_POC_AUDIO_PACKET_HEADER + frame * 4u,
                                  (uint16_t)pcm[frame][0], 2u);
        msm5xxx_poc_backing_write(s->audio_pcm_packet,
                                  MSM5XXX_POC_AUDIO_PACKET_HEADER +
                                  frame * 4u + 2u,
                                  (uint16_t)pcm[frame][1], 2u);
    }
    s->audio_pcm_length = sizeof(s->audio_pcm_packet);
    s->audio_pcm_offset = 0u;
}
/* split-source-end: 96dd3f68c7c5521f */
/* split-source: 6cde2563eae40d0a */


/* The core lock serializes timer and writable retries of the same packet. */
void msm5xxx_poc_audio_pcm_cancel_watch(MSM5xxxPOCMachineState *s)
{
    if (s->audio_pcm_watch) {
        g_source_remove(s->audio_pcm_watch);
        s->audio_pcm_watch = 0;
    }
}
/* split-source-end: 6cde2563eae40d0a */
/* split-source: db7eab832c864dd1 */


static void msm5xxx_poc_audio_pcm_reject(MSM5xxxPOCMachineState *s)
{
    if (s->verification_lossless && s->audio_stream_chardev) {
        error_report("verification audio stream rejected");
        exit(EXIT_FAILURE);
    }
    s->audio_pcm_length = 0u;
    s->audio_pcm_offset = 0u;
    msm5xxx_poc_audio_pcm_cancel_watch(s);
    s->audio_stream_rejected = true;
    s->audio_stream_status_pending = MSM5XXX_POC_AUDIO_STATUS_REJECTED;
    s->audio_output_started = false;
    qemu_mutex_lock(&s->audio_synth_lock);
    msm5xxx_audio_synth_resync(&s->audio_synth);
    qemu_mutex_unlock(&s->audio_synth_lock);
}
/* split-source-end: db7eab832c864dd1 */
/* split-source: 381153dbbdbd4a28 */


static int msm5xxx_poc_audio_pcm_flush(MSM5xxxPOCMachineState *s)
{
    int written;

    while (true) {
        msm5xxx_poc_audio_pcm_prepare(s);
        if (!s->audio_pcm_length) {
            msm5xxx_poc_audio_pcm_cancel_watch(s);
            return 1;
        }
        while (s->audio_pcm_offset < s->audio_pcm_length) {
            written = (s->verification_lossless ? qemu_chr_fe_write_all : qemu_chr_fe_write)(
                &s->audio_stream_chr,
                s->audio_pcm_packet + s->audio_pcm_offset,
                s->audio_pcm_length - s->audio_pcm_offset);
            if (written > 0) {
                s->audio_pcm_offset += written;
                continue;
            }
            if (s->verification_lossless) {
                error_report("verification audio stream failed");
                exit(EXIT_FAILURE);
            }
            if (written < 0 && errno == EAGAIN) {
                if (!s->audio_pcm_watch) {
                    s->audio_pcm_watch = qemu_chr_fe_add_watch(
                        &s->audio_stream_chr,
                        G_IO_OUT | G_IO_HUP | G_IO_ERR | G_IO_NVAL,
                        msm5xxx_poc_audio_pcm_writable, s);
                }
                /* A backend without watches retains the timer retry. */
                return 0;
            }
            msm5xxx_poc_audio_pcm_cancel_watch(s);
            msm5xxx_ma_hw_disable(s->ma_hw, "MA audio output stream failed");
            return -1;
        }
        s->audio_pcm_length = 0u;
        s->audio_pcm_offset = 0u;
    }
}

void msm5xxx_poc_audio_verification_flush(MSM5xxxPOCMachineState *s)
{
    if (!s->verification_lossless || !s->audio_stream_chardev ||
        !s->audio_core_lock_initialized || !s->audio_synth_lock_initialized) {
        return;
    }
    qemu_mutex_lock(&s->audio_core_lock);
    if (msm5xxx_poc_audio_pcm_flush(s) < 0) {
        error_report("verification audio flush failed");
        exit(EXIT_FAILURE);
    }
    qemu_mutex_unlock(&s->audio_core_lock);
}
/* split-source-end: 381153dbbdbd4a28 */
/* split-source: e7c3bc88b0941e3a */


static gboolean msm5xxx_poc_audio_pcm_writable(void *unused,
                                               GIOCondition condition,
                                               void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;

    qemu_mutex_lock(&s->audio_core_lock);
    s->audio_pcm_watch = 0;
    if (condition & (G_IO_HUP | G_IO_ERR | G_IO_NVAL)) {
        s->audio_pcm_failed = true;
        msm5xxx_ma_hw_disable(s->ma_hw, "MA audio output stream closed");
    } else if (!s->audio_stream_rejected && !s->audio_pcm_failed &&
               s->audio_pcm_length &&
               msm5xxx_poc_audio_pcm_flush(s) < 0) {
        s->audio_pcm_failed = true;
    }
    qemu_mutex_unlock(&s->audio_core_lock);
    return G_SOURCE_REMOVE;
}
/* split-source-end: e7c3bc88b0941e3a */
/* split-source: 4cd8bfca126e03a6 */


static void msm5xxx_poc_ma_hw_emit(void *opaque, uint64_t ns,
    unsigned offset, unsigned size, unsigned value, bool write)
{
    MSM5xxxPOCMachineState *s = opaque;
    msm5xxx_ma_hw_bus(s->ma_hw, ns, offset, size, value, write);
}
/* split-source-end: 4cd8bfca126e03a6 */
/* split-source: 97a0e7278770665e */


/* A starved legacy FIFO can decode an old cursor after audio has been emitted.
 * Only the optional audio copy is clamped; source state and IRQs are untouched. */
static uint64_t msm5xxx_poc_ma_hw_time(MSM5xxxPOCMachineState *s, uint64_t ns)
{
    uint64_t floor = MAX(s->ma_hw_horizon_ns, s->ma_hw_translate.last_ns);
    if (ns < floor) {
        s->ma_hw_retimed++;
        s->ma_hw_max_late_ns = MAX(s->ma_hw_max_late_ns, floor - ns);
        ns = floor;
    }
    return ns;
}
/* split-source-end: 97a0e7278770665e */
/* split-source: dbe29c171701f22d */


static void msm5xxx_poc_ma_hw_translation_result(MSM5xxxPOCMachineState *s,
                                                bool ok)
{
    if (!ok) {
        s->ma_hw_translate.failed = true;
        msm5xxx_ma_hw_disable(s->ma_hw, "MA translated audio command rejected");
    }
}
/* split-source-end: dbe29c171701f22d */
/* split-source: 1517778615ee4d50 */


void msm5xxx_poc_ma_hw_translation_log(MSM5xxxPOCMachineState *s)
{
    const MSM5xxxMAHwTranslate *t = &s->ma_hw_translate;
    uint64_t count = t->note_on + t->note_off + t->unsupported +
                     t->approximations + s->ma_hw_retimed + t->invalid;
    if (count != s->ma_hw_counters_logged) {
        qemu_log_mask(LOG_UNIMP,
            "MA%u->MA5 notes=%" PRIu64 " off=%" PRIu64
            " voices=%" PRIu64 " unsupported=%" PRIu64
            " approximations=%" PRIu64 " invalid=%" PRIu64
            " retimed=%" PRIu64 " max_late_ns=%" PRIu64 "\n",
            s->audio_ma3 ? 3u : 2u, t->note_on, t->note_off,
            t->voice_uploads, t->unsupported, t->approximations, t->invalid,
            s->ma_hw_retimed, s->ma_hw_max_late_ns);
        s->ma_hw_counters_logged = count;
    }
}
/* split-source-end: 1517778615ee4d50 */
/* split-source: b3f551dc762dafc6 */


/* Publish only guest time already reached. The I/O thread cannot render beyond
 * this horizon, so later guest writes never get placed into emitted audio. */
static void msm5xxx_poc_ma_hw_tick(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    uint64_t horizon = now, deadline;
    char message[128];

    if (s->audio_ma2 || s->audio_ma3) {
        QEMUTimer *timer = s->audio_ma3 ? s->ma3_audio_timer : s->ma2_audio_timer;
        /* A same-time source timer may not have run yet. Do not advance the
         * guest model from this optional sink's timer. */
        if (timer && timer_pending(timer)) {
            horizon = MIN(horizon, timer_expire_time_ns(timer));
        }
        if ((s->audio_ma3 && msm5xxx_ma3_next_deadline(&s->ma3_audio, &deadline)) ||
            (s->audio_ma2 && msm5xxx_ma2_scheduler_next_deadline(&s->ma2_audio, &deadline))) {
            horizon = MIN(horizon, deadline);
        }
        horizon = MAX(horizon, MAX(s->ma_hw_horizon_ns, s->ma_hw_translate.last_ns));
        msm5xxx_poc_ma_hw_translation_log(s);
    }
    s->ma_hw_horizon_ns = horizon;
    msm5xxx_ma_hw_advance(s->ma_hw, horizon);
    msm5xxx_ma_hw_error(s->ma_hw, message, sizeof(message));
    if (*message) {
        if (!s->ma_hw_reported) {
            warn_report("MA hardware audio: %s", message);
            s->ma_hw_reported = true;
        }
        return;
    }
    if (msm5xxx_ma_hw_ready(s->ma_hw)) {
        if (s->audio_voice &&
            msm5xxx_ma_hw_available(s->ma_hw) >= MSM5XXX_AUDIO_TARGET_FRAMES) {
            AUD_set_active_out(s->audio_voice, true);
        }
        if (s->audio_stream_chardev && !s->audio_pcm_failed) {
            qemu_mutex_lock(&s->audio_core_lock);
            if (msm5xxx_poc_audio_pcm_flush(s) < 0) {
                s->audio_pcm_failed = true;
                msm5xxx_ma_hw_disable(s->ma_hw, "MA audio output stream failed");
            }
            qemu_mutex_unlock(&s->audio_core_lock);
        }
    }
    timer_mod_ns(s->ma_hw_timer, now + 10000000u);
}
/* split-source-end: b3f551dc762dafc6 */
/* split-source: d2fd54330b39fcb7 */


static void msm5xxx_poc_ma_hw_reset(MSM5xxxPOCMachineState *s)
{
    const char *dll = s->audio_ma5 ? s->ma5_hw_dll :
                      s->audio_ma3 ? s->ma3_hw_dll : s->ma2_hw_dll;
    uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    const char *wine = "";

    if (s->ma_hw_timer) {
        timer_del(s->ma_hw_timer);
    }
    if (s->audio_synth_lock_initialized) {
        qemu_mutex_lock(&s->audio_synth_lock);
    }
    msm5xxx_ma_hw_free(s->ma_hw);
    s->ma_hw = NULL;
    s->ma_hw_sequence = 0;
    s->ma_hw_output_started = false;
    s->ma_hw_horizon_ns = now;
    s->ma_hw_retimed = s->ma_hw_max_late_ns = s->ma_hw_counters_logged = 0;
    msm5xxx_ma_hw_translate_init(&s->ma_hw_translate, msm5xxx_poc_ma_hw_emit, s);
    msm5xxx_ma2_hw_init(&s->ma2_hw_translate, &s->ma_hw_translate);
    msm5xxx_ma3_hw_translate_init(&s->ma3_hw_translate, &s->ma_hw_translate);
    if (s->audio_synth_lock_initialized) {
        qemu_mutex_unlock(&s->audio_synth_lock);
    }
    bool native_ma7 = s->ma7_hw_so && *s->ma7_hw_so;
    if (!native_ma7 && (!dll || !*dll)) {
        return;
    }
    if (!s->audio_enabled || !s->audio_pcm_enabled || s->tone_enabled ||
        !s->audio_synth_lock_initialized ||
        (s->audio_ma5 && !s->ma5_pcm_initialized) ||
        (!native_ma7 && (!s->ma_hw_helper || !*s->ma_hw_helper))) {
        warn_report("MA hardware audio needs an active PCM fallback and backend; using built-in audio");
        return;
    }
#ifndef _WIN32
    wine = s->ma_hw_wine && *s->ma_hw_wine ? s->ma_hw_wine : "wine";
#endif
    s->ma_hw_reported = false;
    qemu_mutex_lock(&s->audio_synth_lock);
    s->ma_hw = native_ma7 ?
        msm5xxx_ma_hw_new_ma7(s->ma7_hw_so, s->ma7_hw_fallback_so,
                                s->ma7_ma5_rom, MSM5XXX_AUDIO_SAMPLE_RATE, now) :
        msm5xxx_ma_hw_new(s->ma_hw_helper, dll, wine, MSM5XXX_AUDIO_SAMPLE_RATE, 5, now);
    qemu_mutex_unlock(&s->audio_synth_lock);
    if (!s->ma_hw) {
        warn_report("MA hardware audio backend unavailable; using built-in audio");
        return;
    }
    if (s->audio_ma2 || s->audio_ma3) {
        msm5xxx_poc_ma_hw_translation_result(s,
            msm5xxx_ma_hw_translate_start(&s->ma_hw_translate, now));
    }
    if (!s->ma_hw_timer) {
        s->ma_hw_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL,
                                      msm5xxx_poc_ma_hw_tick, s);
    }
    timer_mod_ns(s->ma_hw_timer, now + 10000000u);
}
/* split-source-end: d2fd54330b39fcb7 */
/* split-source: 7609c9b95a816a0f */


static bool msm5xxx_poc_ma2_timbre(const MSM5xxxPOCMachineState *s,
                                   const MSM5xxxMA2FMChannel *channel,
                                   MSM5xxxAudioEvent *event)
{
    static const uint8_t descriptor[] = {
        16u, 0u, 0u, 1u, 1u, 5u,
        3u, 0u, 0u, 1u, 3u, 5u, 5u, 0u, 24u, 2u, 2u, 0u,
        2u, 0u, 7u, 0u, 0u, 0u,
        3u, 0u, 0u, 0u, 3u, 4u, 15u, 0u, 0u, 1u, 2u, 0u,
        2u, 0u, 1u, 0u, 0u, 0u,
        2u, 0u, 0u, 1u, 2u, 5u, 10u, 0u, 36u, 0u, 2u, 0u,
        2u, 0u, 13u, 0u, 0u, 0u,
        3u, 0u, 0u, 0u, 3u, 5u, 15u, 0u, 5u, 0u, 2u, 0u,
        2u, 0u, 1u, 0u, 0u, 0u,
    };
    static const uint8_t sine2_descriptor[] = {
        16u, 0u, 0u, 1u, 1u, 0u,
        0u, 0u, 0u, 0u, 10u, 1u, 6u, 6u, 25u, 2u, 2u, 0u, 2u, 0u, 1u, 0u, 0u, 6u,
        0u, 0u, 0u, 0u, 10u, 15u, 7u, 0u, 0u, 0u, 2u, 0u, 2u, 0u, 1u, 0u, 0u, 0u,
    };
    static const uint8_t multiplier[] = {7u, 1u, 12u, 1u};
    static const uint8_t level[] = {24u, 0u, 36u, 5u};
    const MSM5xxxMA2FMVoice *voice;
    size_t index;
    bool generic = false;

    if (!channel->key_on ||
        channel->active_voice_slot >= MSM5XXX_MA2_FM_VOICE_COUNT) {
        return false;
    }
    voice = &s->ma2_audio.fm_voice[channel->active_voice_slot];
    if (!voice->valid) {
        return false;
    }
    if (voice->legacy && voice->operator_count == 2u) {
        generic = true;
        event->timbre_algorithm = 0u;
        event->timbre_operator_count = 2u;
        event->timbre_operator_feedback_valid = true;
        event->timbre_decay_threshold_valid = voice->operator_count == 2u;
        for (index = 0u; index < 2u; index++) {
            const uint8_t *d = voice->decoded + 6u + 18u * index;
            /* shortcut: zero multiplier uses unity; upgrade when half-rate phase is supported. */
            event->timbre_multiplier[index] = d[0] ? d[0] : 1u;
            event->timbre_level[index] = d[8];
            event->timbre_waveform[index] = d[15];
            event->timbre_operator_feedback[index] = index ? 0u : d[17];
        }
    } else if (voice->operator_count == 4u &&
        memcmp(voice->decoded, descriptor, sizeof(descriptor)) == 0) {
        event->timbre_algorithm = 5u;
        event->timbre_operator_count = 4u;
        event->timbre_feedback = 0u;
        memcpy(event->timbre_multiplier, multiplier, sizeof(multiplier));
        memcpy(event->timbre_level, level, sizeof(level));
    } else if (voice->operator_count == 2u &&
               memcmp(voice->decoded, sine2_descriptor,
                      sizeof(sine2_descriptor)) == 0) {
        /* Provisional normal-mode sine series; envelope rates are approximate. */
        event->timbre_algorithm = 0u;
        event->timbre_operator_count = 2u;
        event->timbre_feedback = 6u;
        event->timbre_decay_threshold_valid = true;
        for (index = 0u; index < 2u; index++) {
            event->timbre_multiplier[index] = 1u;
            event->timbre_level[index] = voice->decoded[14u + index * 18u];
        }
    } else if ((voice->operator_count == 2u && voice->decoded[5] < 2u) ||
               (voice->operator_count == 4u && voice->decoded[5] >= 2u &&
                voice->decoded[5] < 8u)) {
        generic = true;
        event->timbre_algorithm = voice->decoded[5];
        event->timbre_operator_count = voice->operator_count;
        event->timbre_operator_feedback_valid = true;
        event->timbre_decay_threshold_valid = voice->operator_count == 2u;
        for (index = 0; index < voice->operator_count; index++) {
            const uint8_t *d = voice->decoded + 6u + 18u * index;
            /* shortcut: zero multiplier uses unity; upgrade when half-rate phase is supported. */
            event->timbre_multiplier[index] = d[14] ? d[14] : 1u;
            event->timbre_level[index] = d[8];
            event->timbre_waveform[index] = d[15];
            event->timbre_operator_feedback[index] =
                (index == 0u || (index == 2u && event->timbre_algorithm == 5u)) ?
                d[17] : 0u;
        }
    } else {
        return false;
    }

    /* shortcut: general envelopes are approximate; upgrade with calibrated vectors. */
    event->timbre_valid = true;
    for (index = 0u; index < event->timbre_operator_count; index++) {
        event->timbre_attack_step[index] = UINT32_C(0x0094f20a);
        if (generic) {
            unsigned rate = voice->decoded[12u + index * 18u];
            /* shortcut: nominal envelope rates; upgrade with calibrated clock vectors. */
            event->timbre_attack_step[index] = rate ? (uint32_t)(
                ldexp(2147483648.0 / (4.0 * MSM5XXX_AUDIO_SAMPLE_RATE), rate - 1u)) : 0u;
        }
        event->timbre_decay_factor[index] = UINT32_C(0x40000000);
        event->timbre_sustain_factor[index] = UINT32_C(0x40000000);
        event->timbre_release_factor[index] = UINT32_C(0x3eb1aa70);
        if (event->timbre_decay_threshold_valid) {
            uint8_t rate = voice->decoded[11u + index * 18u];
            uint8_t release_rate = voice->decoded[10u + index * 18u];
            uint8_t level_code = voice->decoded[13u + index * 18u];
            double attenuation = level_code == 15u ? 93.0 : 3.0 * level_code;
            /* Provisional four-second slowest decay, doubling per raw rate.
             * Keyboard-rate correction is pending; this is not a chip clock. */
            double decay_rate = rate == 0u ? 0.0 : ldexp(0.25, rate - 1u);

            event->timbre_decay_factor[index] = (uint32_t)(
                exp(-decay_rate / MSM5XXX_AUDIO_SAMPLE_RATE) *
                1073741824.0 + 0.5);
            /* Exact admitted RR is nonzero. RR-only release is provisional;
             * channel mode/key correction and physical timing remain unverified. */
            event->timbre_release_factor[index] = (uint32_t)(
                exp(-ldexp(0.25, release_rate - 1u) /
                    MSM5XXX_AUDIO_SAMPLE_RATE) * 1073741824.0 + 0.5);
            event->timbre_decay_threshold[index] = (uint32_t)(
                pow(10.0, -attenuation / 20.0) * 2147483648.0 + 0.5);
        }
    }
    return true;
}
/* split-source-end: 7609c9b95a816a0f */
/* split-source: 3939707b7e5649ac */


static void msm5xxx_poc_ma2_pcm_mix(void *opaque, uint64_t frame, int16_t sample)
{
    MSM5xxxPOCMachineState *s = opaque;
    MSM5xxxAudioSynth *synth = &s->audio_synth;
    if (frame < s->ma2_mix_origin) return;
    frame -= s->ma2_mix_origin;
    if (frame < synth->ring_start_frame ||
        frame - synth->ring_start_frame >= synth->ring_count) return;
    size_t pos = (synth->ring_read + frame - synth->ring_start_frame) %
                 MSM5XXX_AUDIO_MAX_FRAMES;
    /* shortcut: linear volume curve; upgrade with calibrated gain measurements. */
    int32_t scaled = (int32_t)sample * (int)(s->ma2_audio.register_shadow[1][0x20] & 31u) *
                     (int)(s->ma2_audio.register_shadow[1][0x21] & 31u) / (31 * 31 * 2);
    for (unsigned ch = 0; ch < 2; ch++) {
        int32_t value = synth->ring[pos][ch] + scaled;
        synth->ring[pos][ch] = MAX(INT16_MIN, MIN(INT16_MAX, value));
    }
}
/* split-source-end: 3939707b7e5649ac */
/* split-source: 3968eab22202d888 */


static bool msm5xxx_poc_ma2_pcm_advance(MSM5xxxPOCMachineState *s, uint64_t now)
{
    MSM5xxxAudioSynth *synth = &s->audio_synth;
    if (s->audio_pcm_enabled) {
        synth->external_active = s->ma2_pcm.active;
        if (!msm5xxx_audio_synth_advance(synth, now)) return false;
        uint64_t absolute = (uint64_t)(((__uint128_t)now * MSM5XXX_AUDIO_SAMPLE_RATE) /
                                      UINT64_C(1000000000));
        s->ma2_mix_origin = absolute >= synth->generated_frame ?
                            absolute - synth->generated_frame : 0;
    }
    return msm5xxx_ma2_pcm_advance(&s->ma2_pcm, &s->ma2_audio, now,
        s->audio_pcm_enabled ? msm5xxx_poc_ma2_pcm_mix : NULL, s);
}
/* split-source-end: 3968eab22202d888 */
/* split-source: 3702d4dfdc59c451 */


static bool msm5xxx_poc_ma2_synth_output(MSM5xxxPOCMachineState *s,
                                         const MSM5xxxMA2Output *output)
{
    const MSM5xxxMA2FMChannel *channel;
    MSM5xxxAudioEvent event;
    uint64_t timestamp_ns = output->timestamp_ns;
    bool accepted;

    if (s->audio_pcm_enabled) {
        timestamp_ns = msm5xxx_audio_synth_clamp_event_timestamp(
            &s->audio_synth, timestamp_ns);
    }
    if (!msm5xxx_poc_ma2_pcm_advance(s, timestamp_ns)) return false;
    /* Snapshot a new ADPCM gate only after the previous gate consumed its
     * samples through this event. Translation never consumes the source FIFO. */
    if (s->ma_hw && !s->ma_hw_translate.failed) {
        MSM5xxxMA2Output translated = *output;
        translated.timestamp_ns = msm5xxx_poc_ma_hw_time(s, output->timestamp_ns);
        msm5xxx_poc_ma_hw_translation_result(s,
            msm5xxx_ma2_hw_output(&s->ma2_hw_translate, &s->ma2_audio, &translated));
    }
    if (output->stream == MSM5XXX_MA2_FIFO_ADPCM_SEQUENCE) {
        if (output->kind == MSM5XXX_MA2_OUTPUT_EVENT &&
            output->event.kind == MSM5XXX_MA2_COMPACT_WAVE) {
            msm5xxx_ma2_pcm_start(&s->ma2_pcm, timestamp_ns);
        } else if (output->kind == MSM5XXX_MA2_OUTPUT_GATE_OFF) {
            s->ma2_pcm.active = false;
        }
        return true;
    }
    if (!s->audio_pcm_enabled || output->channel >= MSM5XXX_MA2_FM_CHANNEL_COUNT) {
        return true;
    }
    channel = &s->ma2_audio.fm_channel[output->channel];
    memset(&event, 0, sizeof(event));
    event.voice_id = output->voice_id;
    event.channel = output->channel;
    event.note = output->note;
    event.velocity = 127u;
    event.volume = channel->volume;
    event.pan = channel->pan;
    event.expression = channel->expression;
    event.pitch_bend = channel->pitch_bend;
    if (output->kind == MSM5XXX_MA2_OUTPUT_GATE_OFF) {
        event.kind = MSM5XXX_AUDIO_EVENT_NOTE_OFF;
    } else if (output->kind == MSM5XXX_MA2_OUTPUT_EVENT &&
               output->event.kind == MSM5XXX_MA2_COMPACT_NOTE) {
        event.kind = MSM5XXX_AUDIO_EVENT_NOTE_ON;
        (void)msm5xxx_poc_ma2_timbre(s, channel, &event);
    } else if (output->kind == MSM5XXX_MA2_OUTPUT_EVENT &&
               output->event.kind == MSM5XXX_MA2_COMPACT_CONTROL) {
        event.kind = MSM5XXX_AUDIO_EVENT_CONTROL;
    } else {
        return true;
    }
    timestamp_ns = msm5xxx_audio_synth_clamp_event_timestamp(
        &s->audio_synth, timestamp_ns);
    accepted = msm5xxx_audio_synth_event(&s->audio_synth, timestamp_ns, &event);
    if (accepted && event.kind == MSM5XXX_AUDIO_EVENT_NOTE_ON &&
        event.timbre_valid) {
        qemu_log_mask(LOG_UNIMP,
            "msm5xxx-ma2 provisional-timbre algorithm=%u operators=%u "
            "feedback=%u channel=%u voice=%u note=%u time_ns=%" PRIu64 "\n",
            event.timbre_algorithm, event.timbre_operator_count,
            event.timbre_feedback, event.channel, event.voice_id, event.note,
            timestamp_ns);
    }
    return accepted;
}
/* split-source-end: 3702d4dfdc59c451 */
/* split-source: dd515b43213e3688 */


static bool msm5xxx_poc_ma2_synth_stop(MSM5xxxPOCMachineState *s)
{
    MSM5xxxAudioEvent event = {
        .kind = MSM5XXX_AUDIO_EVENT_ALL_OFF,
    };
    uint64_t timestamp_ns = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);

    qemu_mutex_lock(&s->audio_synth_lock);
    if (s->audio_synth.clock_initialized &&
        timestamp_ns < s->audio_synth.clock_ns) {
        timestamp_ns = s->audio_synth.clock_ns;
    }
    if (!msm5xxx_audio_synth_event(&s->audio_synth, timestamp_ns, &event)) {
        qemu_mutex_unlock(&s->audio_synth_lock);
        return false;
    }
    qemu_mutex_unlock(&s->audio_synth_lock);
    return true;
}
/* split-source-end: dd515b43213e3688 */
/* split-source: c5607f4b621b7f7f */


static bool msm5xxx_poc_ma2_direct_update(MSM5xxxPOCMachineState *s,
                                           uint8_t index, bool prior_key)
{
    unsigned number = index & 15u;
    const MSM5xxxMA2FMChannel *ch = &s->ma2_audio.fm_channel[number];
    MSM5xxxAudioEvent event = {
        .voice_id = MSM5XXX_MA2_FM_GATE_COUNT + 1u + number,
        .channel = number, .note = 0, .velocity = 127,
        .volume = ch->volume, .pan = ch->pan,
        .expression = ch->expression, .pitch_bend = ch->pitch_bend,
    };
    /* shortcut: fixed nominal clock; upgrade when CLKI adjustment is modeled. */
    uint64_t phase = (uint64_t)ch->direct_fnum << ch->direct_block;
    phase = phase * UINT64_C(196608000) / MSM5XXX_AUDIO_SAMPLE_RATE;
    event.direct_phase_step = MIN(phase, UINT32_MAX);
    if (!event.direct_phase_step) event.direct_phase_step = 1u;
    if (index >= 0xe0u) event.direct_phase_step = 0u;
    if (index >= 0xc0u && index < 0xd0u && prior_key != ch->key_on) {
        event.kind = ch->key_on ? MSM5XXX_AUDIO_EVENT_NOTE_ON : MSM5XXX_AUDIO_EVENT_NOTE_OFF;
        if (ch->key_on) (void)msm5xxx_poc_ma2_timbre(s, ch, &event);
    } else {
        event.kind = MSM5XXX_AUDIO_EVENT_CONTROL;
    }
    uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    if (s->ma_hw && !s->ma_hw_translate.failed) {
        msm5xxx_poc_ma_hw_translation_result(s,
            msm5xxx_ma2_hw_direct(&s->ma2_hw_translate, &s->ma2_audio,
                msm5xxx_poc_ma_hw_time(s, now), index, prior_key));
    }
    now = msm5xxx_audio_synth_clamp_event_timestamp(&s->audio_synth, now);
    return msm5xxx_audio_synth_event(&s->audio_synth, now, &event);
}
/* split-source-end: c5607f4b621b7f7f */
/* split-source: f866b29c6bdbb9e9 */


static void msm5xxx_poc_ma2_pending_clear(MSM5xxxPOCMachineState *s)
{
    memset(s->audio_command_pending_read, 0,
           sizeof(s->audio_command_pending_read));
    memset(s->audio_command_pending_write, 0,
           sizeof(s->audio_command_pending_write));
    memset(s->audio_command_pending_count, 0,
           sizeof(s->audio_command_pending_count));
}
/* split-source-end: f866b29c6bdbb9e9 */
/* split-source: 4e3c8508dd63504a */


static bool msm5xxx_poc_ma2_pending_push(MSM5xxxPOCMachineState *s,
                                         unsigned fifo, uint8_t value)
{
    uint16_t write;

    if (fifo >= MSM5XXX_MA2_FM_FIFO_COUNT ||
        s->audio_command_pending_count[fifo] >=
        MSM5XXX_POC_AUDIO_COMMAND_QUEUE_CAPACITY) {
        return false;
    }
    write = s->audio_command_pending_write[fifo];
    s->audio_command_pending[fifo][write] = value;
    s->audio_command_pending_write[fifo] =
        (write + 1u) % MSM5XXX_POC_AUDIO_COMMAND_QUEUE_CAPACITY;
    s->audio_command_pending_count[fifo]++;
    return true;
}
/* split-source-end: 4e3c8508dd63504a */
/* split-source: d8e8f07f89343159 */


static bool msm5xxx_poc_ma2_pending_refill(MSM5xxxPOCMachineState *s)
{
    uint8_t saved_index = s->ma2_audio.index;
    uint8_t saved_page = s->ma2_audio.page;
    unsigned fifo;
    bool moved = false;

    for (fifo = 0; fifo < MSM5XXX_MA2_FM_FIFO_COUNT; fifo++) {
        while (s->audio_command_pending_count[fifo] &&
               msm5xxx_ma2_fifo_occupancy(
                   &s->ma2_audio, (MSM5xxxMA2Fifo)fifo) <
               msm5xxx_ma2_fifo_capacity((MSM5xxxMA2Fifo)fifo)) {
            uint16_t read = s->audio_command_pending_read[fifo];

            s->ma2_audio.page = MSM5XXX_MA2_PAGE_REG0;
            s->ma2_audio.index = fifo;
            if (!msm5xxx_ma2_data_write(
                    &s->ma2_audio,
                    s->audio_command_pending[fifo][read])) {
                s->ma2_audio.page = saved_page;
                s->ma2_audio.index = saved_index;
                return false;
            }
            s->audio_command_pending_read[fifo] =
                (read + 1u) % MSM5XXX_POC_AUDIO_COMMAND_QUEUE_CAPACITY;
            s->audio_command_pending_count[fifo]--;
            moved = true;
        }
    }
    s->ma2_audio.page = saved_page;
    s->ma2_audio.index = saved_index;
    return moved;
}
/* split-source-end: d8e8f07f89343159 */
/* split-source: 80e38de1a7a31865 */


void msm5xxx_poc_ma2_audio_tick(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;
    MSM5xxxMA2Output output;
    uint64_t deadline;
    uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);

    qemu_mutex_lock(&s->audio_core_lock);
    if (s->audio_pcm_failed) {
        s->audio_pcm_failed = false;
        msm5xxx_poc_audio_pcm_reject(s);
        qemu_mutex_unlock(&s->audio_core_lock);
        msm5xxx_poc_ma2_irq_update(s);
        return;
    }
    for (;;) {
        if (!msm5xxx_poc_ma2_pending_refill(s) &&
            msm5xxx_ma2_rejected(&s->ma2_audio)) {
            s->audio_stream_reject_code =
                msm5xxx_ma2_reject_reason(&s->ma2_audio);
            s->ma2_audio_timer_rejected = true;
            msm5xxx_poc_audio_pcm_cancel_watch(s);
            s->audio_stream_rejected = true;
            s->audio_stream_status_pending =
                MSM5XXX_POC_AUDIO_STATUS_REJECTED;
            qemu_mutex_unlock(&s->audio_core_lock);
            msm5xxx_poc_ma2_irq_update(s);
            return;
        }
        if (!msm5xxx_ma2_scheduler_step(&s->ma2_audio, now, &output)) {
            if (!s->audio_stream_reject_code) {
                s->audio_stream_reject_code =
                    msm5xxx_ma2_reject_reason(&s->ma2_audio) |
                    ((uint32_t)s->ma2_audio.page << 8) |
                    ((uint32_t)s->ma2_audio.index << 16) |
                    ((uint32_t)s->ma2_audio.control << 24);
            }
            s->ma2_audio_timer_rejected = true;
            msm5xxx_poc_audio_pcm_cancel_watch(s);
            s->audio_stream_rejected = true;
            s->audio_stream_status_pending =
                MSM5XXX_POC_AUDIO_STATUS_REJECTED;
            qemu_mutex_unlock(&s->audio_core_lock);
            msm5xxx_poc_ma2_irq_update(s);
            return;
        }
        /* Opt-in -d unimp diagnostics describe committed consumption, including
         * suppressed unassigned notes. FIFO writes alone cannot identify it. */
        if (output.unhandled_reason != MSM5XXX_MA2_UNHANDLED_NONE) {
            const MSM5xxxMA2FMChannel *channel =
                &s->ma2_audio.fm_channel[output.channel];

            qemu_log_mask(LOG_UNIMP,
                "msm5xxx-ma2 consumed reason=%u event=%u stream=%u "
                "channel=%u bank=%u program=%u slot=%u "
                "time_ns=%" PRIu64 " total=%" PRIu64 "\n",
                (unsigned)output.unhandled_reason, (unsigned)output.event.kind,
                (unsigned)output.stream, output.channel, channel->bank,
                channel->program, channel->active_voice_slot,
                output.timestamp_ns, s->ma2_audio.fm_state_unhandled);
        }
        switch (output.kind) {
        case MSM5XXX_MA2_OUTPUT_EVENT:
            s->ma2_audio_events++;
            break;
        case MSM5XXX_MA2_OUTPUT_GATE_OFF:
            s->ma2_audio_gate_offs++;
            break;
        case MSM5XXX_MA2_OUTPUT_END:
            s->ma2_audio_ends++;
            break;
        case MSM5XXX_MA2_OUTPUT_NONE:
            break;
        }
        if (output.kind != MSM5XXX_MA2_OUTPUT_NONE) {
            {
                if (s->audio_pcm_enabled) qemu_mutex_lock(&s->audio_synth_lock);
                if (!msm5xxx_poc_ma2_synth_output(s, &output)) {
                    if (s->audio_pcm_enabled) qemu_mutex_unlock(&s->audio_synth_lock);
                    s->ma2_audio_timer_rejected = true;
                    s->audio_stream_reject_code =
                        MSM5XXX_POC_AUDIO_REJECT_SYNTH_EVENT;
                    msm5xxx_poc_audio_pcm_cancel_watch(s);
                    s->audio_stream_rejected = true;
                    s->audio_stream_status_pending =
                        MSM5XXX_POC_AUDIO_STATUS_REJECTED;
                    qemu_mutex_unlock(&s->audio_core_lock);
                    msm5xxx_poc_ma2_irq_update(s);
                    return;
                }
                if (s->audio_pcm_enabled) qemu_mutex_unlock(&s->audio_synth_lock);
            }
        } else if (!msm5xxx_poc_ma2_pending_refill(s)) {
            break;
        }
    }

    if (s->audio_pcm_enabled) {
        qemu_mutex_lock(&s->audio_synth_lock);
        if (!msm5xxx_poc_ma2_pcm_advance(s, now)) {
            qemu_mutex_unlock(&s->audio_synth_lock);
            s->ma2_audio_timer_rejected = true;
            s->audio_stream_reject_code = MSM5XXX_POC_AUDIO_REJECT_SYNTH_CLOCK;
            msm5xxx_poc_audio_pcm_cancel_watch(s);
            s->audio_stream_rejected = true;
            s->audio_stream_status_pending = MSM5XXX_POC_AUDIO_STATUS_REJECTED;
            qemu_mutex_unlock(&s->audio_core_lock);
            msm5xxx_poc_ma2_irq_update(s);
            return;
        }
        if (!s->audio_output_started &&
            (s->audio_synth.ring_count >= MSM5XXX_AUDIO_TARGET_FRAMES ||
             (!s->ma2_pcm.active && s->audio_synth.ring_count >= MSM5XXX_AUDIO_CHUNK_FRAMES))) {
            if (s->audio_stream_chardev) {
                s->audio_output_started = true;
            } else if (s->audio_voice) {
                s->audio_output_started = true;
                AUD_set_active_out(s->audio_voice, true);
            }
        }
        qemu_mutex_unlock(&s->audio_synth_lock);
        if (s->audio_stream_chardev && !s->audio_stream_rejected &&
            msm5xxx_poc_audio_pcm_flush(s) < 0) {
            s->audio_pcm_failed = true;
        }
    }
    if (!s->audio_pcm_enabled &&
        !msm5xxx_poc_ma2_pcm_advance(s, now)) {
        s->ma2_audio_timer_rejected = true;
    }

    if (msm5xxx_ma2_scheduler_next_deadline(&s->ma2_audio, &deadline)) {
        if (deadline > INT64_MAX) {
            s->ma2_audio_timer_rejected = true;
            s->audio_stream_reject_code = MSM5XXX_POC_AUDIO_REJECT_DEADLINE;
            msm5xxx_poc_audio_pcm_cancel_watch(s);
            s->audio_stream_rejected = true;
            s->audio_stream_status_pending =
                MSM5XXX_POC_AUDIO_STATUS_REJECTED;
            qemu_mutex_unlock(&s->audio_core_lock);
            msm5xxx_poc_ma2_irq_update(s);
            return;
        }
    } else {
        deadline = UINT64_MAX;
    }
    if (s->audio_pcm_enabled) {
        qemu_mutex_lock(&s->audio_synth_lock);
        if ((msm5xxx_audio_synth_active(&s->audio_synth) ||
             (s->audio_output_started && s->audio_stream_chardev)) &&
            now <= UINT64_MAX - 10000000u) {
            deadline = MIN(deadline, now + 10000000u);
        }
        qemu_mutex_unlock(&s->audio_synth_lock);
    }
    if (s->ma2_pcm.active && now <= UINT64_MAX - 10000000u) {
        deadline = MIN(deadline, now + 10000000u);
    }
    qemu_mutex_unlock(&s->audio_core_lock);
    msm5xxx_poc_ma2_irq_update(s);
    if (deadline != UINT64_MAX) {
        timer_mod_ns(s->ma2_audio_timer, deadline);
    }
}
/* split-source-end: 80e38de1a7a31865 */
/* split-source: 864210f62521b678 */


static void msm5xxx_poc_ma2_audio_kick(MSM5xxxPOCMachineState *s)
{
    bool rejected;
    bool stream_rejected;

    qemu_mutex_lock(&s->audio_core_lock);
    rejected = msm5xxx_ma2_rejected(&s->ma2_audio);
    stream_rejected = s->audio_stream_rejected;
    qemu_mutex_unlock(&s->audio_core_lock);
    if (s->ma2_audio_timer && !s->ma2_audio_timer_rejected && !rejected &&
        !stream_rejected) {
        timer_mod_ns(s->ma2_audio_timer,
                     qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL));
    }
}
/* split-source-end: 864210f62521b678 */
/* split-source: d7ecd0622774d76d */


static void msm5xxx_poc_ma5_commit_trace(void *opaque,
                                        const MSM5xxxMA5Commit *commit)
{
    MSM5xxxPOCMachineState *s = opaque;
    char kind = commit->kind == MSM5XXX_MA5_COMMIT_CONTROL ? 'C' :
                commit->kind == MSM5XXX_MA5_COMMIT_SRAM ? 'S' : 'B';

    if (!qemu_loglevel_mask(LOG_GUEST_ERROR) || s->ma5_commit_traces >= 16384) {
        return;
    }
    qemu_log_mask(LOG_GUEST_ERROR,
                  "MA5 commit n=%u t=%" PRIu64 " kind=%c address=%x value=%02x raw=%02x\n",
                  ++s->ma5_commit_traces, commit->time_ns, kind,
                  commit->address, commit->value, commit->raw);
    if (s->ma5_commit_traces == 16384) {
        qemu_log_mask(LOG_GUEST_ERROR, "MA5 commit trace-limit=16384\n");
    }
}
/* split-source-end: d7ecd0622774d76d */
/* split-source: 0a20ea9a183c5adb */


bool msm5xxx_poc_ma5_pcm_emit(void *opaque, uint64_t first_frame,
                                     const int16_t *stereo, size_t frames)
{
    MSM5xxxPOCMachineState *s = opaque;
    MSM5xxxMA5PCMResult result;
    bool activate_output = false;
    bool accepted;

    if (!s->audio_core_lock_initialized || !s->audio_synth_lock_initialized) {
        return false;
    }
    qemu_mutex_lock(&s->audio_core_lock);
    if (!s->ma5_pcm_initialized || s->ma5_pcm_output_failed ||
        s->ma5_pcm_resync_pending || s->audio_pcm_failed) {
        qemu_mutex_unlock(&s->audio_core_lock);
        return false;
    }
    qemu_mutex_lock(&s->audio_synth_lock);
    result = msm5xxx_ma5_pcm_output_emit(
        &s->ma5_pcm_output, s->ma5_pcm_output.queue.epoch, first_frame,
        stereo, frames);
    if (result != MSM5XXX_MA5_PCM_OK) {
        s->ma5_pcm_output_failed = true;
    } else if (!s->audio_output_started &&
               s->ma5_pcm_output.queue.count >= MSM5XXX_AUDIO_TARGET_FRAMES) {
        s->audio_output_started = true;
        activate_output = s->audio_voice != NULL;
    }
    qemu_mutex_unlock(&s->audio_synth_lock);
    if (activate_output) {
        AUD_set_active_out(s->audio_voice, true);
    }
    accepted = result == MSM5XXX_MA5_PCM_OK;
    /* A render advance can emit many chunks before returning to the timer.
     * Drain M5P2 at each callback; prepare takes the synth lock itself. */
    if (accepted && s->audio_stream_chardev &&
        msm5xxx_poc_audio_pcm_flush(s) < 0) {
        s->audio_pcm_failed = true;
        accepted = false;
    }
    qemu_mutex_unlock(&s->audio_core_lock);
    return accepted;
}
/* split-source-end: 0a20ea9a183c5adb */
/* split-source: f59fade1d286c278 */


static void msm5xxx_poc_ma5_commit_consume(void *opaque,
                                           const MSM5xxxMA5Commit *commit)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (s->ma5_wt_engine) {
        MA5WTStatus status;

        ma5_wt_engine_commit(s->ma5_wt_engine, commit);
        status = ma5_wt_engine_status(s->ma5_wt_engine);
        if (status.timeline_gaps > s->ma5_pcm_timeline_gaps) {
            s->ma5_pcm_timeline_gaps = status.timeline_gaps;
            s->ma5_pcm_resync_pending = true;
        }
        if (qemu_loglevel_mask(LOG_GUEST_ERROR) &&
            (status.admitted != s->ma5_wt_admitted_logged ||
             status.skipped != s->ma5_wt_skipped_logged ||
             status.invalid != s->ma5_invalid_logged)) {
            s->ma5_wt_admitted_logged = status.admitted;
            s->ma5_wt_skipped_logged = status.skipped;
            s->ma5_invalid_logged = status.invalid;
            qemu_log_mask(LOG_GUEST_ERROR,
                          "MA5 WT admitted=%" PRIu64 " skipped=%" PRIu64
                          " rom=%" PRIu64 " invalid=%" PRIu64 "\n",
                          status.admitted, status.skipped, status.wt_skip_rom,
                          status.invalid);
        }
        if (qemu_loglevel_mask(LOG_GUEST_ERROR) &&
            (status.fm_admitted != s->ma5_fm_admitted_logged ||
             status.fm_skipped != s->ma5_fm_skipped_logged ||
             status.fm_wave_uploads != s->ma5_fm_wave_uploads_logged ||
             status.fm_wave_upload_rejects != s->ma5_fm_wave_rejects_logged)) {
            s->ma5_fm_admitted_logged = status.fm_admitted;
            s->ma5_fm_skipped_logged = status.fm_skipped;
            s->ma5_fm_wave_uploads_logged = status.fm_wave_uploads;
            s->ma5_fm_wave_rejects_logged = status.fm_wave_upload_rejects;
            qemu_log_mask(LOG_GUEST_ERROR,
                          "MA5 FM experimental renderer: admitted=%" PRIu64
                          " skipped=%" PRIu64
                          " wave_upload=%" PRIu64 ",wave_reject=%" PRIu64
                          " reject(upload=%" PRIu64 ",rom=%" PRIu64
                          ",descriptor=%" PRIu64 ",control=%" PRIu64
                          ",mode=%" PRIu64 ",mutation=%" PRIu64
                          ",timeline=%" PRIu64 ")"
                          "; non-instant AR/KSL and B55=0xbc policy estimated\n",
                          status.fm_admitted, status.fm_skipped,
                          status.fm_wave_uploads, status.fm_wave_upload_rejects,
                          status.fm_skip_upload, status.fm_skip_rom,
                          status.fm_skip_descriptor, status.fm_skip_control,
                          status.fm_skip_mode, status.fm_skip_mutation,
                          status.fm_skip_timeline);
        }
    }
    msm5xxx_poc_ma5_commit_trace(opaque, commit);
}
/* split-source-end: f59fade1d286c278 */
/* split-source: 4337f1eb4b989775 */


static void msm5xxx_poc_ma5_sram_observe(MSM5xxxPOCMachineState *s,
                                           uint32_t pc, uint64_t before,
                                           uint64_t control_before,
                                           uint64_t reads_before)
{
    uint64_t after = s->ma5_device.backing.sram_writes;
    uint64_t controls = s->ma5_device.backing.control_writes;

    if (controls != control_before &&
        (control_before < 8u || control_before / 1024u != controls / 1024u)) {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "MA5 control-consume pc=%x writes=%" PRIu64
                      " last=%x raw=%02x\n", pc, controls,
                      s->ma5_device.backing.control_write_address,
                      s->ma5_device.backing.control_write_raw);
    }
    if (after != before && (before == 0 ||
        before / MSM5XXX_MA5_SRAM_SIZE != after / MSM5XXX_MA5_SRAM_SIZE ||
        (!s->ma5_device.count && !s->ma5_device.delayed_count))) {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "MA5 SRAM-consume pc=%x bytes=%" PRIu64 "\n", pc, after);
    }
    if (s->ma5_device.reads != reads_before &&
        (reads_before < 64 || reads_before / 1024 != s->ma5_device.reads / 1024)) {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "MA5 read-complete pc=%x address=%x space=%s source=%s"
                      " latch=%02x reads=%" PRIu64
                      " queued=%u consumed=%" PRIu64 "\n", pc,
                      s->ma5_device.backing.read_address,
                      s->ma5_device.backing.read_from_sram ? "sram" : "control",
                      s->ma5_device.backing.read_from_sram ? "not-tracked" :
                      (s->ma5_device.backing.read_control_guest_written ?
                       "guest-write" : "unwritten-backing"),
                      s->ma5_device.backing.read_latch, s->ma5_device.reads,
                      s->ma5_device.count, s->ma5_device.consumed);
    }
}
/* split-source-end: 4337f1eb4b989775 */
/* split-source: f105e2945bc0f65a */


static void msm5xxx_poc_ma5_audio_kick(MSM5xxxPOCMachineState *s)
{
    uint64_t deadline = UINT64_MAX;
    uint64_t device_deadline;
    bool have_deadline = false;

    if (!s->ma5_audio_timer) {
        return;
    }
    if (msm5xxx_ma5_device_next_deadline(&s->ma5_device, &device_deadline)) {
        deadline = device_deadline;
        have_deadline = true;
    }
    if (s->ma5_wt_engine && !s->ma5_pcm_output_failed &&
        !s->ma5_device.reject &&
        (s->ma5_pcm_resync_pending ||
         ma5_wt_engine_status(s->ma5_wt_engine).active)) {
        uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);

        if (now <= INT64_MAX - 5000000u) {
            deadline = MIN(deadline, now + 5000000u);
            have_deadline = true;
        }
    }
    if (!have_deadline) {
        timer_del(s->ma5_audio_timer);
        return;
    }
    if (deadline > INT64_MAX) {
        s->ma5_device.reject = MSM5XXX_MA5_REJECT_CLOCK;
        timer_del(s->ma5_audio_timer);
        return;
    }
    if (timer_pending(s->ma5_audio_timer)) {
        deadline = MIN(deadline, timer_expire_time_ns(s->ma5_audio_timer));
    }
    timer_mod_ns(s->ma5_audio_timer, deadline);
}
/* split-source-end: f105e2945bc0f65a */
/* split-source: 5dfc7122967f14b4 */


void msm5xxx_poc_ma5_audio_tick(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint64_t sram_before = s->ma5_device.backing.sram_writes;
    uint64_t control_before = s->ma5_device.backing.control_writes;
    uint64_t reads_before = s->ma5_device.reads;

    uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    bool activate_output = false;

    if (s->ma5_pcm_resync_pending && s->ma5_pcm_initialized) {
        msm5xxx_poc_audio_verification_flush(s);
        if (!s->ma_hw_output_started || !msm5xxx_ma_hw_ready(s->ma_hw)) {
            msm5xxx_poc_audio_pcm_cancel_watch(s);
            s->audio_pcm_length = 0;
            s->audio_pcm_offset = 0;
            s->audio_backend_pcm_length = 0;
            s->audio_backend_pcm_offset = 0;
            if (s->audio_voice) {
                AUD_set_active_out(s->audio_voice, false);
            }
        }
        qemu_mutex_lock(&s->audio_synth_lock);
        s->verification_stream_drops += s->ma5_pcm_output.dropped_frames;
        if (msm5xxx_ma5_pcm_output_reset(&s->ma5_pcm_output) ==
                MSM5XXX_MA5_PCM_OK) {
            s->ma5_pcm_output_failed = false;
            s->ma5_pcm_output_reported = false;
            s->audio_stream_reset_epoch = s->ma5_pcm_output.queue.epoch;
        } else {
            s->ma5_pcm_output_failed = true;
        }
        s->audio_output_started = false;
        qemu_mutex_unlock(&s->audio_synth_lock);
        s->audio_stream_status_pending = s->ma5_pcm_output_failed ?
            MSM5XXX_POC_AUDIO_STATUS_REJECTED : MSM5XXX_POC_AUDIO_STATUS_RESET;
        s->ma5_pcm_resync_pending = false;
    }
    if (s->ma5_pcm_initialized && s->audio_pcm_failed) {
        s->audio_pcm_failed = false;
        s->ma5_pcm_output_failed = true;
        s->audio_pcm_length = 0;
        s->audio_pcm_offset = 0;
        msm5xxx_poc_audio_pcm_cancel_watch(s);
        s->audio_stream_rejected = true;
        s->audio_stream_status_pending = MSM5XXX_POC_AUDIO_STATUS_REJECTED;
    }
    msm5xxx_ma5_device_advance(&s->ma5_device, now);
    if (s->ma5_wt_engine && !s->ma5_device.reject) {
        MA5WTStatus status;

        ma5_wt_engine_advance(s->ma5_wt_engine, now);
        status = ma5_wt_engine_status(s->ma5_wt_engine);
        if (status.timeline_gaps > s->ma5_pcm_timeline_gaps) {
            s->ma5_pcm_timeline_gaps = status.timeline_gaps;
            s->ma5_pcm_resync_pending = true;
        }
        qemu_mutex_lock(&s->audio_core_lock);
        qemu_mutex_lock(&s->audio_synth_lock);
        if (!s->ma5_pcm_output_failed && !s->audio_output_started &&
            s->ma5_pcm_output.queue.count >= MSM5XXX_AUDIO_TARGET_FRAMES) {
            s->audio_output_started = true;
            activate_output = s->audio_voice != NULL;
        }
        qemu_mutex_unlock(&s->audio_synth_lock);
        if (activate_output) {
            AUD_set_active_out(s->audio_voice, true);
        }
        if (s->audio_stream_chardev && !s->ma5_pcm_output_failed &&
            msm5xxx_poc_audio_pcm_flush(s) < 0) {
            s->audio_pcm_failed = true;
        }
        qemu_mutex_unlock(&s->audio_core_lock);
    }
    msm5xxx_poc_ma5_sram_observe(s, 0, sram_before, control_before, reads_before);
    msm5xxx_poc_ma5_audio_kick(s);
    msm5xxx_poc_ma5_irq_update(s);
    if (s->ma5_pcm_output_failed && !s->ma5_pcm_output_reported) {
        warn_report("experimental MA5 PCM output stopped; MA5 device state continues");
        s->ma5_pcm_output_reported = true;
        s->audio_stream_status_pending = MSM5XXX_POC_AUDIO_STATUS_REJECTED;
        if (s->audio_voice &&
            !(s->ma_hw_output_started && msm5xxx_ma_hw_ready(s->ma_hw))) {
            AUD_set_active_out(s->audio_voice, false);
        }
    }
    if (s->ma5_device.reject && !s->audio_readback_rejection_reported) {
        warn_report("experimental MA5 timer rejected: reason=%u index=%x",
                    s->ma5_device.reject, s->ma5_device.backing.index);
        s->audio_readback_rejection_reported = true;
    }
}
/* split-source-end: 5dfc7122967f14b4 */
/* split-source: 98b09e531ee6e909 */


static bool msm5xxx_poc_audio_site_owned(const MSM5xxxPOCMachineState *s,
                                         bool write, hwaddr offset,
                                         uint32_t pc)
{
    unsigned index;

    for (index = 0; index < s->audio_site_count; index++) {
        if (s->audio_site_write[index] == write &&
            s->audio_site_port[index] == offset &&
            s->audio_site_pc[index] == pc) {
            return true;
        }
    }
    return false;
}
/* split-source-end: 98b09e531ee6e909 */
/* split-source: 029c4b0ae92dd9a3 */


static bool msm5xxx_poc_ma3_stream_active(MSM5xxxPOCMachineState *s)
{
    for (unsigned i = 0; i < MSM5XXX_MA3_STREAM_COUNT; i++) {
        if (s->ma3_stream.voice[i].active) {
            return true;
        }
    }
    return false;
}
/* split-source-end: 029c4b0ae92dd9a3 */
/* split-source: c5cc0b039bb3d781 */


/* The callback runs with the synth lock held, after FM frames have been
 * generated. Mix only frames still present in the output ring. */
static bool msm5xxx_poc_ma3_stream_mix(void *opaque, uint64_t first,
                                       const int16_t *pcm, size_t frames)
{
    MSM5xxxPOCMachineState *s = opaque;
    MSM5xxxAudioSynth *synth = &s->audio_synth;
    for (size_t i = 0; i < frames; i++) {
        uint64_t absolute = first + i;
        if (absolute < s->ma3_mix_origin) {
            continue;
        }
        uint64_t frame = absolute - s->ma3_mix_origin;
        if (frame < synth->ring_start_frame ||
            frame - synth->ring_start_frame >= synth->ring_count) {
            continue;
        }
        size_t pos = (synth->ring_read + frame - synth->ring_start_frame) %
                     MSM5XXX_AUDIO_MAX_FRAMES;
        for (unsigned channel = 0; channel < 2; channel++) {
            int32_t sample = synth->ring[pos][channel] + pcm[2 * i + channel];
            synth->ring[pos][channel] = MAX(INT16_MIN, MIN(INT16_MAX, sample));
        }
    }
    return true;
}
/* split-source-end: c5cc0b039bb3d781 */
/* split-source: 314266ca2dcf778a */


static void msm5xxx_poc_ma3_pcm_advance(MSM5xxxPOCMachineState *s, uint64_t now)
{
    MSM5xxxAudioSynth *synth = &s->audio_synth;
    uint64_t absolute;
    if (!s->audio_pcm_enabled || !s->audio_synth_lock_initialized) {
        s->ma3_stream.emit = NULL;
        msm5xxx_ma3_stream_advance(&s->ma3_stream, &s->ma3_audio, now);
        return;
    }
    qemu_mutex_lock(&s->audio_synth_lock);
    synth->external_active = msm5xxx_poc_ma3_stream_active(s);
    msm5xxx_audio_synth_advance(synth, now);
    absolute = (uint64_t)(((__uint128_t)now * MSM5XXX_AUDIO_SAMPLE_RATE) /
                          UINT64_C(1000000000));
    s->ma3_mix_origin = absolute >= synth->generated_frame ?
                        absolute - synth->generated_frame : 0;
    msm5xxx_ma3_stream_advance(&s->ma3_stream, &s->ma3_audio, now);
    qemu_mutex_unlock(&s->audio_synth_lock);
}
/* split-source-end: 314266ca2dcf778a */
/* split-source: ce456abf0816296c */


static void msm5xxx_poc_ma3_operation(MSM5xxxPOCMachineState *s,
                                      const MSM5xxxMA3Operation *op)
{
    if (s->ma_hw && !s->ma_hw_translate.failed) {
        MSM5xxxMA3Operation translated = *op;
        translated.timestamp_ns = msm5xxx_poc_ma_hw_time(s, op->timestamp_ns);
        msm5xxx_poc_ma_hw_translation_result(s,
            msm5xxx_ma3_hw_translate_operation(&s->ma3_hw_translate,
                &s->ma3_audio, &translated));
    }
    qemu_log_mask(LOG_UNIMP, "MA3 register %03x=%02x time=%" PRIu64 "\n",
                  op->address, op->value, op->timestamp_ns);
    if (s->audio_pcm_enabled && s->audio_synth_lock_initialized) {
        qemu_mutex_lock(&s->audio_synth_lock);
        msm5xxx_ma3_renderer_operation(&s->ma3_renderer, &s->ma3_audio,
                                       op, &s->audio_synth);
        msm5xxx_ma3_stream_operation(&s->ma3_stream, &s->ma3_audio, op);
        qemu_mutex_unlock(&s->audio_synth_lock);
    } else {
        msm5xxx_ma3_stream_operation(&s->ma3_stream, &s->ma3_audio, op);
    }
}
/* split-source-end: ce456abf0816296c */
/* split-source: 9d0802a9a2cdc728 */


void msm5xxx_poc_ma3_audio_tick(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;
    MSM5xxxMA3Operation op;
    uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL), deadline;
    unsigned budget = MSM5XXX_MA3_FIFO_CAPACITY;

    while (budget-- && msm5xxx_ma3_next_deadline(&s->ma3_audio, &deadline) &&
           deadline <= now) {
        uint64_t step = MAX(deadline, s->ma3_audio.now_ns);
        msm5xxx_poc_ma3_pcm_advance(s, step);
        if (!msm5xxx_ma3_advance(&s->ma3_audio, step, &op)) {
            break;
        }
        while (msm5xxx_ma3_pop_operation(&s->ma3_audio, &op)) {
            msm5xxx_poc_ma3_operation(s, &op);
        }
    }
    msm5xxx_poc_ma3_pcm_advance(s, now);
    msm5xxx_ma3_advance_time(&s->ma3_audio, now);
    msm5xxx_poc_ma3_gpio_irq_update(s);
    deadline = UINT64_MAX;
    msm5xxx_ma3_next_deadline(&s->ma3_audio, &deadline);
    {
        uint64_t timer_deadline;
        if (msm5xxx_ma3_next_timer_deadline(&s->ma3_audio, &timer_deadline)) {
            deadline = MIN(deadline, timer_deadline);
        }
    }
    if (msm5xxx_poc_ma3_stream_active(s)) {
        deadline = MIN(deadline, now + 10000000u);
    }
    if (s->audio_pcm_enabled && s->audio_synth_lock_initialized) {
        qemu_mutex_lock(&s->audio_synth_lock);
        if (!s->audio_output_started &&
            s->audio_synth.ring_count >= MSM5XXX_AUDIO_TARGET_FRAMES) {
            if (s->audio_stream_chardev) {
                s->audio_output_started = true;
            } else if (s->audio_voice) {
                s->audio_output_started = true;
                AUD_set_active_out(s->audio_voice, true);
            }
        }
        if (msm5xxx_audio_synth_active(&s->audio_synth) ||
            msm5xxx_poc_ma3_stream_active(s) ||
            (!s->audio_output_started && s->audio_synth.ring_count) ||
            (s->audio_output_started && s->audio_stream_chardev)) {
            deadline = MIN(deadline, now + 10000000u);
        }
        qemu_mutex_unlock(&s->audio_synth_lock);
        if (s->audio_stream_chardev && s->audio_output_started) {
            msm5xxx_poc_audio_pcm_flush(s);
        }
    }
    if (deadline != UINT64_MAX) {
        timer_mod_ns(s->ma3_audio_timer, MAX(now + 1, deadline));
    }
}
/* split-source-end: 9d0802a9a2cdc728 */
/* split-source: 0633fc464fa8cfd3 */


MemTxResult msm5xxx_poc_audio_opaque_read(
    void *opaque, hwaddr offset, uint64_t *value, unsigned size,
    MemTxAttrs attrs)
{
    MSM5xxxPOCMachineState *s = opaque;
    CPUState *cpu = current_cpu;
    CPUClass *cc;
    uint32_t pc;

    (void)attrs;
    if (size != 1 || (offset != 0 && offset != s->audio_data_offset) ||
        !qemu_in_vcpu_thread() || cpu != CPU(s->cpu) || !cpu->running ||
        !cpu->neg.can_do_io) {
        if (s->ma5_byte_ns && !s->audio_readback_rejection_reported) {
            warn_report("experimental MA5 bus guard rejected: size=%u offset=%" PRIx64,
                        size, (uint64_t)offset);
            s->audio_readback_rejection_reported = true;
        }
        return MEMTX_ERROR;
    }
    cc = CPU_GET_CLASS(cpu);
    pc = cc->get_pc(cpu) & ~1U;
    /* Opaque ports are site-owned too, so they need the precise access PC. */
    if ((s->ma5_byte_ns || s->audio_ma3 || (!s->audio_ma5 && !s->audio_ma2)) &&
        !msm5xxx_poc_mmio_access_pc(s, &pc)) {
        if (!s->audio_readback_rejection_reported) {
            warn_report("experimental MA5 precise access PC unavailable");
            s->audio_readback_rejection_reported = true;
        }
        return MEMTX_ERROR;
    }
    if (!s->audio_sites_enabled ||
        !msm5xxx_poc_audio_site_owned(s, false, offset, pc)) {
        if (s->ma5_byte_ns && !s->audio_readback_rejection_reported) {
            warn_report("experimental MA5 unowned read: pc=%x offset=%" PRIx64,
                        pc, (uint64_t)offset);
            s->audio_readback_rejection_reported = true;
        }
        return MEMTX_ERROR;
    }
    if (s->audio_ma5) {
        msm5xxx_ma_hw_bus(s->ma_hw, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL),
                           offset, size, 0, false);
    }
    if (s->audio_ma3) {
        uint8_t result = 0;
        bool ok;
        msm5xxx_poc_ma3_audio_tick(s);
        ok = offset == 0 ?
            (result = msm5xxx_ma3_status_read(&s->ma3_audio), true) :
            msm5xxx_ma3_data_read(&s->ma3_audio, &result,
                                   qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL));
        if (s->ma3_bus_log_count++ < 4096) {
            qemu_log_mask(LOG_UNIMP, "MA3 bus read pc=%x port=%" PRIx64
                          " mode=%02x value=%02x ok=%u\n", pc,
                          (uint64_t)offset, s->ma3_audio.mode, result, ok);
        }
        *value = result;
        return ok ? MEMTX_OK : MEMTX_ERROR;
    }
    if (s->ma5_byte_ns) {
        uint8_t result = 0;
        uint64_t reads_before = s->ma5_device.reads;
        uint64_t sram_before = s->ma5_device.backing.sram_writes;
        uint64_t control_before = s->ma5_device.backing.control_writes;
        bool ok = msm5xxx_ma5_device_read(
            &s->ma5_device, offset == 0, &result,
            qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL));

        msm5xxx_poc_ma5_sram_observe(s, pc, sram_before, control_before, reads_before);
        msm5xxx_poc_ma5_audio_kick(s);
        msm5xxx_poc_ma5_irq_update(s);
        ok &= s->ma5_device.reject == MSM5XXX_MA5_REJECT_NONE;
        qemu_log_mask(LOG_UNIMP, "audio-bus MA5 read time=%" PRIu64
                      " port=%" PRIx64 " value=%02x ok=%u\n",
                      qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL), (uint64_t)offset,
                      result, ok);
        if (!ok) {
            if (!s->audio_readback_rejection_reported) {
                warn_report("experimental MA5 rejected read: reason=%u pc=%x "
                            "index=%x queued=%u consumed=%" PRIu64,
                            s->ma5_device.reject, pc,
                            s->ma5_device.backing.index, s->ma5_device.count,
                            s->ma5_device.consumed);
                s->audio_readback_rejection_reported = true;
            }
            return MEMTX_ERROR;
        }
        if (s->ma5_irq_configured && offset && result &&
            (s->ma5_device.backing.index == 0 || s->ma5_device.backing.index == 16) &&
            s->ma5_chip_reads++ < 16) {
            qemu_log_mask(LOG_GUEST_ERROR, "MA5 IRQ chip-status pc=%x index=%x flags=%02x\n",
                          pc, s->ma5_device.backing.index, result);
        }
        *value = result;
        return MEMTX_OK;
    }
    if (s->experimental_audio_readback) {
        uint8_t result;
        if (offset == 0) {
            *value = msm5xxx_audio_readback_status(&s->audio_readback);
            return MEMTX_OK;
        }
        if (!msm5xxx_audio_readback_read(&s->audio_readback, &result)) {
            if (!s->audio_readback_rejection_reported) {
                warn_report("experimental audio readback: no modeled result "
                            "for index=%02x address=%x type=%u",
                            s->audio_readback.index,
                            s->audio_readback.request.address,
                            s->audio_readback.request.type);
                s->audio_readback_rejection_reported = true;
            }
            return MEMTX_ERROR;
        }
        *value = result;
        return MEMTX_OK;
    }
    *value = 0;
    return MEMTX_OK;
}
/* split-source-end: 0633fc464fa8cfd3 */
/* split-source: 0d0c7b4ebb2ae679 */


MemTxResult msm5xxx_poc_audio_opaque_write(
    void *opaque, hwaddr offset, uint64_t value, unsigned size,
    MemTxAttrs attrs)
{
    MSM5xxxPOCMachineState *s = opaque;
    CPUState *cpu = current_cpu;
    CPUClass *cc;
    uint32_t pc;

    (void)attrs;
    if (size != 1 || (offset != 0 && offset != s->audio_data_offset) ||
        !qemu_in_vcpu_thread() || cpu != CPU(s->cpu) || !cpu->running ||
        !cpu->neg.can_do_io) {
        if (s->ma5_byte_ns && !s->audio_readback_rejection_reported) {
            warn_report("experimental MA5 bus guard rejected: size=%u offset=%" PRIx64,
                        size, (uint64_t)offset);
            s->audio_readback_rejection_reported = true;
        }
        return MEMTX_ERROR;
    }
    cc = CPU_GET_CLASS(cpu);
    pc = cc->get_pc(cpu) & ~1U;
    /* Opaque ports are site-owned too, so they need the precise access PC. */
    if ((s->ma5_byte_ns || s->audio_ma3 || (!s->audio_ma5 && !s->audio_ma2)) &&
        !msm5xxx_poc_mmio_access_pc(s, &pc)) {
        if (!s->audio_readback_rejection_reported) {
            warn_report("experimental MA5 precise access PC unavailable");
            s->audio_readback_rejection_reported = true;
        }
        return MEMTX_ERROR;
    }
    if (!s->audio_sites_enabled ||
        !msm5xxx_poc_audio_site_owned(s, true, offset, pc)) {
        if (s->ma5_byte_ns && !s->audio_readback_rejection_reported) {
            warn_report("experimental MA5 unowned write: pc=%x offset=%" PRIx64,
                        pc, (uint64_t)offset);
            s->audio_readback_rejection_reported = true;
        }
        return MEMTX_ERROR;
    }
    if (s->audio_ma5) {
        msm5xxx_ma_hw_bus(s->ma_hw, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL),
                           offset, size, value, true);
    }
    if (s->audio_ma3) {
        MSM5xxxMA3Operation op;
        uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
        bool ok;
        msm5xxx_poc_ma3_audio_tick(s);
        if (s->ma3_bus_log_count++ < 4096) {
            qemu_log_mask(LOG_UNIMP, "MA3 bus write pc=%x port=%" PRIx64
                          " mode=%02x value=%02x\n", pc,
                          (uint64_t)offset, s->ma3_audio.mode,
                          (unsigned)value & 0xff);
        }
        ok = offset == 0 ?
            msm5xxx_ma3_status_write(&s->ma3_audio, value, now) :
            msm5xxx_ma3_data_write(&s->ma3_audio, value, now);
        while (msm5xxx_ma3_pop_operation(&s->ma3_audio, &op)) {
            msm5xxx_poc_ma3_operation(s, &op);
        }
        if (ok && s->ma_hw && !s->ma_hw_translate.failed) {
            msm5xxx_poc_ma_hw_translation_result(s,
                msm5xxx_ma3_hw_translate_after_write(&s->ma3_hw_translate,
                    &s->ma3_audio, msm5xxx_poc_ma_hw_time(s, now),
                    offset == 0, value));
        }
        if (s->ma3_audio_timer) {
            timer_mod_ns(s->ma3_audio_timer, now + 1);
        }
        return ok ? MEMTX_OK : MEMTX_ERROR;
    }
    if (s->ma5_byte_ns) {
        uint64_t before = s->ma5_device.resets;
        uint64_t reads_before = s->ma5_device.reads;
        uint64_t sram_before = s->ma5_device.backing.sram_writes;
        uint64_t control_before = s->ma5_device.backing.control_writes;
        bool ok = msm5xxx_ma5_device_write(
            &s->ma5_device, offset == 0, value,
            qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL));
        qemu_log_mask(LOG_UNIMP, "audio-bus MA5 write time=%" PRIu64
                      " port=%" PRIx64 " value=%02x ok=%u\n",
                      qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL), (uint64_t)offset,
                      (unsigned)value & 0xffu, ok);

        msm5xxx_poc_ma5_audio_kick(s);
        msm5xxx_poc_ma5_irq_update(s);
        ok &= s->ma5_device.reject == MSM5XXX_MA5_REJECT_NONE;
        if (!ok && !s->audio_readback_rejection_reported) {
            warn_report("experimental MA5 rejected write: reason=%u pc=%x "
                        "index=%x value=%02x queued=%u consumed=%" PRIu64
                        " control=%" PRIu64 " sram=%" PRIu64
                        " pll=%02x:%02x ms_s=%u committed=%u reset=%u"
                        " resume_pending=%u running=%u",
                        s->ma5_device.reject, pc,
                        s->ma5_device.backing.index, (unsigned)value & 0xffu,
                        s->ma5_device.count, s->ma5_device.consumed,
                        s->ma5_device.backing.control_writes,
                        s->ma5_device.backing.sram_writes,
                        s->ma5_device.b[30], s->ma5_device.b[31],
                        s->ma5_device.ms_s, s->ma5_device.ms_s_committed,
                        s->ma5_device.counter_reset,
                        s->ma5_device.counter_needs_reset,
                        s->ma5_device.counter_running);
            s->audio_readback_rejection_reported = true;
        }
        if (s->ma5_device.resets != before) {
            qemu_log_mask(LOG_GUEST_ERROR,
                          "MA5 cold reset pc=%x PLL=%02x:%02x CLKI=%" PRIu64
                          " inferred=%u target=%" PRIu64 "\n", pc,
                          s->ma5_device.b[30], s->ma5_device.b[31],
                          s->ma5_device.clki_hz, s->ma5_device.clki_inferred,
                          s->ma5_device.target_rate_hz);
        }
        msm5xxx_poc_ma5_sram_observe(s, pc, sram_before, control_before, reads_before);
        return ok ? MEMTX_OK : MEMTX_ERROR;
    }
    s->audio_backing[offset] = value;
    if (s->experimental_audio_readback) {
        if (offset == 0) {
            msm5xxx_audio_readback_index(&s->audio_readback, value);
        } else if (!msm5xxx_audio_readback_write(&s->audio_readback, value)) {
            return MEMTX_ERROR;
        }
    }
    return MEMTX_OK;
}
/* split-source-end: 0d0c7b4ebb2ae679 */
/* split-source: 498157a28368462d */


const MemoryRegionOps msm5xxx_poc_audio_opaque_ops = {
    .read_with_attrs = msm5xxx_poc_audio_opaque_read,
    .write_with_attrs = msm5xxx_poc_audio_opaque_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 1,
    .impl.min_access_size = 1,
    .impl.max_access_size = 1,
};
/* split-source-end: 498157a28368462d */
/* split-source: 9f36d6b228f69e92 */


static MemTxResult msm5xxx_poc_audio_ram_overlap_read(
    void *opaque, hwaddr offset, uint64_t *value, unsigned size,
    MemTxAttrs attrs)
{
    MSM5xxxPOCMachineState *s = opaque;
    MachineState *machine = MACHINE(s);
    CPUState *cpu = current_cpu;
    uint64_t address = (uint64_t)s->audio_base - 3 + offset;
    uint64_t ram_offset;
    uint32_t pc;

    if (!value || size < 1 || size > 4 || address < s->ram_base ||
        address + size < address ||
        address + size > (uint64_t)s->ram_base + machine->ram_size) {
        return MEMTX_ERROR;
    }
    if (size == 1 && (address == s->audio_base ||
                      address == (uint64_t)s->audio_base +
                                 s->audio_data_offset) &&
        qemu_in_vcpu_thread() && cpu == CPU(s->cpu) && cpu->running &&
        cpu->neg.can_do_io) {
        if (msm5xxx_poc_mmio_access_pc(s, &pc) &&
            msm5xxx_poc_audio_site_owned(s, false,
                address - s->audio_base, pc)) {
            return msm5xxx_poc_audio_opaque_read(
                s, address - s->audio_base, value, size, attrs);
        }
    }
    ram_offset = address - s->ram_base;
    *value = msm5xxx_poc_backing_read(
        memory_region_get_ram_ptr(machine->ram), ram_offset, size);
    return MEMTX_OK;
}
/* split-source-end: 9f36d6b228f69e92 */
/* split-source: ef0147ed421e79cf */


static MemTxResult msm5xxx_poc_audio_ram_overlap_write(
    void *opaque, hwaddr offset, uint64_t value, unsigned size,
    MemTxAttrs attrs)
{
    MSM5xxxPOCMachineState *s = opaque;
    MachineState *machine = MACHINE(s);
    CPUState *cpu = current_cpu;
    uint64_t address = (uint64_t)s->audio_base - 3 + offset;
    uint64_t ram_offset;
    uint32_t pc;

    if (size < 1 || size > 4 || address < s->ram_base ||
        address + size < address ||
        address + size > (uint64_t)s->ram_base + machine->ram_size) {
        return MEMTX_ERROR;
    }
    if (size == 1 && (address == s->audio_base ||
                      address == (uint64_t)s->audio_base +
                                 s->audio_data_offset) &&
        qemu_in_vcpu_thread() && cpu == CPU(s->cpu) && cpu->running &&
        cpu->neg.can_do_io) {
        if (msm5xxx_poc_mmio_access_pc(s, &pc) &&
            msm5xxx_poc_audio_site_owned(s, true,
                address - s->audio_base, pc)) {
            return msm5xxx_poc_audio_opaque_write(
                s, address - s->audio_base, value, size, attrs);
        }
    }
    ram_offset = address - s->ram_base;
    msm5xxx_poc_backing_write(
        memory_region_get_ram_ptr(machine->ram), ram_offset, value, size);
    memory_region_set_dirty(machine->ram, ram_offset, size);
    return MEMTX_OK;
}
/* split-source-end: ef0147ed421e79cf */
/* split-source: b132cf0c4c05f898 */


const MemoryRegionOps msm5xxx_poc_audio_ram_overlap_ops = {
    .read_with_attrs = msm5xxx_poc_audio_ram_overlap_read,
    .write_with_attrs = msm5xxx_poc_audio_ram_overlap_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = {
        .min_access_size = 1,
        .max_access_size = 4,
        .unaligned = true,
    },
    .impl = {
        .min_access_size = 1,
        .max_access_size = 4,
        .unaligned = true,
    },
};
/* split-source-end: b132cf0c4c05f898 */
/* split-source: 9c75a402679edca6 */


static bool msm5xxx_poc_ma3_ram_overlap_sites_valid(
    const MSM5xxxPOCMachineState *s)
{
    static const struct {
        bool write;
        uint8_t port;
        uint32_t pc;
    } required[] = {
        { true,  0, 0x0008c53c },
        { false, 0, 0x0008c54e },
        { true,  2, 0x0008c566 },
        { false, 2, 0x0008c578 },
    };
    unsigned i;

    if (!s->audio_sites_enabled || s->audio_site_count != ARRAY_SIZE(required)) {
        return false;
    }
    for (i = 0; i < ARRAY_SIZE(required); i++) {
        if (required[i].pc >= s->primary_nor_size ||
            !msm5xxx_poc_audio_site_owned(s, required[i].write,
                                           required[i].port,
                                           required[i].pc)) {
            return false;
        }
    }
    return true;
}
/* split-source-end: 9c75a402679edca6 */
/* split-source: 71c87c9447dabcda */


bool msm5xxx_poc_ma3_ram_overlap_profile_valid(
    const MSM5xxxPOCMachineState *s, uint64_t ram_size)
{
    return s->memory_profile_enabled && s->audio_ma3 &&
           s->audio_base == 0x01400000 && s->audio_data_offset == 2 &&
           s->ram_base == 0x01000000 && ram_size == 0x00800000 &&
           !s->ram_reserved_size &&
           msm5xxx_poc_ma3_ram_overlap_sites_valid(s);
}
/* split-source-end: 71c87c9447dabcda */
/* split-source: f0a1bc23d00fb865 */


bool msm5xxx_poc_audio_write_owned(MSM5xxxPOCMachineState *s,
                                          hwaddr offset, uint64_t value,
                                          unsigned size)
{
    CPUState *cpu = current_cpu;
    CPUClass *cc;
    uint32_t pc = 0;
    bool in_vcpu;
    bool native_site;
    bool accepted = false;
    bool reject_telemetry = false;
    uint8_t selected_page = 0;
    uint8_t selected_index = 0;
    uint8_t selected_control = 0;

    if (size != 1 || offset > s->audio_data_offset) {
        return false;
    }
    in_vcpu = qemu_in_vcpu_thread() && cpu == CPU(s->cpu) && cpu->running &&
               cpu->neg.can_do_io;
    if (in_vcpu) {
        cc = CPU_GET_CLASS(cpu);
        pc = cc->get_pc(cpu) & ~1U;
        if (s->audio_shared_lcd && !msm5xxx_poc_mmio_access_pc(s, &pc)) {
            return false;
        }
    }
    native_site = in_vcpu && s->audio_sites_enabled &&
                  msm5xxx_poc_audio_site_owned(s, true, offset, pc);
    if (!native_site) {
        return false;
    }
    if (s->audio_ma5) {
        msm5xxx_ma_hw_bus(s->ma_hw, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL),
                           offset, size, value, true);
    }
    s->audio_backing[offset] = value;
    qemu_mutex_lock(&s->audio_core_lock);
    if (s->audio_ma2) {
        selected_page = s->ma2_audio.page;
        selected_index = s->ma2_audio.index;
        selected_control = s->ma2_audio.control;
    }
    if (s->audio_ma2 && !msm5xxx_ma2_rejected(&s->ma2_audio) && !offset) {
        s->audio_index = value;
        accepted = msm5xxx_ma2_index_write(&s->ma2_audio, value);
    } else if (s->audio_ma2 && !msm5xxx_ma2_rejected(&s->ma2_audio) &&
               offset == s->audio_data_offset) {
        if (s->ma2_audio.page == MSM5XXX_MA2_PAGE_REG0 &&
            s->ma2_audio.index < MSM5XXX_MA2_FM_FIFO_COUNT &&
            (s->audio_command_pending_count[s->ma2_audio.index] ||
             msm5xxx_ma2_fifo_occupancy(
                 &s->ma2_audio,
                 (MSM5xxxMA2Fifo)s->ma2_audio.index) >=
             msm5xxx_ma2_fifo_capacity(
                 (MSM5xxxMA2Fifo)s->ma2_audio.index))) {
            accepted = msm5xxx_poc_ma2_pending_push(
                s, s->ma2_audio.index, value
            );
            if (!accepted) {
                s->audio_stream_reject_code =
                    MSM5XXX_POC_AUDIO_REJECT_COMMAND_QUEUE;
                msm5xxx_poc_audio_pcm_cancel_watch(s);
                s->audio_stream_rejected = true;
                s->audio_stream_status_pending =
                    MSM5XXX_POC_AUDIO_STATUS_REJECTED;
            }
        } else {
            bool clear_fm =
                s->ma2_audio.page == MSM5XXX_MA2_PAGE_REG1 &&
                s->ma2_audio.index == MSM5XXX_MA2_FIFO_CONTROL &&
                (value & MSM5XXX_MA2_FM_FIFO_CLEAR);
            bool direct_register = selected_page == MSM5XXX_MA2_PAGE_REG0 &&
                                   selected_index >= 0xb0u &&
                                   (selected_index < 0xd0u || selected_index >= 0xe0u);
            bool prior_key = direct_register &&
                             s->ma2_audio.fm_channel[selected_index & 15u].key_on;

            if (s->ma2_pcm.active) {
                uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
                if (s->audio_pcm_enabled) qemu_mutex_lock(&s->audio_synth_lock);
                accepted = msm5xxx_poc_ma2_pcm_advance(s, now);
                if (s->audio_pcm_enabled) qemu_mutex_unlock(&s->audio_synth_lock);
                if (!accepted) {
                    qemu_mutex_unlock(&s->audio_core_lock);
                    return false;
                }
            }

            accepted = msm5xxx_ma2_data_write(&s->ma2_audio, value);
            if (accepted && s->ma_hw && !s->ma_hw_translate.failed) {
                msm5xxx_poc_ma_hw_translation_result(s,
                    msm5xxx_ma2_hw_after_write(&s->ma2_hw_translate,
                        &s->ma2_audio, msm5xxx_poc_ma_hw_time(s,
                            qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL)),
                        selected_page, selected_index, value, selected_control));
            }
            if (accepted && direct_register && s->audio_pcm_enabled) {
                qemu_mutex_lock(&s->audio_synth_lock);
                accepted = msm5xxx_poc_ma2_direct_update(s, selected_index, prior_key);
                qemu_mutex_unlock(&s->audio_synth_lock);
            }
            if (accepted && selected_page == MSM5XXX_MA2_PAGE_REG1 &&
                selected_index == MSM5XXX_MA2_CONTROL &&
                ((selected_control ^ value) & MSM5XXX_MA2_DIRECT_START)) {
                if (value & MSM5XXX_MA2_DIRECT_START) {
                    msm5xxx_ma2_pcm_start(&s->ma2_pcm,
                        qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL));
                } else {
                    s->ma2_pcm.active = false;
                }
            }
            if (accepted && selected_page == MSM5XXX_MA2_PAGE_REG1 &&
                selected_index == MSM5XXX_MA2_CONTROL &&
                (selected_control & MSM5XXX_MA2_ADPCM_START) &&
                !(value & (MSM5XXX_MA2_ADPCM_START | MSM5XXX_MA2_DIRECT_START))) {
                s->ma2_pcm.active = false;
            }
            if (accepted && selected_page == MSM5XXX_MA2_PAGE_REG1 &&
                selected_index == MSM5XXX_MA2_FIFO_CONTROL &&
                (value & MSM5XXX_MA2_ADPCM_SOFT_RESET)) {
                s->ma2_pcm.active = false;
            }
            if (accepted && msm5xxx_ma2_take_fm_stop(&s->ma2_audio) &&
                s->audio_pcm_enabled &&
                !msm5xxx_poc_ma2_synth_stop(s)) {
                accepted = false;
                s->audio_stream_reject_code =
                    MSM5XXX_POC_AUDIO_REJECT_SYNTH_EVENT;
                msm5xxx_poc_audio_pcm_cancel_watch(s);
                s->audio_stream_rejected = true;
                s->audio_stream_status_pending =
                    MSM5XXX_POC_AUDIO_STATUS_REJECTED;
            }
            if (accepted && clear_fm) {
                msm5xxx_poc_ma2_pending_clear(s);
            }
        }
    }
    if (!accepted && s->audio_ma2 &&
        msm5xxx_ma2_rejected(&s->ma2_audio)) {
        reject_telemetry = !s->audio_stream_rejected;
        s->audio_stream_reject_code =
            msm5xxx_ma2_reject_reason(&s->ma2_audio) |
            ((uint32_t)s->ma2_audio.fifo_count[0] << 8) |
            ((uint32_t)s->ma2_audio.fifo_count[1] << 16) |
            ((uint32_t)s->ma2_audio.fifo_count[2] << 24);
        msm5xxx_poc_audio_pcm_cancel_watch(s);
        s->audio_stream_rejected = true;
        s->audio_stream_status_pending =
            MSM5XXX_POC_AUDIO_STATUS_REJECTED;
    }
    qemu_mutex_unlock(&s->audio_core_lock);
    qemu_log_mask(LOG_UNIMP, "audio-bus MA2 write time=%" PRIu64
                  " port=%" PRIx64 " value=%02x ok=%u\n",
                  qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL), (uint64_t)offset,
                  (unsigned)value & 0xffu, accepted);
    if (accepted) {
        msm5xxx_poc_ma2_audio_kick(s);
        msm5xxx_poc_ma2_irq_update(s);
    }
    /* Native PCM already consumes these bytes. Mirroring each one through
     * the LCD channel only updates the optional Python diagnostic shadow. */
    if (!s->verification_lossless && accepted && s->audio_ma2 && s->audio_pcm_enabled &&
        s->audio_stream_chardev && offset == s->audio_data_offset &&
        selected_page == MSM5XXX_MA2_PAGE_REG0 &&
        selected_index == MSM5XXX_MA2_ADPCM_WAVE_DATA &&
        !s->audio_stream_rejected) {
        if (s->audio_wave_trace_dropped != UINT32_MAX) {
            s->audio_wave_trace_dropped++;
        }
        return true;
    }
    s->audio_stream_started = true;
    s->audio_stream_order++;
    if (reject_telemetry && s->lcd_trace_buffer) {
        msm5xxx_poc_lcd_stream_append(
            s, MSM5XXX_POC_AUDIO_REJECT_TELEMETRY, selected_control, pc,
            s->audio_stream_order,
            (uint32_t)offset | ((uint32_t)(value & UINT8_MAX) << 8) |
            ((uint32_t)selected_page << 16) |
            ((uint32_t)selected_index << 24));
    }
    if (s->audio_stream_rejected && !s->verification_lossless) {
        if (s->audio_stream_dropped != UINT32_MAX) {
            s->audio_stream_dropped++;
        }
        return true;
    }
    if (!s->lcd_trace_buffer || !msm5xxx_poc_lcd_stream_append(
            s, MSM5XXX_POC_AUDIO_STREAM_WRITE, size, pc,
            offset | ((value & UINT8_MAX) << 8),
            s->audio_stream_order)) {
        qemu_mutex_lock(&s->audio_core_lock);
        msm5xxx_poc_audio_pcm_cancel_watch(s);
        s->audio_stream_rejected = true;
        s->audio_stream_dropped = 1;
        s->audio_stream_status_pending = MSM5XXX_POC_AUDIO_STATUS_OVERFLOW;
        qemu_mutex_unlock(&s->audio_core_lock);
    }
    return true;
}
/* split-source-end: f0a1bc23d00fb865 */
/* split-source: 348e321e546952a9 */


bool msm5xxx_poc_audio_read_owned(MSM5xxxPOCMachineState *s,
                                         hwaddr offset, unsigned size,
                                         uint64_t *value)
{
    CPUState *cpu = current_cpu;
    CPUClass *cc;
    uint8_t data;
    uint32_t pc;

    if (size != 1 || offset != s->audio_data_offset || !s->audio_ma2 ||
        !qemu_in_vcpu_thread() || cpu != CPU(s->cpu) || !cpu->running ||
        !cpu->neg.can_do_io) {
        return false;
    }
    cc = CPU_GET_CLASS(cpu);
    pc = cc->get_pc(cpu) & ~1U;
    if (s->audio_shared_lcd && !msm5xxx_poc_mmio_access_pc(s, &pc)) {
        return false;
    }
    if (!s->audio_sites_enabled ||
        !msm5xxx_poc_audio_site_owned(s, false, offset, pc)) {
        return false;
    }
    if (s->audio_ma5) {
        msm5xxx_ma_hw_bus(s->ma_hw, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL),
                           offset, size, 0, false);
    }
    qemu_mutex_lock(&s->audio_core_lock);
    if (s->ma2_audio.page == MSM5XXX_MA2_PAGE_REG0 &&
        s->ma2_audio.index == MSM5XXX_MA2_STATUS1) {
        *value = (msm5xxx_ma2_status1(&s->ma2_audio) & 0xf0u) |
                 msm5xxx_poc_ma2_fifo_flags(s);
        qemu_log_mask(LOG_UNIMP, "audio-bus MA2 read time=%" PRIu64
                      " port=%" PRIx64 " value=%02x ok=1\n",
                      qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL), (uint64_t)offset,
                      (unsigned)*value);
        qemu_mutex_unlock(&s->audio_core_lock);
        return true;
    }
    if (s->ma2_audio.page == MSM5XXX_MA2_PAGE_REG0 &&
        s->ma2_audio.index <= MSM5XXX_MA2_ADPCM_WAVE_DATA) {
        qemu_mutex_unlock(&s->audio_core_lock);
        return false;
    }
    if (!msm5xxx_ma2_data_read(&s->ma2_audio, &data)) {
        if (msm5xxx_ma2_rejected(&s->ma2_audio)) {
            s->audio_stream_reject_code =
                msm5xxx_ma2_reject_reason(&s->ma2_audio) |
                ((uint32_t)s->ma2_audio.page << 8) |
                ((uint32_t)s->ma2_audio.index << 16) |
                ((uint32_t)s->ma2_audio.control << 24);
            msm5xxx_poc_audio_pcm_cancel_watch(s);
            s->audio_stream_rejected = true;
            s->audio_stream_status_pending =
                MSM5XXX_POC_AUDIO_STATUS_REJECTED;
        }
        qemu_mutex_unlock(&s->audio_core_lock);
        return false;
    }
    *value = data;
    qemu_log_mask(LOG_UNIMP, "audio-bus MA2 read time=%" PRIu64
                  " port=%" PRIx64 " value=%02x ok=1\n",
                  qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL), (uint64_t)offset, data);
    qemu_mutex_unlock(&s->audio_core_lock);
    return true;
}
/* split-source-end: 348e321e546952a9 */
/* split-source: 4bb47a1c74776030 */


static MemTxResult msm5xxx_poc_ma2_window_read(void *opaque, hwaddr offset,
                                               uint64_t *value, unsigned size,
                                               MemTxAttrs attrs)
{
    (void)attrs;
    return msm5xxx_poc_audio_read_owned(opaque, offset, size, value) ?
        MEMTX_OK : MEMTX_ERROR;
}
/* split-source-end: 4bb47a1c74776030 */
/* split-source: 2648739cd72114ba */


static MemTxResult msm5xxx_poc_ma2_window_write(void *opaque, hwaddr offset,
                                                uint64_t value, unsigned size,
                                                MemTxAttrs attrs)
{
    (void)attrs;
    return msm5xxx_poc_audio_write_owned(opaque, offset, value, size) ?
        MEMTX_OK : MEMTX_ERROR;
}
/* split-source-end: 2648739cd72114ba */
/* split-source: 074b8c9a8a80fafa */


const MemoryRegionOps msm5xxx_poc_ma2_window_ops = {
    .read_with_attrs = msm5xxx_poc_ma2_window_read,
    .write_with_attrs = msm5xxx_poc_ma2_window_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 1,
};
/* split-source-end: 074b8c9a8a80fafa */
/* split-source: 131ac5fac7c1c8af */


static uint64_t msm5xxx_poc_tone_read(void *opaque, hwaddr offset,
                                      unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t value = 0;

    if (s->tone_enabled) {
        msm5xxx_tone_read_register(&s->tone, offset, size, &value);
    }
    return value;
}
/* split-source-end: 131ac5fac7c1c8af */
/* split-source: 878fd68e55088dce */


static void msm5xxx_poc_tone_write(void *opaque, hwaddr offset,
                                   uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    unsigned channel = offset >= 20u ? 1u : 0u;
    MSM5xxxToneChannel *state;
    bool was_active;

    if (!s->tone_enabled || size != 1u || offset >= MSM5XXX_TONE_REGISTER_BYTES ||
        (offset & 3u)) {
        return;
    }
    qemu_mutex_lock(&s->audio_synth_lock);
    msm5xxx_tone_advance(&s->tone, now);
    was_active = msm5xxx_tone_active(&s->tone);
    msm5xxx_tone_write(&s->tone, offset, size, value);
    if (!was_active && msm5xxx_tone_active(&s->tone) &&
        !s->tone.ring_count) {
        msm5xxx_tone_resync(&s->tone);
    }
    s->tone_register_writes++;
    state = &s->tone.channel[channel];
    if (s->tone_log_enabled) {
        uint32_t frequency_millihz = state->enabled && state->period ?
            (uint32_t)(((uint64_t)state->clock_hz * 1000u +
                        state->period / 2u) / state->period) : 0u;
        qemu_log_mask(LOG_GUEST_ERROR,
            "tone write ns=%" PRIu64 " addr=%08x value=%02x ch=%u "
            "enabled=%u selector=%u period=%u q=%u freq_mHz=%u\n",
            now, 0x030006b8u + (unsigned)offset, (unsigned)value & 0xffu,
            channel, state->enabled, s->tone.registers[channel * 20u + 16u] & 0x3fu,
            state->period,
            (unsigned)s->tone.registers[channel * 20u] |
                ((unsigned)s->tone.registers[channel * 20u + 4u] << 8u),
            frequency_millihz);
    }
    if (state->enabled) {
        s->audio_output_started = true;
        if (s->audio_voice) {
            AUD_set_active_out(s->audio_voice, true);
        }
        if (s->tone_timer && s->audio_pcm_enabled) {
            timer_mod(s->tone_timer, now + 10000000u);
        }
    }
    qemu_mutex_unlock(&s->audio_synth_lock);
}
/* split-source-end: 878fd68e55088dce */
/* split-source: b1223a6f94b191f0 */


const MemoryRegionOps msm5xxx_poc_tone_ops = {
    .read = msm5xxx_poc_tone_read,
    .write = msm5xxx_poc_tone_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 1,
    .impl.min_access_size = 1,
    .impl.max_access_size = 1,
};
/* split-source-end: b1223a6f94b191f0 */
/* split-source: 7527fde5a9cdb4ca */


bool msm5xxx_poc_tone_source_sites_valid(MSM5xxxPOCMachineState *s)
{
    unsigned count = s->tone_source_site_count;

    if (!count) {
        return true;
    }
    if (!s->tone_enabled || (count != 10 && count != 12) ||
        s->primary_nor_size < 2) {
        return false;
    }
    for (unsigned i = 0; i < count; i++) {
        uint32_t site = s->tone_source_sites[i];

        if ((site & 1) || site > s->primary_nor_size - 2) {
            return false;
        }
        for (unsigned prior = 0; prior < i; prior++) {
            if (site == s->tone_source_sites[prior]) {
                return false;
            }
        }
    }
    return true;
}
/* split-source-end: 7527fde5a9cdb4ca */
/* split-source: 665be7ac09ca6c9d */


static bool msm5xxx_poc_tone_source_owns_write(
    MSM5xxxPOCMachineState *s, uint32_t pc, unsigned size, bool thumb)
{
    if (size != 1 || !thumb || !s->tone_source_site_count ||
        s->tone_source_site_count > ARRAY_SIZE(s->tone_source_sites)) {
        return false;
    }
    for (unsigned i = 0; i < s->tone_source_site_count; i++) {
        if (pc == s->tone_source_sites[i]) {
            return true;
        }
    }
    return false;
}
/* split-source-end: 665be7ac09ca6c9d */
/* split-source: f6f755633d9f98d3 */


static uint64_t msm5xxx_poc_tone_source_read(void *opaque, hwaddr offset,
                                           unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    return msm5xxx_poc_halfword_backing_read(s, 0x6b8 + offset, size);
}
/* split-source-end: f6f755633d9f98d3 */
/* split-source: c66e34889ce100c1 */


static void msm5xxx_poc_tone_source_write(void *opaque, hwaddr offset,
                                        uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    CPUState *cpu = current_cpu;

    /* Other accesses keep the original register backing and access width. */
    msm5xxx_poc_halfword_backing_write(s, 0x6b8 + offset, value, size);
    if (qemu_in_vcpu_thread() && cpu == CPU(s->cpu) && cpu->running &&
        cpu->neg.can_do_io && msm5xxx_poc_tone_source_owns_write(
            s, CPU_GET_CLASS(cpu)->get_pc(cpu) & ~1U, size, s->cpu->env.thumb)) {
        msm5xxx_poc_tone_write(s, offset, value, size);
    }
}
/* split-source-end: c66e34889ce100c1 */
/* split-source: 3cb00f6104bcc24b */


const MemoryRegionOps msm5xxx_poc_tone_source_ops = {
    .read = msm5xxx_poc_tone_source_read,
    .write = msm5xxx_poc_tone_source_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
    .valid.unaligned = true,
    .impl.min_access_size = 1,
    .impl.max_access_size = 4,
    .impl.unaligned = true,
};
/* split-source-end: 3cb00f6104bcc24b */
/* split-source: 8aff64f8c073861a */


void msm5xxx_poc_tone_tick(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    bool active;
    size_t buffered;

    if (!s->tone_enabled || !s->audio_synth_lock_initialized) {
        return;
    }
    qemu_mutex_lock(&s->audio_synth_lock);
    msm5xxx_tone_advance(&s->tone, now);
    active = msm5xxx_tone_active(&s->tone);
    buffered = s->tone.ring_count;
    qemu_mutex_unlock(&s->audio_synth_lock);

    if (s->audio_stream_chardev && !s->audio_stream_rejected) {
        qemu_mutex_lock(&s->audio_core_lock);
        qemu_mutex_lock(&s->audio_synth_lock);
        if (!active && s->tone.ring_count &&
            s->tone.ring_count < MSM5XXX_AUDIO_CHUNK_FRAMES) {
            msm5xxx_tone_fill_silence(
                &s->tone, MSM5XXX_AUDIO_CHUNK_FRAMES - s->tone.ring_count);
        }
        buffered = s->tone.ring_count;
        qemu_mutex_unlock(&s->audio_synth_lock);
        if (buffered >= MSM5XXX_AUDIO_CHUNK_FRAMES || (!active && buffered)) {
            s->audio_output_started = true;
            if (msm5xxx_poc_audio_pcm_flush(s) < 0) {
                s->audio_pcm_failed = true;
            }
        }
        qemu_mutex_unlock(&s->audio_core_lock);
        qemu_mutex_lock(&s->audio_synth_lock);
        buffered = s->tone.ring_count;
        qemu_mutex_unlock(&s->audio_synth_lock);
    }
    if (s->audio_pcm_enabled && (active || buffered)) {
        timer_mod(s->tone_timer, now + 10000000u);
    } else if (s->audio_voice) {
        AUD_set_active_out(s->audio_voice, false);
    }
}
/* split-source-end: 8aff64f8c073861a */
/* split-source: 693368c57145346e */


static bool msm5xxx_poc_audio_packet_gate(MSM5xxxPOCMachineState *s,
                                         hwaddr address, unsigned size,
                                         bool write)
{
    static const uint8_t shape[72] = {
        0x41,0x21,0xc9,0x04,0x00,0xb5,0x08,0x70,0,0,0,0,0x08,0xbc,0x18,0x47,
        0x41,0x20,0xc0,0x04,0x80,0xb5,0x07,0x78,0,0,0,0,0x38,0x1c,0x80,0xbc,
        0x08,0xbc,0x18,0x47,0x41,0x21,0xc9,0x04,0x00,0xb5,0x88,0x70,0,0,0,0,
        0x08,0xbc,0x18,0x47,0x41,0x20,0xc0,0x04,0x80,0xb5,0x87,0x78,0,0,0,0,
        0x38,0x1c,0x80,0xbc,0x08,0xbc,0x18,0x47,
    };
    static const unsigned calls[4] = {8, 24, 44, 60};
    CPUState *cpu = current_cpu;
    uint8_t code[sizeof(shape)], delay[2];
    uint32_t entry, pc, expected, target = 0;
    unsigned i;

    if (!s->audio_packet_begin ||
        (!s->audio_packet_sequence &&
         (s->audio_packet_begin < 6 || s->primary_nor_size < sizeof(shape) ||
          s->audio_packet_begin - 6 > s->primary_nor_size - sizeof(shape) ||
          (s->audio_packet_begin & 1))) || size != 1 ||
        (address != 0x02080000 && address != 0x02080002) ||
        !qemu_in_vcpu_thread() || cpu != CPU(s->cpu) || !cpu->running ||
        !cpu->neg.can_do_io || !s->cpu->env.thumb) {
        return false;
    }
    expected = s->audio_packet_begin + (address & 2 ? 0x24 : 0) +
               (write ? 0 : 0x10);
    pc = CPU_GET_CLASS(cpu)->get_pc(cpu);
    if ((pc & ~1U) != expected) {
        return false;
    }
    if (s->audio_packet_begin < 6 || s->primary_nor_size < sizeof(shape) ||
        s->audio_packet_begin - 6 > s->primary_nor_size - sizeof(shape) ||
        (s->audio_packet_begin & 1)) {
        goto reject;
    }
    entry = s->audio_packet_begin - 6;
    if (!msm5xxx_poc_audio_packet_nor(s, entry, code, sizeof(code))) {
        goto reject;
    }
    for (i = 0; i < ARRAY_SIZE(calls); i++) {
        unsigned offset = calls[i];
        uint16_t first = lduw_le_p(code + offset);
        uint16_t second = lduw_le_p(code + offset + 2);
        int32_t delta = ((first & 0x7ff) << 12) | ((second & 0x7ff) << 1);
        int64_t destination;

        if ((first & 0xf800) != 0xf000 || (second & 0xf800) != 0xf800) {
            goto reject;
        }
        if (delta & 0x400000) {
            delta -= 0x800000;
        }
        destination = (int64_t)entry + offset + 4 + delta;
        if (destination < 0 || destination > (int64_t)s->primary_nor_size - 2 ||
            (i && destination != target)) {
            goto reject;
        }
        target = destination;
        memset(code + offset, 0, 4);
    }
    if (memcmp(code, shape, sizeof(code)) ||
        !msm5xxx_poc_audio_packet_nor(s, target, delay, sizeof(delay)) ||
        lduw_le_p(delay) != 0x4770) {
        goto reject;
    }
    return true;
reject:
    if (s->audio_packet_sequence) {
        s->audio_packet_fault = true;
        s->audio_packet_ready = s->audio_packet_reset_armed = false;
        s->audio_packet_clear_armed = false;
        s->audio_packet_fifo_empty_known = false;
    }
    if (!s->audio_packet_gate_reported) {
        warn_report("experimental audio packet gate rejected: mapped wrapper "
                    "or delay mismatch; LCD fallback retained");
        s->audio_packet_gate_reported = true;
    }
    return false;
}
/* split-source-end: 693368c57145346e */
/* split-source: 953b4c23db187693 */


static void msm5xxx_poc_audio_packet_reject(MSM5xxxPOCMachineState *s,
                                           uint8_t value)
{
    s->audio_packet_fault = true;
    s->audio_packet_ready = s->audio_packet_reset_armed = false;
    s->audio_packet_clear_armed = false;
    s->audio_packet_fifo_empty_known = false;
    if (!s->audio_packet_reported) {
        warn_report("experimental audio packet rejected: index=%02x value=%02x "
                    "reason=%u address=%x registers=%u memory=%u; "
                    "renderer unavailable",
                    s->audio_packet_index, value, s->audio_packet_sink.reject,
                    s->audio_packet_sink.rejected_address,
                    s->audio_packet_sink.register_writes,
                    s->audio_packet_sink.memory_writes);
        s->audio_packet_reported = true;
    }
}
/* split-source-end: 953b4c23db187693 */
/* split-source: 382b3c4fc8cccb78 */


bool msm5xxx_poc_audio_packet_read(MSM5xxxPOCMachineState *s,
                                         hwaddr address, unsigned size,
                                         uint64_t *value)
{
    if (!msm5xxx_poc_audio_packet_gate(s, address, size, false)) {
        return false;
    }
    if (address & 2) {
        /* No query/result model: preserve backing and withdraw capacity. */
        msm5xxx_poc_audio_packet_reject(s, 0);
        return false;
    }
    /* Synchronous sink capacity, not FIFO timing or a completed query/result. */
    *value = !s->audio_packet_fault && !s->audio_packet_sink.reject &&
             (!s->audio_packet_sequence || s->audio_packet_ready) &&
             !(s->audio_packet_control & 0x80) ?
             1 | (s->audio_packet_fifo_empty_known ? 2 : 0) : 0;
    return true;
}
/* split-source-end: 382b3c4fc8cccb78 */
/* split-source: d9f8a7e585f51969 */


bool msm5xxx_poc_audio_packet_write(MSM5xxxPOCMachineState *s,
                                          hwaddr address, uint64_t value,
                                          unsigned size)
{
    uint8_t byte = value;
    uint8_t rising;
    unsigned writes;

    if (!msm5xxx_poc_audio_packet_gate(s, address, size, true)) {
        return false;
    }
    if (!(address & 2)) {
        if (s->audio_packet_clear_armed && (byte & 0x3f) != 4) {
            msm5xxx_poc_audio_packet_reject(s, byte);
            return true;
        }
        s->audio_packet_index = byte & 0x3f;
        return true; /* Selecting/restoring a command never resets framing. */
    }
    if (s->audio_packet_index == 4) {
        rising = byte & ~s->audio_packet_control;
        if (byte == 0x28 && s->audio_packet_clear_pulse) {
            if (!s->audio_packet_sequence || !s->audio_packet_ready ||
                s->audio_packet_clear_armed || s->audio_packet_reset_armed ||
                s->audio_packet_fault || s->audio_packet_sink.reject ||
                s->audio_packet_control || s->audio_packet_sink.packet.phase ||
                s->audio_packet_sink.sequence_pending_stage) {
                msm5xxx_poc_audio_packet_reject(s, byte);
                return true;
            }
            /* Closed aggregate pulse; no parser, timer or new empty knowledge. */
            s->audio_packet_clear_armed = true;
            s->audio_packet_ready = false;
            s->audio_packet_control = byte;
            return true;
        }
        if (byte & ~0xd3) {
            msm5xxx_poc_audio_packet_reject(s, byte);
            return true;
        }
        if (rising & 0x80) {
            s->audio_packet_clear_armed = false;
            msm5xxx_audio_packet_sink_reset(&s->audio_packet_sink);
            s->audio_packet_fault = false;
            /* Reset establishes empty; unsupported FIFO writes invalidate it. */
            s->audio_packet_fifo_empty_known = true;
            s->audio_packet_reported = false;
            s->audio_packet_mode = 0;
            s->audio_packet_init_valid = 0;
            memset(s->audio_packet_init, 0, sizeof(s->audio_packet_init));
            /* Reset defaults are unknown; invalid mirrors provide no readback. */
            s->audio_packet_control = byte;
            if (s->audio_packet_sequence) {
                s->audio_packet_reset_armed = true;
                s->audio_packet_ready = false;
            }
            return true; /* Full reset skips the new byte's low-bit mode. */
        }
        if (s->audio_packet_clear_armed) {
            if (byte || s->audio_packet_fault || s->audio_packet_sink.reject ||
                s->audio_packet_reset_armed || s->audio_packet_control != 0x28 ||
                s->audio_packet_sink.packet.phase ||
                s->audio_packet_sink.sequence_pending_stage) {
                msm5xxx_poc_audio_packet_reject(s, byte);
                return true;
            }
            s->audio_packet_clear_armed = false;
            s->audio_packet_control = 0;
            s->audio_packet_ready = true;
            return true;
        }
        if (s->audio_packet_sequence && (byte & 0x80)) {
            /* A repeated assertion is not a release edge. */
            s->audio_packet_control = byte;
            s->audio_packet_ready = false;
            return true;
        }
        if (s->audio_packet_sequence && s->audio_packet_reset_armed) {
            if (byte != 0) {
                msm5xxx_poc_audio_packet_reject(s, byte);
                return true;
            }
            s->audio_packet_reset_armed = false;
            s->audio_packet_ready = true;
        }
        if (rising & 0x50) {
            msm5xxx_audio_packet_reset(&s->audio_packet_sink.packet);
            if (s->audio_packet_sequence) {
                s->audio_packet_sink.sequence_pending_stage = 0;
                s->audio_packet_sink.sequence_pending_parameter = 0;
            }
        }
        s->audio_packet_mode = byte & 3;
        /* Repeated high control bits clear in the retained control mirror. */
        s->audio_packet_control = byte & ~(byte & s->audio_packet_control & 0xfc);
        return true;
    }
    if (s->audio_packet_fault || (s->audio_packet_control & 0x80)) {
        msm5xxx_poc_audio_packet_reject(s, byte);
        return true;
    }
    if (s->audio_packet_index == 5 || s->audio_packet_index == 6) {
        unsigned slot = s->audio_packet_index - 5;

        /* Raw banked initialization latches; no voice/query/render effect. */
        s->audio_packet_init[s->audio_packet_mode][slot] = byte;
        s->audio_packet_init_valid |= 1u << (2 * s->audio_packet_mode + slot);
        return true;
    }
    if (s->audio_packet_index != 2) {
        msm5xxx_poc_audio_packet_reject(s, byte);
        return true;
    }
    if (s->audio_packet_sequence && !s->audio_packet_ready) {
        msm5xxx_poc_audio_packet_reject(s, byte);
        return true;
    }
    writes = s->audio_packet_sink.register_writes;
    if (!(s->audio_packet_sequence ?
          msm5xxx_audio_packet_sink_feed_sequence(&s->audio_packet_sink, byte) :
          msm5xxx_audio_packet_sink_feed(&s->audio_packet_sink, byte))) {
        msm5xxx_poc_audio_packet_reject(s, byte);
    } else if (writes != s->audio_packet_sink.register_writes &&
               s->audio_packet_trace_count < 16) {
        /* Bounded diagnostic evidence of actual sink mutation, not PCM. */
        warn_report("experimental audio packet consumed: registers=%u "
                    "memory=%u; renderer unavailable",
                    s->audio_packet_sink.register_writes,
                    s->audio_packet_sink.memory_writes);
        s->audio_packet_trace_count++;
    }
    return true;
}
/* split-source-end: d9f8a7e585f51969 */
/* split-source: 117e300ace7dcada */


void msm5xxx_poc_audio_reset(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;
    bool warm_reset = s->audio_reset_initialized;
    bool core_locked = s->audio_core_lock_initialized;

    s->audio_reset_initialized = true;

    if (core_locked) {
        qemu_mutex_lock(&s->audio_core_lock);
    }
    if (s->ma2_audio_timer) {
        timer_del(s->ma2_audio_timer);
    }
    if (s->ma5_audio_timer) {
        timer_del(s->ma5_audio_timer);
    }
    if (s->tone_timer) {
        timer_del(s->tone_timer);
    }
    if (s->ma3_audio_timer) {
        timer_del(s->ma3_audio_timer);
    }
    if (s->audio_ma3) {
        msm5xxx_ma3_reset(&s->ma3_audio);
        s->ma3_bus_log_count = 0;
        msm5xxx_ma3_renderer_init(&s->ma3_renderer);
        msm5xxx_ma3_stream_init(&s->ma3_stream, msm5xxx_poc_ma3_stream_mix, s);
        s->ma3_gpio_pending[1] = 0;
        s->ma3_parent_pending = 0;
        s->ma3_gpio_irq_qualified = false;
        s->ma3_gpio_irq_level = false;
        s->ma3_gpio_irq_callback_seen = false;
        s->rex_irq_pending[1] &= ~0x2000;
    }
    if (s->audio_voice) {
        AUD_set_active_out(s->audio_voice, false);
    }
    if (s->verification_lossless && s->audio_stream_chardev &&
        s->audio_synth_lock_initialized && msm5xxx_poc_audio_pcm_flush(s) < 0) {
        error_report("verification audio reset flush failed");
        exit(EXIT_FAILURE);
    }
    msm5xxx_poc_audio_pcm_cancel_watch(s);
    s->audio_pcm_length = 0u;
    s->audio_pcm_offset = 0u;
    s->audio_pcm_failed = false;
    if (s->tone_enabled) {
        msm5xxx_tone_reset(&s->tone);
        s->tone_register_writes = 0;
    }
    s->audio_backend_pcm_length = 0u;
    s->audio_backend_pcm_offset = 0u;
    s->ma5_pcm_output_reported = false;
    s->ma5_pcm_resync_pending = false;
    s->ma5_pcm_timeline_gaps = 0;
    if (s->audio_synth_lock_initialized) {
        qemu_mutex_lock(&s->audio_synth_lock);
        s->verification_stream_drops += s->audio_synth.overflow_frames +
                                        s->ma5_pcm_output.dropped_frames;
        msm5xxx_audio_synth_reset(&s->audio_synth);
        if (s->ma5_pcm_initialized &&
            msm5xxx_ma5_pcm_output_reset(&s->ma5_pcm_output) !=
                MSM5XXX_MA5_PCM_OK) {
            s->ma5_pcm_output_failed = true;
        } else if (s->ma5_pcm_initialized) {
            s->ma5_pcm_output_failed = false;
        }
        s->audio_output_started = false;
        s->audio_stream_reset_epoch = s->ma5_pcm_initialized ?
            s->ma5_pcm_output.queue.epoch : s->audio_synth.epoch;
        qemu_mutex_unlock(&s->audio_synth_lock);
    } else {
        s->audio_output_started = false;
    }
    s->audio_index = 0;
    memset(s->audio_backing, 0, sizeof(s->audio_backing));
    memset(&s->audio_readback, 0, sizeof(s->audio_readback));
    if (s->ma5_byte_ns) {
        msm5xxx_ma5_device_init(&s->ma5_device, s->ma5_byte_ns);
        if (s->ma5_clki_hz) {
            msm5xxx_ma5_device_set_clock(&s->ma5_device, s->ma5_clki_hz);
        } else if (s->ma5_target_rate_hz) {
            msm5xxx_ma5_device_set_target_rate(&s->ma5_device,
                                               s->ma5_target_rate_hz);
        }
        if (s->ma5_wt_engine) {
            ma5_wt_engine_reset(s->ma5_wt_engine,
                                qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL));
        }
        s->ma5_commit_traces = 0;
        s->ma5_device.commit_sink = msm5xxx_poc_ma5_commit_consume;
        s->ma5_device.commit_opaque = s;
        qemu_log_mask(LOG_GUEST_ERROR, "MA5 commit reset\n");
    }
    memset(s->ma5_gpio_pending, 0, sizeof(s->ma5_gpio_pending));
    s->ma5_parent_pending = 0;
    s->ma5_irq_qualified = s->ma5_irq_level = false;
    s->ma5_irq_gate_status = 0;
    if (s->ma5_irq_configured) {
        msm5xxx_poc_rex_irq_update(s);
    }
    msm5xxx_audio_packet_sink_reset(&s->audio_packet_sink);
    s->audio_packet_index = s->audio_packet_control = 0;
    s->audio_packet_mode = s->audio_packet_init_valid = 0;
    memset(s->audio_packet_init, 0, sizeof(s->audio_packet_init));
    s->audio_packet_fault = s->audio_packet_reported = false;
    s->audio_packet_fifo_empty_known = false;
    s->audio_packet_ready = s->audio_packet_reset_armed = false;
    s->audio_packet_clear_armed = false;
    s->audio_packet_gate_reported = false;
    s->audio_packet_trace_count = 0;
    s->audio_readback_rejection_reported = false;
    s->audio_stream_order = 0;
    s->verification_stream_drops += s->audio_stream_dropped;
    s->audio_stream_dropped = 0;
    s->audio_wave_trace_dropped = 0;
    s->audio_stream_reject_code = 0;
    s->audio_stream_started = false;
    s->audio_stream_rejected = false;
    s->audio_stream_status_pending = s->ma5_pcm_output_failed ?
        MSM5XXX_POC_AUDIO_STATUS_REJECTED : warm_reset ?
        MSM5XXX_POC_AUDIO_STATUS_RESET :
        (s->audio_voice || s->audio_stream_chardev ?
         MSM5XXX_POC_AUDIO_STATUS_NATIVE : 0);
    s->audio_irq_asserted = false;
    s->audio_irq_gate_status = 0;
    s->audio_irq_assertions = 0;
    s->ma2_audio_events = 0;
    s->ma2_audio_gate_offs = 0;
    s->ma2_audio_ends = 0;
    s->ma2_audio_timer_rejected = false;
    if (core_locked) {
        msm5xxx_poc_ma2_pending_clear(s);
        msm5xxx_ma2_reset(&s->ma2_audio);
        memset(&s->ma2_pcm, 0, sizeof(s->ma2_pcm));
    } else {
        msm5xxx_poc_ma2_pending_clear(s);
    }
    if (core_locked) {
        qemu_mutex_unlock(&s->audio_core_lock);
    }
    msm5xxx_poc_ma_hw_reset(s);
    msm5xxx_poc_audio_stream_status(s);
}
/* split-source-end: 117e300ace7dcada */
/* split-source: 41ac82b37df7b8fc */


bool msm5xxx_poc_get_audio_pcm(Object *obj, Error **errp)
{
    return MSM5XXX_POC_MACHINE(obj)->audio_pcm_enabled;
}
/* split-source-end: 41ac82b37df7b8fc */
/* split-source: 4a0791560ed63d9c */


bool msm5xxx_poc_get_tone(Object *obj, Error **errp)
{
    return MSM5XXX_POC_MACHINE(obj)->tone_enabled;
}
/* split-source-end: 4a0791560ed63d9c */
/* split-source: 443ec7d14adbfc59 */


void msm5xxx_poc_set_tone(Object *obj, bool value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (s->tone_enabled || s->tone_timer) {
        error_setg(errp, "tone must be selected before machine realization");
        return;
    }
    s->tone_enabled = value;
}
/* split-source-end: 443ec7d14adbfc59 */
/* split-source: 1a0427a65be955a8 */


char *msm5xxx_poc_get_tone_write_sites(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    GString *result = g_string_new(NULL);

    for (unsigned i = 0; i < s->tone_source_site_count; i++) {
        g_string_append_printf(result, "%s%x", i ? ";" : "",
                               s->tone_source_sites[i]);
    }
    return g_string_free(result, false);
}
/* split-source-end: 1a0427a65be955a8 */
/* split-source: 067110e28aa952df */


void msm5xxx_poc_set_tone_write_sites(Object *obj, const char *value,
                                           Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint32_t sites[12];
    unsigned count = 0;
    char **fields;

    if (s->tone_timer) {
        error_setg(errp, "tone-write-sites must be selected before realization");
        return;
    }
    if (!value || !*value) {
        s->tone_source_site_count = 0;
        return;
    }
    fields = g_strsplit(value, ";", -1);
    for (unsigned i = 0; fields[i]; i++) {
        uint64_t site;
        const char *end;

        if (count == ARRAY_SIZE(sites) || !g_ascii_isxdigit(fields[i][0]) ||
            qemu_strtou64(fields[i], &end, 16, &site) < 0 || *end ||
            site > UINT32_MAX || (site & 1)) {
            goto invalid;
        }
        for (unsigned prior = 0; prior < count; prior++) {
            if (site == sites[prior]) {
                goto invalid;
            }
        }
        sites[count++] = site;
    }
    if (count != 10 && count != 12) {
        goto invalid;
    }
    memcpy(s->tone_source_sites, sites, count * sizeof(sites[0]));
    s->tone_source_site_count = count;
    g_strfreev(fields);
    return;
invalid:
    g_strfreev(fields);
    error_setg(errp, "tone-write-sites requires ten or twelve distinct Thumb PCs");
}
/* split-source-end: 067110e28aa952df */
/* split-source: 9c57ab26646d4bbd */


bool msm5xxx_poc_get_tone_log(Object *obj, Error **errp)
{
    return MSM5XXX_POC_MACHINE(obj)->tone_log_enabled;
}
/* split-source-end: 9c57ab26646d4bbd */
/* split-source: 151792e641f81678 */


void msm5xxx_poc_set_tone_log(Object *obj, bool value, Error **errp)
{
    MSM5XXX_POC_MACHINE(obj)->tone_log_enabled = value;
}
/* split-source-end: 151792e641f81678 */
/* split-source: c640e00a5b08ebb0 */


void msm5xxx_poc_set_audio_pcm(Object *obj, bool value, Error **errp)
{
    MSM5XXX_POC_MACHINE(obj)->audio_pcm_enabled = value;
}
/* split-source-end: c640e00a5b08ebb0 */
/* split-source: 66d03a3da1111f0d */


bool msm5xxx_poc_get_ma5_pcm_output(Object *obj, Error **errp)
{
    return MSM5XXX_POC_MACHINE(obj)->ma5_pcm_output_enabled;
}
/* split-source-end: 66d03a3da1111f0d */
/* split-source: 62cccd1f498250c9 */


void msm5xxx_poc_set_ma5_pcm_output(Object *obj, bool value, Error **errp)
{
    MSM5XXX_POC_MACHINE(obj)->ma5_pcm_output_enabled = value;
}
/* split-source-end: 62cccd1f498250c9 */
/* split-source: 0c561f7d89fc89ef */


bool msm5xxx_poc_get_audio_readback(Object *obj, Error **errp)
{
    return MSM5XXX_POC_MACHINE(obj)->experimental_audio_readback;
}
/* split-source-end: 0c561f7d89fc89ef */
/* split-source: f7c37a778bfbfdc0 */


void msm5xxx_poc_set_audio_readback(Object *obj, bool value, Error **errp)
{
    MSM5XXX_POC_MACHINE(obj)->experimental_audio_readback = value;
}
/* split-source-end: f7c37a778bfbfdc0 */
/* split-source: cd83f2baf3b39beb */


char *msm5xxx_poc_get_ma5_byte_ns(Object *obj, Error **errp)
{
    return g_strdup_printf("%" PRIu64,
                           MSM5XXX_POC_MACHINE(obj)->ma5_byte_ns);
}
/* split-source-end: cd83f2baf3b39beb */
/* split-source: adef5577a16b90ef */


void msm5xxx_poc_set_ma5_byte_ns(Object *obj, const char *value,
                                       Error **errp)
{
    const char *end;
    uint64_t period;

    if (!value || !g_ascii_isdigit(value[0]) ||
        qemu_strtou64(value, &end, 10, &period) < 0 || *end ||
        !period || period > 1000000000u) {
        error_setg(errp, "experimental-ma5-byte-ns requires 1..1000000000 ns");
        return;
    }
    MSM5XXX_POC_MACHINE(obj)->ma5_byte_ns = period;
}
/* split-source-end: adef5577a16b90ef */
/* split-source: e89c03274b20ae52 */


char *msm5xxx_poc_get_ma5_clki_hz(Object *obj, Error **errp)
{
    return g_strdup_printf("%" PRIu64,
                           MSM5XXX_POC_MACHINE(obj)->ma5_clki_hz);
}
/* split-source-end: e89c03274b20ae52 */
/* split-source: 917cee15c050d167 */


void msm5xxx_poc_set_ma5_clki_hz(Object *obj, const char *value,
                                      Error **errp)
{
    const char *end;
    uint64_t hz;

    if (!value || !g_ascii_isdigit(value[0]) ||
        qemu_strtou64(value, &end, 10, &hz) < 0 || *end ||
        !hz || hz > 1000000000u) {
        error_setg(errp, "experimental-ma5-clki-hz requires 1..1000000000 Hz");
        return;
    }
    MSM5XXX_POC_MACHINE(obj)->ma5_clki_hz = hz;
}
/* split-source-end: 917cee15c050d167 */
/* split-source: 1a0d5b79763f1158 */


char *msm5xxx_poc_get_ma5_target_rate_hz(Object *obj, Error **errp)
{
    return g_strdup_printf("%" PRIu64,
                           MSM5XXX_POC_MACHINE(obj)->ma5_target_rate_hz);
}
/* split-source-end: 1a0d5b79763f1158 */
/* split-source: 743a3bc2a96953bd */


void msm5xxx_poc_set_ma5_target_rate_hz(Object *obj, const char *value,
                                               Error **errp)
{
    const char *end;
    uint64_t hz;

    if (!value || !g_ascii_isdigit(value[0]) ||
        qemu_strtou64(value, &end, 10, &hz) < 0 || *end ||
        hz < 8000u || hz > 96000u) {
        error_setg(errp, "experimental-ma5-target-rate-hz requires 8000..96000 Hz");
        return;
    }
    MSM5XXX_POC_MACHINE(obj)->ma5_target_rate_hz = hz;
}
/* split-source-end: 743a3bc2a96953bd */
/* split-source: 730ccf91036c099f */


char *msm5xxx_poc_get_ma5_irq_route(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    GString *text = g_string_new("");

    if (s->ma5_irq_configured) {
        for (unsigned i = 0; i < MA5R_COUNT; i++) {
            g_string_append_printf(text, "%s%x", i ? ":" : "", s->ma5_irq_route[i]);
        }
    }
    return g_string_free(text, false);
}
/* split-source-end: 730ccf91036c099f */
/* split-source: bee5a50853683e8a */


void msm5xxx_poc_set_ma5_irq_route(Object *obj, const char *value,
                                         Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    g_auto(GStrv) parts = g_strsplit(value ? value : "", ":", -1);
    uint32_t r[MA5R_COUNT];

    if (g_strv_length(parts) != MA5R_COUNT) {
        error_setg(errp, "experimental-ma5-irq-route requires 18 hex fields");
        return;
    }
    for (unsigned i = 0; i < MA5R_COUNT; i++) {
        const char *end;
        uint64_t number;
        if (!g_ascii_isxdigit(parts[i][0]) ||
            qemu_strtou64(parts[i], &end, 16, &number) < 0 || *end ||
            number > UINT32_MAX) {
            error_setg(errp, "invalid experimental-ma5-irq-route field");
            return;
        }
        r[i] = number;
    }
    if (r[MA5R_PIN] >= 48 || r[MA5R_STATUS] != 0x03000c84 ||
        r[MA5R_ENABLE] != 0x03000c98 || !r[MA5R_MASK] ||
        r[MA5R_MASK] > 0x8000 || (r[MA5R_MASK] & (r[MA5R_MASK] - 1)) ||
        ((r[MA5R_TABLE] | r[MA5R_CALLBACKS] | r[MA5R_DESCRIPTOR] |
          r[MA5R_EXCEPTION_SLOT] | r[MA5R_CONTEXT]) & 3) ||
        ((r[MA5R_SHADOW] | r[MA5R_PRIORITY]) & 1) ||
        (!!r[MA5R_DEFERRED] != !!(r[MA5R_SELECT] && r[MA5R_OVERRIDE])) ||
        (!r[MA5R_DEFERRED] && (r[MA5R_SELECT] || r[MA5R_OVERRIDE])) ||
        (!r[MA5R_INSTALLED] && r[MA5R_DEFERRED])) {
        error_setg(errp, "MA5 IRQ route outside three-bank GPIO/parent class");
        return;
    }
    for (unsigned i = MA5R_GPIO_DISPATCH; i <= MA5R_DEFERRED; i++) {
        if (i == MA5R_EXCEPTION_SLOT || (i == MA5R_DEFERRED && !r[i])) {
            continue;
        }
        if (!(r[i] & 1) || r[i] >= 0x02000000) {
            error_setg(errp, "MA5 IRQ route requires bounded Thumb callbacks");
            return;
        }
    }
    memcpy(s->ma5_irq_route, r, sizeof(r));
    s->ma5_irq_configured = true;
}
/* split-source-end: bee5a50853683e8a */
/* split-source: 68d853737f8be46c */


char *msm5xxx_poc_get_audio_packet_bus(Object *obj, Error **errp)
{
    return g_strdup_printf("%x", MSM5XXX_POC_MACHINE(obj)->audio_packet_begin);
}
/* split-source-end: 68d853737f8be46c */
/* split-source: edaf95234870b9ff */


void msm5xxx_poc_set_audio_packet_bus(Object *obj, const char *value,
                                           Error **errp)
{
    const char *end;
    uint64_t begin;

    if (!value || !g_ascii_isxdigit(value[0]) ||
        qemu_strtou64(value, &end, 16, &begin) < 0 || *end ||
        begin > UINT32_MAX || (begin & 1) || (begin && begin < 6)) {
        error_setg(errp, "experimental-audio-packet-bus requires an even hex "
                   "wrapper access address, or 0 to disable");
        return;
    }
    MSM5XXX_POC_MACHINE(obj)->audio_packet_begin = begin;
}
/* split-source-end: edaf95234870b9ff */
/* split-source: 38b1655f57940aaf */


bool msm5xxx_poc_get_audio_packet_sequence(Object *obj, Error **errp)
{
    return MSM5XXX_POC_MACHINE(obj)->audio_packet_sequence;
}
/* split-source-end: 38b1655f57940aaf */
/* split-source: ba48eeb8cff94647 */


void msm5xxx_poc_set_audio_packet_sequence(Object *obj, bool value,
                                                Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    s->audio_packet_sequence = value;
    s->audio_packet_ready = s->audio_packet_reset_armed = false;
    s->audio_packet_clear_armed = false;
}
/* split-source-end: ba48eeb8cff94647 */
/* split-source: 18bec389b1345066 */


bool msm5xxx_poc_get_audio_packet_clear_pulse(Object *obj, Error **errp)
{
    return MSM5XXX_POC_MACHINE(obj)->audio_packet_clear_pulse;
}
/* split-source-end: 18bec389b1345066 */
/* split-source: 23aa17d7d2895c8c */


void msm5xxx_poc_set_audio_packet_clear_pulse(Object *obj, bool value,
                                                   Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    s->audio_packet_clear_pulse = value;
    s->audio_packet_clear_armed = false;
}
/* split-source-end: 23aa17d7d2895c8c */
/* split-source: 1f776e1d5821324b */


char *msm5xxx_poc_get_audio_stream_chardev(Object *obj, Error **errp)
{
    return g_strdup(MSM5XXX_POC_MACHINE(obj)->audio_stream_chardev);
}
/* split-source-end: 1f776e1d5821324b */
/* split-source: ebfc51d78e2a3483 */


void msm5xxx_poc_set_audio_stream_chardev(Object *obj,
                                                  const char *value,
                                                  Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    g_free(s->audio_stream_chardev);
    s->audio_stream_chardev = g_strdup(value);
}
/* split-source-end: ebfc51d78e2a3483 */
/* split-source: a7709f6df8bfcb7f */


char *msm5xxx_poc_get_audio_aperture(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    return s->audio_enabled ?
        g_strdup_printf("%x:%x:%s", s->audio_base, s->audio_data_offset,
                        s->audio_ma2 ? "ma2" :
                        s->audio_ma3 ? "ma3" :
                        s->audio_ma5 ? "ma5" : "opaque") :
        g_strdup("");
}
/* split-source-end: a7709f6df8bfcb7f */
/* split-source: 7ad60d0cedf940a8 */


void msm5xxx_poc_set_audio_aperture(Object *obj, const char *value,
                                            Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned base, data_offset;
    char family[7];
    char trailing;
    bool legacy, tagged, ma2, ma3, ma5, opaque;
    bool ma2_valid, ma3_valid, ma5_valid, opaque_valid;

    legacy = sscanf(value, "%x:%x%c", &base, &data_offset, &trailing) == 2;
    tagged = sscanf(value, "%x:%x:%6[a-z0-9]%c", &base, &data_offset,
                    family, &trailing) == 3;
    ma2 = legacy || (tagged && !strcmp(family, "ma2"));
    ma3 = tagged && !strcmp(family, "ma3");
    ma5 = tagged && !strcmp(family, "ma5");
    opaque = tagged && !strcmp(family, "opaque");
    ma2_valid = ma2 && base >= 0x02001000 && base <= 0x02ffff00 && data_offset == 2;
    /* New apertures require the explicit experimental device at realize. */
    ma5_valid = ma5 && base >= 0x02001000 && base <= 0x02ffff00 &&
                (data_offset == 2 || data_offset == 4 || data_offset == 128);
    ma3_valid = ma3 && base >= 0x01400000 && base <= 0x02ffff00 &&
                (data_offset == 2 || data_offset == 4 ||
                 (base == 0x02800000 && data_offset == 128));
    opaque_valid = opaque && base >= 0x02880000 && base <= 0x02ffff00 &&
                   data_offset == 2;
    if (!ma2_valid && !ma3_valid && !ma5_valid && !opaque_valid) {
        error_setg(errp,
                   "audio-aperture must be LCD-BASE:2[:ma2] or "
                   "02840000:2:ma5 or 02880000..02ffff00:2:opaque");
        return;
    }
    s->audio_base = base;
    s->audio_data_offset = data_offset;
    s->audio_ma2 = ma2;
    s->audio_ma3 = ma3;
    s->audio_ma5 = ma5;
    s->audio_enabled = true;
}
/* split-source-end: 7ad60d0cedf940a8 */
/* split-source: dbdefbf06ff7cda7 */


char *msm5xxx_poc_get_audio_irq_route(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    GString *text = g_string_new("");
    unsigned i;

    if (s->audio_irq_configured) {
        for (i = 0; i < 10; i++) {
            g_string_append_printf(text, "%s%x", i ? ":" : "", s->audio_irq_route[i]);
        }
    }
    if (s->audio_irq_configured && s->audio_irq_byte_count) {
        g_string_append(text, ":1");
    }
    return g_string_free(text, false);
}
/* split-source-end: dbdefbf06ff7cda7 */
/* split-source: 917e4faa9f9f8fd0 */


void msm5xxx_poc_set_audio_irq_route(Object *obj, const char *value,
                                            Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    g_auto(GStrv) parts = g_strsplit(value ? value : "", ":", -1);
    uint32_t r[10];
    unsigned i;

    unsigned count = g_strv_length(parts);

    if (count != 10 && count != 11) {
        error_setg(errp, "audio-irq-route requires ten fields and optional profile");
        return;
    }
    for (i = 0; i < 10; i++) {
        const char *end;
        uint64_t number;

        if (!g_ascii_isxdigit(parts[i][0]) ||
            qemu_strtou64(parts[i], &end, 16, &number) < 0 || *end || number > UINT32_MAX) {
            error_setg(errp, "invalid audio-irq-route field");
            return;
        }
        r[i] = number;
    }
    if (r[1] != 0x03000624 || r[2] != 0x0300062c ||
        !r[3] || r[3] > 0x8000 || (r[3] & (r[3] - 1)) ||
        (r[0] & 3) || (r[4] & 1) || (r[5] & 1) ||
        (r[6] & 1) || (r[7] & 3) || (r[8] & 3) || (r[9] & 1) ||
        r[6] >= 0x02000000 || r[9] >= 0x02000000) {
        error_setg(errp, "audio-irq-route outside supported descriptor class");
        return;
    }
    if (count == 11 && strcmp(parts[10], "1")) {
        error_setg(errp, "unsupported audio-irq-route profile");
        return;
    }
    memcpy(s->audio_irq_route, r, sizeof(r));
    s->audio_irq_byte_count = count == 11;
    s->audio_irq_configured = true;
}
/* split-source-end: 917e4faa9f9f8fd0 */
/* split-source: d3107b65b22773a1 */


char *msm5xxx_poc_get_audio_sites(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    GString *value;
    unsigned index;

    if (!s->audio_sites_enabled) {
        return g_strdup("");
    }
    value = g_string_new("");
    for (index = 0; index < s->audio_site_count; index++) {
        g_string_append_printf(value, "%s%c%x/%x", index ? ";" : "",
                               s->audio_site_write[index] ? 'w' : 'r',
                               s->audio_site_port[index],
                               s->audio_site_pc[index]);
    }
    return g_string_free(value, false);
}
/* split-source-end: d3107b65b22773a1 */
/* split-source: 2f4155ab147b061c */


void msm5xxx_poc_set_audio_sites(Object *obj, const char *value,
                                        Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    g_auto(GStrv) entries = NULL;
    bool writes[MSM5XXX_POC_AUDIO_MAX_SITES];
    uint8_t ports[MSM5XXX_POC_AUDIO_MAX_SITES];
    uint32_t pcs[MSM5XXX_POC_AUDIO_MAX_SITES];
    size_t count;
    size_t index;

    if (!value || !*value) {
        s->audio_site_count = 0;
        s->audio_sites_enabled = false;
        return;
    }
    entries = g_strsplit(value, ";", -1);
    count = g_strv_length(entries);
    if (!count || count > MSM5XXX_POC_AUDIO_MAX_SITES) {
        error_setg(errp, "audio-sites must contain 1..%u sites",
                   MSM5XXX_POC_AUDIO_MAX_SITES);
        return;
    }
    for (index = 0; index < count; index++) {
        const char *slash = strchr(entries[index], '/');
        const char *end;
        uint64_t port;
        uint64_t pc;
        size_t prior;
        bool write = entries[index][0] == 'w';

        if ((entries[index][0] != 'r' && !write) || !slash ||
            slash == entries[index] + 1 || !slash[1] ||
            !g_ascii_isxdigit(entries[index][1]) ||
            !g_ascii_isxdigit(slash[1]) ||
            qemu_strtou64(entries[index] + 1, &end, 16, &port) < 0 ||
            end != slash ||
            qemu_strtou64(slash + 1, &end, 16, &pc) < 0 || *end ||
            port >= MSM5XXX_POC_AUDIO_MAX_PORTS || pc > UINT32_MAX ||
            (pc & 1)) {
            error_setg(errp, "audio-sites must be [rw]PORT/PC;... even hex");
            return;
        }
        for (prior = 0; prior < index; prior++) {
            if (pcs[prior] == pc) {
                error_setg(errp, "audio-sites contains a duplicate site");
                return;
            }
        }
        writes[index] = write;
        ports[index] = (uint8_t)port;
        pcs[index] = (uint32_t)pc;
    }
    memcpy(s->audio_site_write, writes, count * sizeof(writes[0]));
    memcpy(s->audio_site_port, ports, count * sizeof(ports[0]));
    memcpy(s->audio_site_pc, pcs, count * sizeof(pcs[0]));
    s->audio_site_count = (unsigned)count;
    s->audio_sites_enabled = true;
}
/* split-source-end: 2f4155ab147b061c */

