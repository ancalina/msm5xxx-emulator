#include "msm5xxx-poc-internal.h"

static uint64_t msm5xxx_poc_sleep_counter_read(void *opaque, hwaddr offset,
                                               unsigned size);
static void msm5xxx_poc_sleep_counter_write(void *opaque, hwaddr offset,
                                            uint64_t value, unsigned size);
static uint64_t msm5xxx_poc_external_intel_probe_read(void *opaque,
                                                    hwaddr offset,
                                                    unsigned size);
static void msm5xxx_poc_external_intel_probe_write(void *opaque,
                                                  hwaddr offset,
                                                  uint64_t value,
                                                  unsigned size);
static void msm5xxx_poc_external_intel_reset(void *opaque);
static void msm5xxx_poc_mdocplus_persist(MSM5xxxPOCMachineState *s);
static uint64_t msm5xxx_poc_mdocplus_read(void *opaque, hwaddr offset,
                                          unsigned size);
static void msm5xxx_poc_mdocplus_write(void *opaque, hwaddr offset,
                                       uint64_t value, unsigned size);
static void msm5xxx_poc_mdocplus_reset(void *opaque);
static void msm5xxx_poc_mdocplus_init(MachineState *machine,
                                      MSM5xxxPOCMachineState *s, Error **errp);
static uint64_t msm5xxx_poc_companion_status_read(void *opaque, hwaddr offset,
                                                  unsigned size);
static void msm5xxx_poc_companion_status_write(void *opaque, hwaddr offset,
                                               uint64_t value, unsigned size);
static uint64_t msm5xxx_poc_companion_lane_read(void *opaque, hwaddr offset,
                                                unsigned size);
static void msm5xxx_poc_companion_lane_write(void *opaque, hwaddr offset,
                                             uint64_t value, unsigned size);
static void msm5xxx_poc_companion_reset(void *opaque);
static void msm5xxx_poc_companion_init(MachineState *machine,
                                       MSM5xxxPOCMachineState *s, Error **errp);
static void msm5xxx_poc_reset(void *opaque);
static uint64_t msm5xxx_poc_boot_upload_read(void *opaque, hwaddr offset,
                                           unsigned size);
static void msm5xxx_poc_boot_upload_write(void *opaque, hwaddr offset,
                                         uint64_t value, unsigned size);
static MemTxResult msm5xxx_poc_sio_dte_read(void *opaque, hwaddr offset,
                                            uint64_t *value, unsigned size,
                                            MemTxAttrs attrs);
static MemTxResult msm5xxx_poc_sio_dte_write(void *opaque, hwaddr offset,
                                             uint64_t value, unsigned size,
                                             MemTxAttrs attrs);
static MemTxResult msm5xxx_poc_boot_output_read(void *opaque, hwaddr offset,
                                                 uint64_t *value, unsigned size,
                                                 MemTxAttrs attrs);
static MemTxResult msm5xxx_poc_boot_output_write(void *opaque, hwaddr offset,
                                                  uint64_t value, unsigned size,
                                                  MemTxAttrs attrs);
static uint64_t msm5xxx_poc_boot_events_read(void *opaque, hwaddr offset,
                                             unsigned size);
static void msm5xxx_poc_boot_events_write(void *opaque, hwaddr offset,
                                          uint64_t value, unsigned size);
static uint64_t msm5xxx_poc_boot_power_key_read(void *opaque, hwaddr offset,
                                               unsigned size);
static void msm5xxx_poc_boot_power_key_write(void *opaque, hwaddr offset,
                                            uint64_t value, unsigned size);
static uint64_t msm5xxx_poc_boot_presence_read(void *opaque, hwaddr offset,
                                               unsigned size);
static void msm5xxx_poc_boot_presence_write(void *opaque, hwaddr offset,
                                            uint64_t value, unsigned size);
static uint64_t msm5xxx_poc_byte_dcs_read(void *opaque, hwaddr offset,
                                          unsigned size);
static void msm5xxx_poc_byte_dcs_write(void *opaque, hwaddr offset,
                                      uint64_t value, unsigned size);
static uint64_t msm5xxx_poc_boot_video_read(void *opaque, hwaddr offset,
                                           unsigned size);
static void msm5xxx_poc_boot_video_write(void *opaque, hwaddr offset,
                                         uint64_t value, unsigned size);
static void msm5xxx_poc_standalone_boot_events_reset(void *opaque);
static void msm5xxx_poc_signal_memory_reset(void *opaque);
static void msm5xxx_poc_signal_memory_init(MachineState *machine,
                                           MSM5xxxPOCMachineState *s);
static void msm5xxx_poc_a80_update(MSM5xxxPOCMachineState *s);
static void msm5xxx_poc_a80_sync(MSM5xxxPOCMachineState *s);
static void msm5xxx_poc_a80_tick(void *opaque);
static uint64_t msm5xxx_poc_a80_read(void *opaque, hwaddr offset,
                                    unsigned size);
static void msm5xxx_poc_a80_write(void *opaque, hwaddr offset,
                                 uint64_t value, unsigned size);
static uint64_t msm5xxx_poc_a80_arm_read(void *opaque, hwaddr offset,
                                        unsigned size);
static void msm5xxx_poc_a80_arm_write(void *opaque, hwaddr offset,
                                     uint64_t value, unsigned size);
static void msm5xxx_poc_a80_reset(void *opaque);
static void msm5xxx_poc_a80_init(MachineState *machine,
                                MSM5xxxPOCMachineState *s);
static uint64_t msm5xxx_poc_boot_keys_read(void *opaque, hwaddr offset,
                                             unsigned size);
static void msm5xxx_poc_boot_keys_write(void *opaque, hwaddr offset,
                                        uint64_t value, unsigned size);
static bool msm5xxx_poc_external_ram_overlaps(MSM5xxxPOCMachineState *s,
                                               uint32_t base,
                                               uint32_t size);
static void msm5xxx_poc_instance_init(Object *obj);
static void msm5xxx_poc_instance_finalize(Object *obj);
static void msm5xxx_poc_machine_register_types(void);
/* split-source: be916d12ce6f091f */


/* shortcut: the sleep routine only needs a nonzero wake count; the real
 * rate is unknown, so replace this once elapsed sleep time matters. */
static uint64_t msm5xxx_poc_sleep_counter_read(void *opaque, hwaddr offset,
                                               unsigned size)
{
    return 1;
}
/* split-source-end: be916d12ce6f091f */
/* split-source: f7f15aa1225ebe55 */


static void msm5xxx_poc_sleep_counter_write(void *opaque, hwaddr offset,
                                            uint64_t value, unsigned size)
{
}
/* split-source-end: f7f15aa1225ebe55 */
/* split-source: da67f56c6af437db */


static const MemoryRegionOps msm5xxx_poc_sleep_counter_ops = {
    .read = msm5xxx_poc_sleep_counter_read,
    .write = msm5xxx_poc_sleep_counter_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
};
/* split-source-end: da67f56c6af437db */
/* split-source: cb8cbce1930adf03 */


/* A00 SBI: queued address/data words, explicit START, W1C completion.
 * shortcut: synchronous PMIC transfers and a virtual ADC input; upgrade when
 * another source-qualified slave or timing-sensitive consumer is supported.
 */
/* The source driver has a separate four-byte identify aperture. Array reads
 * there remain boot ROM; the external filesystem array has its own backing.
 * shortcut: only this bounded identify aperture is proven; upgrade when the
 * physical chip-select decoder is recovered from another consumer.
 */
static uint64_t msm5xxx_poc_external_intel_probe_read(void *opaque,
                                                    hwaddr offset,
                                                    unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint16_t value;

    if (offset + size > 4) {
        return 0;
    }
    if (s->external_intel_id_mode) {
        value = s->external_intel_fields[4 + offset / 2];
        return size == 1 ? (value >> ((offset & 1) * 8)) & 0xff : value;
    }
    return msm5xxx_poc_backing_read(memory_region_get_ram_ptr(&s->nor),
                                    s->external_intel_fields[3] + offset, size);
}
/* split-source-end: cb8cbce1930adf03 */
/* split-source: 0613180a444ecbce */


static void msm5xxx_poc_external_intel_probe_write(void *opaque,
                                                  hwaddr offset,
                                                  uint64_t value,
                                                  unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (offset == 0 && size == 2) {
        if (value == 0x90) {
            s->external_intel_id_mode = true;
        } else if (value == 0xff) {
            s->external_intel_id_mode = false;
        }
    }
}
/* split-source-end: 0613180a444ecbce */
/* split-source: 29896d1066098d54 */


static const MemoryRegionOps msm5xxx_poc_external_intel_probe_ops = {
    .read = msm5xxx_poc_external_intel_probe_read,
    .write = msm5xxx_poc_external_intel_probe_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1, .valid.max_access_size = 2,
    .impl.min_access_size = 1, .impl.max_access_size = 2,
};
/* split-source-end: 29896d1066098d54 */
/* split-source: f47caefb9aff80d3 */


static void msm5xxx_poc_external_intel_reset(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;

    s->external_intel_id_mode = false;
}
/* split-source-end: f47caefb9aff80d3 */
/* split-source: ed2acbe240e8e4ef */


/* LRS1337: a separate bottom-boot chip without partition or lock commands. */
bool msm5xxx_poc_sharp_boot_block(const MSM5xxxPOCMachineState *s)
{
    return s->intel_x16_nor_id0 == 0xb0 && s->intel_x16_nor_id1 == 0xe1 &&
           s->intel_x16_nor_size == 0x200000 &&
           s->intel_x16_nor_sector_size == 0x2000;
}
/* split-source-end: ed2acbe240e8e4ef */
/* split-source: 1d115bde20259744 */


static const MemoryRegionOps msm5xxx_poc_ops = {
    .read = msm5xxx_poc_read,
    .write = msm5xxx_poc_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
    .impl.min_access_size = 1,
    .impl.max_access_size = 4,
};
/* split-source-end: 1d115bde20259744 */
/* split-source: ecc2cf5cb1599de3 */


static void msm5xxx_poc_mdocplus_persist(MSM5xxxPOCMachineState *s)
{
    size_t offset;
    size_t length;
    int ret;

    if (!msm5xxx_mdocplus_pending(&s->mdocplus, &offset, &length)) {
        return;
    }
    ret = blk_pwrite(s->mdocplus_blk, offset, length, s->mdocplus.staged, 0);
    if (ret < 0) {
        error_report("DiskOnChip Millennium Plus write failed: %s",
                     strerror(-ret));
    }
    msm5xxx_mdocplus_complete(&s->mdocplus, ret >= 0);
}
/* split-source-end: ecc2cf5cb1599de3 */
/* split-source: 7342193f3afc554c */


static uint64_t msm5xxx_poc_mdocplus_read(void *opaque, hwaddr offset,
                                          unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint64_t value = 0;
    unsigned i;

    for (i = 0; i < size; i++) {
        value |= (uint64_t)msm5xxx_mdocplus_read(&s->mdocplus, offset + i)
                 << (8 * i);
    }
    return value;
}
/* split-source-end: 7342193f3afc554c */
/* split-source: 74b5eba9d3888fdb */


static void msm5xxx_poc_mdocplus_write(void *opaque, hwaddr offset,
                                       uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    unsigned i;

    for (i = 0; i < size; i++) {
        msm5xxx_mdocplus_write(&s->mdocplus, offset + i, value >> (8 * i));
        msm5xxx_poc_mdocplus_persist(s);
    }
}
/* split-source-end: 74b5eba9d3888fdb */
/* split-source: 1d47f11efb36b087 */


static const MemoryRegionOps msm5xxx_poc_mdocplus_ops = {
    .read = msm5xxx_poc_mdocplus_read,
    .write = msm5xxx_poc_mdocplus_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = {
        .min_access_size = 1,
        .max_access_size = 4,
    },
    .impl = {
        .min_access_size = 1,
        .max_access_size = 4,
    },
};
/* split-source-end: 1d47f11efb36b087 */
/* split-source: b28415e2f6a7eb96 */


static void msm5xxx_poc_mdocplus_reset(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;

    msm5xxx_mdocplus_reset(&s->mdocplus);
}
/* split-source-end: b28415e2f6a7eb96 */
/* split-source: 538942395dcefca3 */


static void msm5xxx_poc_mdocplus_init(MachineState *machine,
                                      MSM5xxxPOCMachineState *s, Error **errp)
{
    MemoryRegionSection window;
    bool owned;
    int ret;

    if (!s->mdocplus_enabled) {
        return;
    }
    window = memory_region_find(get_system_memory(), s->mdocplus_base,
                                MSM5XXX_MDOCPLUS_WINDOW);
    /* An inferred RAM span may cover the chip select the firmware probes. */
    owned = window.mr != NULL &&
            (window.mr != machine->ram ||
             !int128_eq(window.size, int128_make64(MSM5XXX_MDOCPLUS_WINDOW)));
    memory_region_unref(window.mr);
    if (owned) {
        error_setg(errp, "mdocplus window overlaps an existing route");
        return;
    }
    s->mdocplus_blk = blk_by_name("msm5xxx-mdocplus");
    if (!s->mdocplus_blk) {
        error_setg(errp, "mdocplus requires a named raw backend");
        return;
    }
    blk_ref(s->mdocplus_blk);
    ret = blk_set_perm(s->mdocplus_blk,
                       BLK_PERM_CONSISTENT_READ | BLK_PERM_WRITE, 0, errp);
    if (ret < 0) {
        return;
    }
    if (blk_getlength(s->mdocplus_blk) != (int64_t)MSM5XXX_MDOCPLUS_RAW_BYTES) {
        error_setg(errp, "mdocplus backend must be %zu bytes",
                   MSM5XXX_MDOCPLUS_RAW_BYTES);
        return;
    }
    s->mdocplus_raw = g_malloc(MSM5XXX_MDOCPLUS_RAW_BYTES);
    ret = blk_pread(s->mdocplus_blk, 0, MSM5XXX_MDOCPLUS_RAW_BYTES,
                    s->mdocplus_raw, 0);
    if (ret < 0) {
        error_setg_errno(errp, -ret, "mdocplus initial read failed");
        return;
    }
    msm5xxx_mdocplus_init(&s->mdocplus, s->mdocplus_raw);
    memory_region_init_io(&s->mdocplus_io, OBJECT(machine),
                          &msm5xxx_poc_mdocplus_ops, s, "msm5xxx-poc.mdocplus",
                          MSM5XXX_MDOCPLUS_WINDOW);
    memory_region_add_subregion_overlap(get_system_memory(), s->mdocplus_base,
                                        &s->mdocplus_io, 2);
    qemu_register_reset(msm5xxx_poc_mdocplus_reset, s);
}
/* split-source-end: 538942395dcefca3 */
/* split-source: f58711441e54e8e7 */


static uint64_t msm5xxx_poc_companion_status_read(void *opaque, hwaddr offset,
                                                  unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    return msm5xxx_companion_status(&s->companion);
}
/* split-source-end: f58711441e54e8e7 */
/* split-source: edb58c1984f9ae40 */


static void msm5xxx_poc_companion_status_write(void *opaque, hwaddr offset,
                                               uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    msm5xxx_companion_lines(&s->companion, value);
}
/* split-source-end: edb58c1984f9ae40 */
/* split-source: 66fa186a8f0db0f1 */


static const MemoryRegionOps msm5xxx_poc_companion_status_ops = {
    .read = msm5xxx_poc_companion_status_read,
    .write = msm5xxx_poc_companion_status_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .impl = {
        .min_access_size = 1,
        .max_access_size = 1,
    },
};
/* split-source-end: 66fa186a8f0db0f1 */
/* split-source: 8dab4bb8e5b20ac4 */


static uint64_t msm5xxx_poc_companion_lane_read(void *opaque, hwaddr offset,
                                                unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (offset + MSM5XXX_COMPANION_LANE != MSM5XXX_COMPANION_RECEIVE) {
        return 0;
    }
    return (uint64_t)msm5xxx_companion_receive(&s->companion) << 8;
}
/* split-source-end: 8dab4bb8e5b20ac4 */
/* split-source: a9dbd1b7fe6d2185 */


static void msm5xxx_poc_companion_lane_write(void *opaque, hwaddr offset,
                                             uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint32_t port = offset + MSM5XXX_COMPANION_LANE;

    if (port == MSM5XXX_COMPANION_TRANSMIT) {
        msm5xxx_companion_transmit(&s->companion, value >> 8);
    }
    /* The panel decoder needs the commands in order with the pixel bytes. */
    msm5xxx_poc_lcd_trace_write(s, s->companion_base + port, value, size);
}
/* split-source-end: a9dbd1b7fe6d2185 */
/* split-source: 32c24a923262ff36 */


static const MemoryRegionOps msm5xxx_poc_companion_lane_ops = {
    .read = msm5xxx_poc_companion_lane_read,
    .write = msm5xxx_poc_companion_lane_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = {
        .min_access_size = 2,
        .max_access_size = 2,
    },
    .impl = {
        .min_access_size = 2,
        .max_access_size = 2,
    },
};
/* split-source-end: 32c24a923262ff36 */
/* split-source: 5ff5141569b4fb21 */


static void msm5xxx_poc_companion_reset(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;

    msm5xxx_companion_reset(&s->companion);
}
/* split-source-end: 5ff5141569b4fb21 */
/* split-source: 13b9da86744f1b96 */


static void msm5xxx_poc_companion_init(MachineState *machine,
                                       MSM5xxxPOCMachineState *s, Error **errp)
{
    MemoryRegionSection status;
    MemoryRegionSection lane;
    uint32_t lane_base = s->companion_base + MSM5XXX_COMPANION_LANE;
    bool free = false;
    unsigned i;

    if (!s->companion_base) {
        return;
    }
    status = memory_region_find(get_system_memory(), s->companion_status, 1);
    lane = memory_region_find(get_system_memory(), lane_base,
                              MSM5XXX_COMPANION_LANE_BYTES);
    /* Pixel bytes outside the lane keep the display window's write trace. */
    for (i = 0; i < MSM5XXX_POC_LCD_PORTS; i++) {
        free |= status.mr == &s->msm && lane.mr == &s->lcd[i] &&
                int128_eq(lane.size,
                          int128_make64(MSM5XXX_COMPANION_LANE_BYTES));
    }
    memory_region_unref(status.mr);
    memory_region_unref(lane.mr);
    if (!free) {
        error_setg(errp, "companion-link overlaps an existing route");
        return;
    }
    memory_region_init_io(&s->companion_status_io, OBJECT(machine),
                          &msm5xxx_poc_companion_status_ops, s,
                          "msm5xxx-poc.companion-status", 1);
    memory_region_add_subregion_overlap(get_system_memory(),
                                        s->companion_status,
                                        &s->companion_status_io, 1);
    memory_region_init_io(&s->companion_lane_io, OBJECT(machine),
                          &msm5xxx_poc_companion_lane_ops, s,
                          "msm5xxx-poc.companion-lane",
                          MSM5XXX_COMPANION_LANE_BYTES);
    memory_region_add_subregion_overlap(get_system_memory(), lane_base,
                                        &s->companion_lane_io, 1);
    qemu_register_reset(msm5xxx_poc_companion_reset, s);
}
/* split-source-end: 13b9da86744f1b96 */
/* split-source: 86db053dd6cfd54d */


static void msm5xxx_poc_reset(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;
    CPUARMState *env = &s->cpu->env;
    uint8_t *msm = memory_region_get_ram_ptr(&s->msm);
    CPUClass *cc = CPU_GET_CLASS(s->cpu);

    s->rex_fast_parked = false;
    s->rex_fast_parks = s->rex_fast_wakes = 0;
    if (s->rex_fast_probe) {
        timer_mod(s->rex_fast_probe,
                  qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 100000);
    }
    s->reset_callbacks++;
    s->last_reset_callback_pc = cc->get_pc(CPU(s->cpu));
    if (s->rex_irq_timer) {
        timer_del(s->rex_irq_timer);
    }
    if (s->search2_timer) {
        timer_del(s->search2_timer);
    }
    if (s->search1_timer) {
        timer_del(s->search1_timer);
    }
    if (s->decoder_init_timer) {
        timer_del(s->decoder_init_timer);
    }
    if (s->legacy_decoder_timer) {
        timer_del(s->legacy_decoder_timer);
        timer_del(s->legacy_roll_timer);
        s->legacy_clock_origin = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
        s->legacy_roll = 1;
        s->legacy_frame = 0;
        s->legacy_decoder_mode = s->legacy_decoder_cursor = 0;
        s->legacy_combiner = 0;
        memset(s->legacy_decoder_words, 0, sizeof(s->legacy_decoder_words));
        timer_mod(s->legacy_roll_timer, s->legacy_clock_origin +
                  msm5xxx_combiner_deadline(s->legacy_roll));
    }
    msm5xxx_poc_tx_init_cancel(s);
    s->tx_init_deadline = s->tx_init_fires = s->tx_init_cancels = 0;
    s->tx_frame_fires = s->tx_frame_overruns = 0;
    msm5xxx_access_init(&s->tx_access);
    s->tx_fifo_rejections = 0;
    s->tx_fifo_reject_reason = s->tx_fifo_reject_pc = 0;
    msm5xxx_paging_stream_init(&s->access_paging);
    s->access_ack_queued = s->access_ack_encoded = s->access_ack_rejections = 0;
    s->access_ack_resets = s->access_ack_reject_reason = 0;
    s->access_station_sequence = 0;
    s->access_response_blocked = false;
    s->decoder_init_active = s->decoder_init_done = false;
    s->decoder_init_mask = s->decoder_init_reject_reason = 0;
    s->decoder_sync_have_frame = s->combiner_position_latched = false;
    s->decoder_sync_epoch = s->decoder_sync_roll = s->decoder_sync_frames = 0;
    s->decoder_radio_tick = s->decoder_paging_frames = s->decoder_paging_bootstraps = 0;
    s->decoder_paging_started = false;
    s->decoder_sync_reads = s->decoder_sync_overruns = s->combiner_position_latches = 0;
    s->combiner_position_snapshot = 0;
    s->decoder_sync_cursor = 8;
    memset(s->decoder_sync_words, 0, sizeof(s->decoder_sync_words));
    s->decoder_traffic_count = s->decoder_traffic_reject_reason = 0;
    s->decoder_traffic_frames = s->decoder_traffic_reads = 0;
    s->decoder_traffic_crc_passes = s->decoder_traffic_crc_failures = 0;
    s->decoder_traffic_frame_rejections = 0;
    s->decoder_traffic_response_seen = false;
    memset(&s->decoder_traffic_response, 0, sizeof(s->decoder_traffic_response));
    s->decoder_traffic_acks = s->decoder_traffic_ack_rejections = 0;
    s->decoder_traffic_response_frames = 0;
    msm5xxx_poc_traffic_service_clear(s);
    s->traffic_service_requests = s->traffic_service_rejections = s->traffic_service_duplicates = 0;
    s->traffic_service_next_sequence = s->traffic_service_revision = 0;
    s->traffic_service_reject_reason = 0;
    memset(s->decoder_traffic_words, 0, sizeof(s->decoder_traffic_words));
    s->decoder_init_fires = s->decoder_init_rejections = 0;
    s->search1_active = s->search1_have_results = s->search1_rejected = false;
    s->search1_conditional = s->search1_config_valid = false;
    s->search1_config_known = false;
    memset(s->search1_verified_config,0,sizeof(s->search1_verified_config));
    s->search1_position = s->search1_pending_position = 0;
    s->search1_sub = s->search1_selector = 0;
    s->search1_submits = s->search1_completions = 0;
    s->search1_result_reads = s->search1_rejections = 0;
    s->search1_reject_reason = s->search1_reject_pc = 0;
    s->search1_reject_access = s->search1_reject_value = 0;
    s->search1_aborts = 0;
    memset(s->search1_packet, 0, sizeof(s->search1_packet));
    memset(s->search1_results, 0, sizeof(s->search1_results));
    memset(s->search1_pending_results, 0, sizeof(s->search1_pending_results));
    msm5xxx_fingers_reset(&s->fingers);
    s->finger_latches = s->finger_reads = s->finger_fallback_writes = 0;
    msm5xxx_search2_reset(&s->search2);
    s->search2_probe_done = s->search2_probe_rejected = false;
    s->search2_submits = s->search2_completions = s->search2_result_reads = 0;
    s->legacy_search_hits = 0;
    s->legacy_rf_shift = s->legacy_rf_integer = 0;
    s->legacy_rf_bits = s->legacy_rf_reference = 0;
    s->legacy_rf_integer_valid = s->legacy_rf_tuned = false;
    s->search2_rejections = 0;
    s->search2_reject_reason = s->search2_reject_pc = 0;
    s->search2_reject_value = s->search2_reject_expected_pc = 0;
    s->search2_position = s->search2_pending_position = 0;
    if (s->lcd_trace_timer) {
        timer_del(s->lcd_trace_timer);
    }
    s->value = 0;
    s->reads = 0;
    s->writes = 0;
    s->irq_level = false;
    memset(s->sbi_backing, 0, sizeof(s->sbi_backing));
    s->sbi_status = s->sbi_enabled ? MSM5XXX_POC_SBI_OBSERVING :
                                     MSM5XXX_POC_SBI_DISABLED;
    s->sbi_bootstrap_phase = 0;
    s->sbi_validation_phase = 0;
    s->sbi_control = 0;
    s->sbi_started = false;
    s->sbi_read_pending = false;
    s->sbi_read_full = false;
    s->sbi_board_adc_phase = 0;
    s->sbi_board_adc_selector = 0;
    s->sbi_board_adc_responses = 0;
    s->sbi_reads = 0;
    s->sbi_writes = 0;
    memset(s->dc0_backing, 0, sizeof(s->dc0_backing));
    s->dc0_board_adc_phase = 0;
    s->dc0_board_adc_responses = 0;
    memset(s->lcd029_backing, 0, sizeof(s->lcd029_backing));
    s->lcd029_reads = s->lcd029_writes = 0;
    memset(s->lcd_aperture_backing, 0,
           sizeof(s->lcd_aperture_backing));
    s->lcd_aperture_reads = 0;
    s->lcd_aperture_writes = 0;
    if (s->raw_nand_main_enabled) {
        msm5xxx_poc_raw_nand_controller_reset(s);
        s->raw_nand_reads = 0;
        s->raw_nand_writes = 0;
        s->raw_nand_rejections = 0;
    }
    memset(s->lcd_backing, 0, sizeof(s->lcd_backing));
    msm5xxx_poc_direct_lcd_reset(s);
    if (s->boot_upload_enabled && s->boot_upload.program) {
        msm5xxx_boot_upload_reset(&s->boot_upload);
    }
    s->uart2_tx_ready_backing = 0;
    memset(s->lcd_reads, 0, sizeof(s->lcd_reads));
    memset(s->lcd_writes, 0, sizeof(s->lcd_writes));
    msm5xxx_display_bridge_reset(s->display_bridge);
    s->lcd_trace_overflow = false;
    s->lcd_trace_count = 0;
    if (s->lcd_trace_backing) {
        memset(s->lcd_trace_backing, 0, MSM5XXX_POC_LCD_TRACE_SIZE);
    }
    if (s->lcd_trace_buffer && !s->display_bridge) {
        g_byte_array_set_size(s->lcd_trace_buffer, 0);
    }
    s->ready_status_backing = 0;
    s->ready_uart_csr = 0;
    s->ready_pulse_backing = 0;
    s->ready_control_backing = 0;
    s->ready_poll_status = s->ready_poll_enabled ?
        MSM5XXX_POC_READY_OBSERVING : MSM5XXX_POC_READY_DISABLED;
    s->ready_poll_active_entry = s->ready_poll_entry;
    s->ready_poll_phase = 0;
    s->ready_poll_first_icount = 0;
    s->ready_poll_reads = 0;
    s->ready_poll_cycles = 0;
    s->ready_poll_responses = 0;
    s->dmd_5500_pending = false;
    s->dmd_5500_starts = 0;
    s->dmd_5500_responses = 0;
    s->dmd_5500_rejections = 0;
    s->pause_timer_rejected = false;
    s->pause_timer_writes = 0;
    s->pause_timer_fallbacks = 0;
    s->pause_timer_added_ns = 0;
    s->board_status_input_backing =
        s->board_status_input_level & s->board_status_input_mask;
    msm5xxx_poc_matrix_row734_reset(s);
    s->matrix_input_backing = s->matrix_input_reset;
    /* Host contacts and chardev frames survive guest reset. */
    s->matrix_input_host_events = 0;
    s->matrix_input_active_reads = 0;
    s->matrix_input_rejections = 0;
    msm5xxx_poc_audio_reset(s);
    memset(s->rex_irq_backing, 0, sizeof(s->rex_irq_backing));
    s->rex_irq_arm_backing = 0;
    memset(s->rex_irq_pending, 0, sizeof(s->rex_irq_pending));
    s->rex_irq_armed = (s->rex_irq_enabled && s->rex_irq_c80 &&
                        !s->rex_irq_read_consume && !s->rex_irq_arm_address);
    s->rex_irq_level = false;
    s->rex_irq_route_active = false;
    s->rex_idle_seen = false;
    s->rex_idle_gate_pc = 0;
    s->rex_irq_gate_status = s->rex_irq_c80 ?
        MSM5XXX_POC_REX_GATE_VECTOR_WAIT : MSM5XXX_POC_REX_GATE_DISABLED;
    s->rex_irq_next = 0;
    s->rex_irq_ticks = 0;
    s->rex_irq_assertions = 0;
    s->rex_irq_gate_attempts = 0;
    s->rex_irq_acks = 0;
    if (s->eeprom_gpio_enabled) {
        I2CBus *bus = s->eeprom_i2c.bus;

        if (s->eeprom_i2c.state != STOPPED &&
            s->eeprom_i2c.current_addr >= 0) {
            i2c_end_transfer(bus);
        }
        memset(s->eeprom_gpio_backing, 0,
               sizeof(s->eeprom_gpio_backing));
        memset(&s->eeprom_i2c, 0, sizeof(s->eeprom_i2c));
        bitbang_i2c_init(&s->eeprom_i2c, bus);
        s->eeprom_i2c.state = STOPPED;
        s->eeprom_i2c.current_addr = -1;
        s->eeprom_sda = 1;
    }
    if (s->spi_nv_timer) {
        msm5xxx_poc_spi_nv_reset(s);
    }
    msm5xxx_poc_boot_keysense_reset(s);
    if (s->memory_profile_enabled) {
        memset(msm, 0, MSM5XXX_POC_MSM_SIZE);
        cpu_reset(CPU(s->cpu));
        cpsr_write(env, 0xd3, 0xffffffff, CPSRWriteByGDBStub);
        env->regs[13] = s->initial_sp;
        msm[0x694] = 0x10;
        msm[0x720] = 0xff;
        msm[0x721] = 0xff;
        msm[0x724] = 0xff;
        msm[0x725] = 0xff;
        msm[0x72c] = 0x14;
        msm[0x7ac] = 0x57;
        msm[0xc1c] = 0xff;
    }
    if (s->eeprom_gpio_enabled) {
        memcpy(s->eeprom_gpio_backing,
               msm + s->eeprom_gpio_base - MSM5XXX_POC_MSM_BASE,
               sizeof(s->eeprom_gpio_backing));
        msm5xxx_poc_eeprom_gpio_update(s);
    }
    qemu_set_irq(s->cpu_irq, 0);
    qemu_set_irq(s->cpu_fiq, 0);
    if (s->rex_irq_armed) {
        s->rex_irq_next = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) +
                          s->rex_irq_interval;
        msm5xxx_poc_rex_irq_schedule(s);
    }
    if (s->lcd_trace_timer) {
        msm5xxx_poc_audio_stream_status(s);
        timer_mod(s->lcd_trace_timer,
                  qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + 33);
    }
    MSM5XXX_POC_FOR_EACH_BLOCK(block) {
        if (block->reset) {
            block->reset(s);
        }
    }
}
/* split-source-end: 86db053dd6cfd54d */
/* split-source: 631ff07e98b7504e */


static uint64_t msm5xxx_poc_boot_upload_read(void *opaque, hwaddr offset,
                                           unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    return msm5xxx_boot_upload_read(&s->boot_upload, offset);
}
/* split-source-end: 631ff07e98b7504e */
/* split-source: 0429d647aef852ba */


static void msm5xxx_poc_boot_upload_write(void *opaque, hwaddr offset,
                                         uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    msm5xxx_boot_upload_write(&s->boot_upload, offset, value);
}
/* split-source-end: 0429d647aef852ba */
/* split-source: f0a2b22d7ddae80e */


static const MemoryRegionOps msm5xxx_poc_boot_upload_ops = {
    .read = msm5xxx_poc_boot_upload_read,
    .write = msm5xxx_poc_boot_upload_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 1 },
    .impl = { .min_access_size = 1, .max_access_size = 1 },
};
/* split-source-end: f0a2b22d7ddae80e */
/* split-source: 175513d4e2713dcc */


/* Overlay one input byte while forwarding every access to its original owner. */
static MemTxResult msm5xxx_poc_sio_dte_read(void *opaque, hwaddr offset,
                                            uint64_t *value, unsigned size,
                                            MemTxAttrs attrs)
{
    MSM5xxxPOCMachineState *s = opaque;
    MemTxResult result = MEMTX_OK;

    if (memory_region_is_ram(s->sio_dte_source)) {
        *value = ((uint8_t *)memory_region_get_ram_ptr(s->sio_dte_source))
            [s->sio_dte_source_offset + offset];
    } else {
        result = memory_region_dispatch_read(s->sio_dte_source,
            s->sio_dte_source_offset + offset, value, MO_8, attrs);
    }
    if (result == MEMTX_OK) {
        *value = msm5xxx_poc_gpio_input_merge(s, s->sio_dte_address + offset,
                                             *value, size);
    }
    return result;
}
/* split-source-end: 175513d4e2713dcc */
/* split-source: 113fef9b9b9ed246 */


static MemTxResult msm5xxx_poc_sio_dte_write(void *opaque, hwaddr offset,
                                             uint64_t value, unsigned size,
                                             MemTxAttrs attrs)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (memory_region_is_ram(s->sio_dte_source)) {
        ((uint8_t *)memory_region_get_ram_ptr(s->sio_dte_source))
            [s->sio_dte_source_offset + offset] = value;
        memory_region_set_dirty(s->sio_dte_source,
                                s->sio_dte_source_offset + offset, 1);
        return MEMTX_OK;
    }
    return memory_region_dispatch_write(s->sio_dte_source,
        s->sio_dte_source_offset + offset, value, MO_8, attrs);
}
/* split-source-end: 113fef9b9b9ed246 */
/* split-source: 513515ad752dc9a5 */


static const MemoryRegionOps msm5xxx_poc_sio_dte_ops = {
    .read_with_attrs = msm5xxx_poc_sio_dte_read,
    .write_with_attrs = msm5xxx_poc_sio_dte_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 1 },
    .impl = { .min_access_size = 1, .max_access_size = 1 },
};
/* split-source-end: 513515ad752dc9a5 */
/* split-source: 5cf777d0c568e18d */


/* shortcut: output readback is unknown; upgrade when register semantics are established. */
static MemTxResult msm5xxx_poc_boot_output_read(void *opaque, hwaddr offset,
                                                 uint64_t *value, unsigned size,
                                                 MemTxAttrs attrs)
{
    (void)opaque;
    (void)offset;
    (void)value;
    (void)size;
    (void)attrs;
    return MEMTX_DECODE_ERROR;
}
/* split-source-end: 5cf777d0c568e18d */
/* split-source: ee5fcde7a81f926a */


static MemTxResult msm5xxx_poc_boot_output_write(void *opaque, hwaddr offset,
                                                  uint64_t value, unsigned size,
                                                  MemTxAttrs attrs)
{
    uint32_t *output = opaque;

    (void)offset;
    (void)attrs;
    *output = size == 2 ? (uint16_t)value : (uint32_t)value;
    return MEMTX_OK;
}
/* split-source-end: ee5fcde7a81f926a */
/* split-source: c841e1ba97b1d1a6 */


static const MemoryRegionOps msm5xxx_poc_boot_output_16_ops = {
    .read_with_attrs = msm5xxx_poc_boot_output_read,
    .write_with_attrs = msm5xxx_poc_boot_output_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 2, .max_access_size = 2 },
    .impl = { .min_access_size = 2, .max_access_size = 2 },
};
/* split-source-end: c841e1ba97b1d1a6 */
/* split-source: 702f5eb9af35fea0 */


static const MemoryRegionOps msm5xxx_poc_boot_output_32_ops = {
    .read_with_attrs = msm5xxx_poc_boot_output_read,
    .write_with_attrs = msm5xxx_poc_boot_output_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 4, .max_access_size = 4 },
    .impl = { .min_access_size = 4, .max_access_size = 4 },
};
/* split-source-end: 702f5eb9af35fea0 */
/* split-source: 3008db8cd71c7132 */


static uint64_t msm5xxx_poc_boot_events_read(void *opaque, hwaddr offset,
                                             unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint64_t result = 0;
    unsigned i;

    if (!size || size > 4 || offset > sizeof(s->boot_events_backing) ||
        size > sizeof(s->boot_events_backing) - offset) {
        return 0;
    }
    if (s->boot_rex_timer && offset == 0x1b34 && size == 4) {
        return (uint32_t)msm5xxx_poc_boot_rex_ticks();
    }
    if (s->boot_sbi_fifo && size == 4 && offset >= 0x1200 && offset < 0x1280) {
        unsigned channel = (offset - 0x1200) / 0x40;
        unsigned reg = offset & 0x3f;
        if (reg == 0x18) {
            return (msm5xxx_poc_backing_read(s->boot_events_backing, offset, 4) & ~4u) |
                   (s->boot_sbi_channel[channel].full ? 4 : 0);
        }
        if (reg == 0x20) {
            return s->boot_sbi_channel[channel].received;
        }
        if (reg == 0x24 || reg == 0x28) {
            return 0; /* Admitted producers submit one byte per transfer. */
        }
        if (reg == 0x2c) {
            return s->boot_sbi_channel[channel].done;
        }
    }
    for (i = 0; i < size; i++) {
        hwaddr at = offset + i;
        uint8_t value = s->boot_events_backing[at];

        hwaddr pending = s->boot_nand_word ? 0x950 : 0xc84;

        if (s->boot_legacy_clock && at >= 0xc80 && at < 0xc84) {
            value = 0;
        } else if (s->boot_legacy_clock && at == 0x75c) {
            /* shortcut: chip revision is unverified; upgrade with board identification. */
            value = 0xe0;
        } else if (s->boot_legacy_clock && at == 0x75f) {
            value = 0x10; /* Power-on reason. */
        } else if ((s->mdsp_mailbox || s->boot_rex_timer) && at >= 0x94c && at < 0x950) {
            uint32_t owned = s->mdsp_irq_mask |
                (s->boot_rex_timer ? UINT32_C(0x40000000) : 0);
            uint32_t pending = s->mdsp_pending |
                (s->boot_rex_pending ? UINT32_C(0x40000000) : 0);
            value = (value & ~(owned >> (8 * (at - 0x94c)))) |
                    (pending >> (8 * (at - 0x94c)));
        } else if (at >= pending && at < pending + 4) {
            value = s->boot_nand.pending >> (8 * (at - pending));

        } else if (!s->boot_nand_word &&
                   ((at >= 0xf14 && at < 0xf18) ||
                    (at >= 0xe94 && at < 0xe98))) {
            value = (at == 0xf14 || at == 0xe94) ? 8 : 0;
        } else if (s->boot_nand_word && (s->boot_nand_peripherals & 2) &&
                   ((at >= 0x1408 && at < 0x140c) ||
                    (at >= 0x1508 && at < 0x150c))) {
            value = (at == 0x1408 || at == 0x1508) ? 8 : 0;
        }
        result |= (uint64_t)value << (8 * i);
    }
    return result;
}
/* split-source-end: 3008db8cd71c7132 */
/* split-source: ef54ebea9dccfb79 */


static void msm5xxx_poc_boot_events_write(void *opaque, hwaddr offset,
                                          uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    unsigned i;

    if (!size || size > 4 || offset > sizeof(s->boot_events_backing) ||
        size > sizeof(s->boot_events_backing) - offset) {
        return;
    }
    for (i = 0; i < size; i++) {
        hwaddr at = offset + i;
        uint8_t byte = value >> (8 * i);

        hwaddr acknowledge = s->boot_nand_word ? 0x904 : 0xc84;

        if ((s->mdsp_mailbox || s->boot_rex_timer) && at >= 0x900 && at < 0x904) {
            uint32_t acknowledge_bits = (uint32_t)byte << (8 * (at - 0x900));
            s->mdsp_pending &= ~acknowledge_bits;
            if (acknowledge_bits & UINT32_C(0x40000000)) {
                s->boot_rex_pending = false;
            }
        } else if (at >= acknowledge && at < acknowledge + 4) {
            msm5xxx_boot_nand_irq_ack(&s->boot_nand,
                                      (uint32_t)byte << (8 * (at - acknowledge)));
        } else {
            s->boot_events_backing[at] = byte;
        }
    }
    if (s->boot_sbi_fifo && size == 4 && offset >= 0x1200 && offset < 0x1280) {
        unsigned channel = (offset - 0x1200) / 0x40;
        unsigned reg = offset & 0x3f;
        typeof(s->boot_sbi_channel[0]) *bus = &s->boot_sbi_channel[channel];
        if (reg == 0x0c) {
            if (bus->full || value > UINT16_MAX) {
                bus->rejected = true;
            } else {
                bus->command = value;
                bus->full = true;
            }
        } else if (reg == 0x2c && !value) {
            bus->done = false;
        } else if (reg == 0x10) {
            if (!bus->start && (value & 1) && !bus->rejected) {
                unsigned slave = msm5xxx_poc_backing_read(s->boot_events_backing,
                    0x1204 + channel * 0x40, 4) & 63;
                unsigned address = (bus->command >> 8) & 127;
                if (bus->full) {
                    if (bus->command & 0x8000) {
                        bus->received = s->boot_sbi_registers[channel][slave][address];
                    } else {
                        s->boot_sbi_registers[channel][slave][address] = bus->command;
                    }
                }
                bus->full = false;
                bus->done = true;
            }
            bus->start = value & 1;
        }
    }
    if (s->boot_rex_timer && offset == 0x1d08 && size == 4) {
        msm5xxx_poc_boot_rex_schedule(s, value);
    }
    if (s->boot_legacy_services && offset == 0xc98 && size == 4 &&
        (value & UINT32_C(0x800)) && !s->boot_legacy_key_armed) {
        /* shortcut: initial power-key assertion follows interrupt enable by 300 ms;
         * upgrade when host power-key wiring and timing are modelled. */
        s->boot_legacy_key_armed = true;
        timer_mod(s->boot_legacy_key_deadline,
                  qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 300000000);
    }
    if (s->mdsp_mailbox || s->boot_rex_timer || s->boot_legacy_clock) {
        msm5xxx_poc_boot_events_irq(s);
    }
}
/* split-source-end: ef54ebea9dccfb79 */
/* split-source: c37f4989c0f8eeef */


/* Independently source-bound external GPIO inputs: End/Power released and
 * inactive RTC-wake indication. The boot loader derives reason5 from the
 * selected active-low input; other bits retain original control backing. */
static uint64_t msm5xxx_poc_boot_power_key_read(void *opaque, hwaddr offset,
                                               unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    if (!size || size > 4 || offset >= 4 || size > 4 - offset) {
        return 0;
    }
    uint32_t levels = (s->boot_power_key ? 4u : 0) | s->boot_wake_input;
    return msm5xxx_poc_backing_read(s->boot_power_key_backing, offset, size) |
           (levels >> (8 * offset));
}
/* split-source-end: c37f4989c0f8eeef */
/* split-source: cffefc92fe2a642d */


static void msm5xxx_poc_boot_power_key_write(void *opaque, hwaddr offset,
                                            uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    if (!size || size > 4 || offset >= 4 || size > 4 - offset) {
        return;
    }
    msm5xxx_poc_backing_write(s->boot_power_key_backing, offset, value, size);
}
/* split-source-end: cffefc92fe2a642d */
/* split-source: 091839aa5efc6a16 */


static const MemoryRegionOps msm5xxx_poc_boot_power_key_ops = {
    .read = msm5xxx_poc_boot_power_key_read,
    .write = msm5xxx_poc_boot_power_key_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
};
/* split-source-end: 091839aa5efc6a16 */
/* split-source: fabc1f49cc13b1fc */


static uint64_t msm5xxx_poc_boot_presence_read(void *opaque, hwaddr offset,
                                               unsigned size)
{
    return offset ? 0 : 0x1f;
}
/* split-source-end: fabc1f49cc13b1fc */
/* split-source: 39c4ceb0861781cf */


static void msm5xxx_poc_boot_presence_write(void *opaque, hwaddr offset,
                                            uint64_t value, unsigned size)
{
}
/* split-source-end: 39c4ceb0861781cf */
/* split-source: 6ea95adf59f4c7ad */


/* Byte-wide DCS controller: command and data are separate chip selects. */
static uint64_t msm5xxx_poc_byte_dcs_read(void *opaque, hwaddr offset,
                                          unsigned size)
{
    return 0;
}
/* split-source-end: 6ea95adf59f4c7ad */
/* split-source: 0bef09c2999c566e */


static void msm5xxx_poc_byte_dcs_write(void *opaque, hwaddr offset,
                                      uint64_t value, unsigned size)
{
    const typeof(((MSM5xxxPOCMachineState *)0)->byte_dcs_port[0]) *port = opaque;
    msm5xxx_poc_lcd_trace_write(port->machine,
                                port->data ? 0x401e0004 : 0x40000000,
                                value, size);
}
/* split-source-end: 0bef09c2999c566e */
/* split-source: 6e26f82e2124f94a */


static const MemoryRegionOps msm5xxx_poc_byte_dcs_ops = {
    .read = msm5xxx_poc_byte_dcs_read,
    .write = msm5xxx_poc_byte_dcs_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 1 },
    .impl = { .min_access_size = 1, .max_access_size = 1 },
};
/* split-source-end: 6e26f82e2124f94a */
/* split-source: c530512b90dbbe85 */


const MemoryRegionOps msm5xxx_poc_boot_events_ops = {
    .read = msm5xxx_poc_boot_events_read,
    .write = msm5xxx_poc_boot_events_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
};
/* split-source-end: c530512b90dbbe85 */
/* split-source: e10fb9d84b86d15d */


const MemoryRegionOps msm5xxx_poc_boot_presence_ops = {
    .read = msm5xxx_poc_boot_presence_read,
    .write = msm5xxx_poc_boot_presence_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};
/* split-source-end: e10fb9d84b86d15d */
/* split-source: 04eec4dcb24be4d2 */


static uint64_t msm5xxx_poc_boot_video_read(void *opaque, hwaddr offset,
                                           unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint64_t value = s->boot_lcd_registers[s->boot_lcd_selector];

    (void)offset;
    return size == 4 ? value | (value << 16) : value;
}
/* split-source-end: 04eec4dcb24be4d2 */
/* split-source: bded2671c000d4d7 */


static void msm5xxx_poc_boot_video_write(void *opaque, hwaddr offset,
                                         uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    s->boot_lcd_registers[s->boot_lcd_selector] =
        size == 4 ? value >> 16 : value;
    msm5xxx_poc_lcd_trace_write(s, s->boot_nand_data_port + offset, value, size);
}
/* split-source-end: bded2671c000d4d7 */
/* split-source: d8207ccba252d39d */


const MemoryRegionOps msm5xxx_poc_boot_video_ops = {
    .read = msm5xxx_poc_boot_video_read,
    .write = msm5xxx_poc_boot_video_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 2, .max_access_size = 4 },
    .impl = { .min_access_size = 2, .max_access_size = 4 },
};
/* split-source-end: d8207ccba252d39d */
/* split-source: c40fefcd69714a3f */


static void msm5xxx_poc_standalone_boot_events_reset(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;
    unsigned i;

    memset(s->boot_events_backing, 0, sizeof(s->boot_events_backing));
    for (i = 0; i < s->boot_control_count; i++) {
        memset(memory_region_get_ram_ptr(&s->boot_control[i]), 0,
               memory_region_size(&s->boot_control[i]));
    }
    if (s->boot_dual_nor) {
        s->boot_lcd_selector = 0;
        s->boot_lcd_control = 0;
        memset(s->boot_lcd_registers, 0, sizeof(s->boot_lcd_registers));
    }
}
/* split-source-end: c40fefcd69714a3f */
/* split-source: 4419e23938f7c621 */


static void msm5xxx_poc_signal_memory_reset(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;
    unsigned i;

    for (i = 0; i < s->signal_memory_count; i++) {
        memset(memory_region_get_ram_ptr(&s->signal_memory[i]), 0,
               s->signal_memory_ranges[i * 2 + 1]);
    }
}
/* split-source-end: 4419e23938f7c621 */
/* split-source: a93168e13f68302d */


static void msm5xxx_poc_signal_memory_init(MachineState *machine,
                                           MSM5xxxPOCMachineState *s)
{
    unsigned i;

    (void)machine;
    s->signal_memory_realized = true;
    for (i = 0; i < s->signal_memory_count; i++) {
        uint32_t base = s->signal_memory_ranges[i * 2];
        uint32_t length = s->signal_memory_ranges[i * 2 + 1];
        MemoryRegionSection section = memory_region_find(
            get_system_memory(), base, length);
        bool conflict = section.mr != NULL;
        g_autofree char *name = g_strdup_printf("signal-memory-%u", i);

        memory_region_unref(section.mr);
        if (conflict || !s->memory_profile_enabled) {
            error_report("signal memory requires an unclaimed memory-profile aperture");
            exit(EXIT_FAILURE);
        }
        memory_region_init_ram(&s->signal_memory[i], NULL, name,
                               length, &error_fatal);
        memory_region_add_subregion(get_system_memory(), base,
                                     &s->signal_memory[i]);
    }
    if (s->signal_memory_count) {
        qemu_register_reset(msm5xxx_poc_signal_memory_reset, s);
    }
}
/* split-source-end: a93168e13f68302d */
/* split-source: 8edc37204b168789 */


static void msm5xxx_poc_a80_update(MSM5xxxPOCMachineState *s)
{
    int64_t now = s->a80_clock_ns;

    s->a80_irq_level = msm5xxx_timer_irq_level(&s->a80_irq);
    qemu_set_irq(s->cpu_irq, s->irq_level || s->rex_irq_level || s->a80_irq_level || s->boot_events_irq_level);
    if (s->a80_irq.armed) {
        uint64_t remaining = s->a80_irq.remaining_ns;
        int64_t next = remaining > INT64_MAX - now ? INT64_MAX :
                       now + remaining;
        timer_mod(s->a80_timer, next);
    } else {
        timer_del(s->a80_timer);
    }
}
/* split-source-end: 8edc37204b168789 */
/* split-source: 1ed1356bcee7ed9e */


static void msm5xxx_poc_a80_sync(MSM5xxxPOCMachineState *s)
{
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);

    assert(now >= s->a80_clock_ns);
    msm5xxx_timer_irq_advance(&s->a80_irq, now - s->a80_clock_ns);
    s->a80_clock_ns = now;
    msm5xxx_poc_a80_update(s);
}
/* split-source-end: 1ed1356bcee7ed9e */
/* split-source: fed25cf38c77cd72 */


static void msm5xxx_poc_a80_tick(void *opaque)
{
    msm5xxx_poc_a80_sync(opaque);
}
/* split-source-end: fed25cf38c77cd72 */
/* split-source: bffcfc67d2b1153c */


static uint64_t msm5xxx_poc_a80_read(void *opaque, hwaddr offset,
                                    unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint32_t value = 0;

    msm5xxx_poc_a80_sync(s);
    /* Timer bit 9 and SBI bit 16 share the A80 W1C status word. */
    if (msm5xxx_timer_irq_read(&s->a80_irq, offset, size, &value) &&
        s->sbi_a00_enabled && offset < 4) {
        return value | msm5xxx_poc_sbi_a80_read(
            s, offset, MIN(size, 4U - (unsigned)offset));
    }
    return value;
}
/* split-source-end: bffcfc67d2b1153c */
/* split-source: 9fa87a822cef5b1c */


static void msm5xxx_poc_a80_write(void *opaque, hwaddr offset,
                                 uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    msm5xxx_poc_a80_sync(s);
    if (msm5xxx_timer_irq_write(&s->a80_irq, offset, size, value) &&
        s->sbi_a00_enabled && offset < 4) {
        unsigned shared_size = MIN(size, 4U - (unsigned)offset);
        uint64_t shared_value = value &
            (UINT32_MAX >> ((4 - shared_size) * 8));

        msm5xxx_poc_sbi_a80_write(s, offset, shared_value, shared_size);
    }
    msm5xxx_poc_a80_update(s);
}
/* split-source-end: 9fa87a822cef5b1c */
/* split-source: ceb3e3d9aee2b6b0 */


static uint64_t msm5xxx_poc_a80_arm_read(void *opaque, hwaddr offset,
                                        unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint64_t value = 0;
    unsigned i;

    if ((size != 1 && size != 2 && size != 4) ||
        offset >= sizeof(s->a80_clock_regs) ||
        size > sizeof(s->a80_clock_regs) - offset) {
        return 0;
    }
    for (i = 0; i < size; i++) {
        value |= (uint64_t)s->a80_clock_regs[offset + i] << (8 * i);
    }
    return value;
}
/* split-source-end: ceb3e3d9aee2b6b0 */
/* split-source: b2186ebcddbdb2a9 */


static void msm5xxx_poc_a80_arm_write(void *opaque, hwaddr offset,
                                     uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    unsigned i;
    bool configured;

    if ((size != 1 && size != 2 && size != 4) ||
        offset >= sizeof(s->a80_clock_regs) ||
        size > sizeof(s->a80_clock_regs) - offset) {
        return;
    }
    msm5xxx_poc_a80_sync(s);
    for (i = 0; i < size; i++) {
        s->a80_clock_regs[offset + i] = value >> (8 * i);
    }
    s->a80_arm = s->a80_clock_regs[0];
    configured = s->a80_arm == 2 &&
        (s->a80_clock_regs[0x0c] & 0x33) == 3 &&
        s->a80_clock_regs[0x10] == 0x80 && s->a80_clock_regs[0x14] == 0x80;
    msm5xxx_timer_irq_set_armed(&s->a80_irq, configured);
    msm5xxx_poc_a80_update(s);
}
/* split-source-end: b2186ebcddbdb2a9 */
/* split-source: 78028ff856129c63 */


static const MemoryRegionOps msm5xxx_poc_a80_ops = {
    .read = msm5xxx_poc_a80_read,
    .write = msm5xxx_poc_a80_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
};
/* split-source-end: 78028ff856129c63 */
/* split-source: dfd95a0074ef80ac */


static const MemoryRegionOps msm5xxx_poc_a80_arm_ops = {
    .read = msm5xxx_poc_a80_arm_read,
    .write = msm5xxx_poc_a80_arm_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
};
/* split-source-end: dfd95a0074ef80ac */
/* split-source: 41ce4a7137bfc2e7 */


static void msm5xxx_poc_a80_reset(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;

    msm5xxx_timer_irq_reset(&s->a80_irq);
    s->a80_arm = 0;
    memset(s->a80_clock_regs, 0, sizeof(s->a80_clock_regs));
    s->a80_clock_ns = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    msm5xxx_poc_a80_update(s);
}
/* split-source-end: 41ce4a7137bfc2e7 */
/* split-source: 1e92ef10d22c9704 */


static void msm5xxx_poc_a80_init(MachineState *machine,
                                MSM5xxxPOCMachineState *s)
{
    if (!s->a80_timer_enabled) {
        return;
    }
    if (s->rex_irq_enabled) {
        error_report("A80 timer and legacy IRQ controllers overlap CPU ownership");
        exit(EXIT_FAILURE);
    }
    msm5xxx_timer_irq_init(&s->a80_irq, 0x200, 5000000);
    s->a80_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, msm5xxx_poc_a80_tick, s);
    memory_region_init_io(&s->a80_controller, OBJECT(machine),
                          &msm5xxx_poc_a80_ops, s, "msm5xxx-poc.a80-irq", 0x20);
    memory_region_add_subregion_overlap(get_system_memory(), 0x03000a80,
                                         &s->a80_controller, 2);
    memory_region_init_io(&s->a80_arm_region, OBJECT(machine),
                          &msm5xxx_poc_a80_arm_ops, s, "msm5xxx-poc.a80-clock",
                          sizeof(s->a80_clock_regs));
    memory_region_add_subregion_overlap(get_system_memory(), 0x030007a0,
                                         &s->a80_arm_region, 2);
    qemu_register_reset(msm5xxx_poc_a80_reset, s);
    msm5xxx_poc_a80_reset(s);
}
/* split-source-end: 1e92ef10d22c9704 */
/* split-source: 5e2a5aed9b57df89 */


static uint64_t msm5xxx_poc_boot_keys_read(void *opaque, hwaddr offset,
                                             unsigned size)
{
    /* shortcut: only released key contacts are modeled; upgrade when matrix wiring and host events are proven. */
    (void)opaque;
    (void)size;
    return UINT64_C(0x1f) >> (offset * 8);
}
/* split-source-end: 5e2a5aed9b57df89 */
/* split-source: 77dd027807c96b20 */


static void msm5xxx_poc_boot_keys_write(void *opaque, hwaddr offset,
                                        uint64_t value, unsigned size)
{
    (void)opaque;
    (void)offset;
    (void)value;
    (void)size;
}
/* split-source-end: 77dd027807c96b20 */
/* split-source: 7dc2a57b748f5d70 */


const MemoryRegionOps msm5xxx_poc_boot_keys_ops = {
    .read = msm5xxx_poc_boot_keys_read,
    .write = msm5xxx_poc_boot_keys_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};
/* split-source-end: 7dc2a57b748f5d70 */
/* split-source: 9b707c010328c575 */

static bool msm5xxx_poc_external_ram_overlaps(MSM5xxxPOCMachineState *s,
                                               uint32_t base,
                                               uint32_t size)
{
    uint64_t ram_end = (uint64_t)s->external_ram_base + s->external_ram_size;
    uint64_t window_end = (uint64_t)base + size;

    return s->external_ram_size && s->external_ram_base < window_end &&
           base < ram_end;
}
/* split-source-end: 9b707c010328c575 */
/* split-source: d532feb9a3e85a28 */


void msm5xxx_poc_init(MachineState *machine)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(machine);
    DriveInfo *dinfo;
    bool upper_nor_enabled = s->upper_x8_nor_enabled ||
                             s->upper_x16_nor_enabled;
    bool direct_x16_nor_enabled = s->intel_x16_nor_enabled ||
                                  s->amd_x16_nor_enabled;
    unsigned i;

    if (!msm5xxx_poc_matrix_wire_registers_valid(s)) {
        error_report("matrix-halfword-wire-registers requires matching row wires and GPIO control registers");
        exit(EXIT_FAILURE);
    }

    if (s->matrix_input_electrical &&
        (!s->matrix_input_enabled || !s->matrix_input_halfword ||
         (!s->matrix_input_wires && s->matrix_input_row_mask != 0x3b03))) {
        error_report("matrix-halfword-electrical requires row wires or a seven-row matrix");
        exit(EXIT_FAILURE);
    }
    if (s->direct_lcd_enabled && (upper_nor_enabled ||
        (direct_x16_nor_enabled && !s->amd_adjacent_nv && !s->intel_adjacent_nv && !s->sharp_primary_nv) ||
        s->raw_nand_main_enabled || s->small_nand_enabled ||
        s->fujitsu_x16_nor_enabled || s->primary_x16_nor_enabled ||
        s->record_x16_nor_enabled || s->mapped_primary_x16_nor_enabled ||
        s->whole_primary_x16_enabled || s->protected_nor_enabled)) {
        error_report("direct-lcd excludes NOR/NAND owners");
        exit(1);
    }
    if (msm5xxx_poc_uart2_tx_ready_conflict(s)) {
        error_report("uart2-tx-ready conflicts with another status owner");
        exit(1);
    }
    if (msm5xxx_poc_direct_lcd_audio_conflict(s)) {
        error_report("direct-lcd conflicts with audio ownership");
        exit(1);
    }
    if (!msm5xxx_poc_configure_whole_primary(s, &error_fatal)) {
        return;
    }
    s->cpu = ARM_CPU(cpu_create(machine->cpu_type));
    s->cpu->legacy_unaligned_ldr_start = s->ldr_unaligned_start;
    s->cpu->legacy_unaligned_ldr_end = s->ldr_unaligned_end;
    s->cpu_irq = qdev_get_gpio_in(DEVICE(s->cpu), ARM_CPU_IRQ);
    s->cpu_fiq = qdev_get_gpio_in(DEVICE(s->cpu), ARM_CPU_FIQ);

    if (s->pause_timer_enabled &&
        (icount_enabled() != ICOUNT_PRECISE ||
         s->pause_timer_helper_end > s->primary_nor_size)) {
        error_report("pause-timer requires fixed-shift icount and a NOR scope");
        exit(EXIT_FAILURE);
    }

    if (s->upper_x8_nor_enabled && s->upper_x16_nor_enabled) {
        error_report("upper-x8-nor conflicts with upper-x16-nor");
        exit(EXIT_FAILURE);
    }
    if (s->intel_x16_nor_enabled && s->amd_x16_nor_enabled) {
        error_report("intel-x16-nor conflicts with amd-x16-nor");
        exit(EXIT_FAILURE);
    }
    if (s->primary_x16_write_while_suspended &&
            !s->primary_x16_nor_enabled) {
        error_report(
            "primary-x16-write-while-suspended requires primary-x16-nor"
        );
        exit(EXIT_FAILURE);
    }
    if (s->fujitsu_x16_nor_enabled) {
        uint64_t end = (uint64_t)s->secondary_nor_base +
                       s->secondary_nor_size;

        if (s->secondary_primary_size != s->primary_nor_size ||
                (s->secondary_nor_base < s->primary_nor_size ?
                 end > s->primary_nor_size :
                 s->secondary_nor_base >= s->ram_base || end > s->ram_base)) {
            error_report("fujitsu-x16-nor is outside final memory profile");
            exit(EXIT_FAILURE);
        }
    }
    if (s->memory_profile_enabled &&
            (machine->ram_size < 4 ||
             machine->ram_size >
                (s->ram_base == MSM5XXX_POC_HIGH_RAM_BASE ?
                 MSM5XXX_POC_HIGH_RAM_END : 0x02000000) - s->ram_base ||
             s->initial_sp < s->ram_base ||
             s->initial_sp > s->ram_base + machine->ram_size - 4)) {
        error_report("memory-profile RAM range does not contain INITIAL_SP");
        exit(EXIT_FAILURE);
    }
    if (!msm5xxx_poc_ram_reserved_valid(s)) {
        error_report("ram-reserved requires an aligned interior memory-profile RAM range outside INITIAL_SP");
        exit(EXIT_FAILURE);
    }
    if (s->record_x16_nor_enabled) {
        uint64_t base = s->record_x16_nor_base;
        uint64_t end = base + s->record_x16_nor_size;

        if (end > s->primary_nor_size ||
                (s->record_x16_nor_explicit_ids && s->primary_x16_nor_enabled) ||
                (!s->record_x16_nor_explicit_ids &&
                 (!s->primary_x16_nor_enabled ||
                end != s->primary_x16_nor_base ||
                (uint64_t)s->primary_x16_nor_base +
                    s->primary_x16_nor_size != s->primary_nor_size)) ||
                (s->fujitsu_x16_nor_enabled &&
                 s->secondary_nor_base < s->primary_nor_size &&
                 base < (uint64_t)s->secondary_nor_base +
                        s->secondary_nor_size &&
                 end > s->secondary_nor_base)) {
            error_report(
                "record-x16-nor requires an in-range exclusive bank or "
                "disjoint adjacent primary tail"
            );
            exit(EXIT_FAILURE);
        }
    }
    if (s->mapped_primary_x16_nor_enabled) {
        uint64_t base = s->mapped_primary_x16_nor_base;
        uint64_t end = base + s->mapped_primary_x16_nor_size;
        uint64_t upper_end = end + s->mapped_primary_x16_nor_size;

        if (base < s->primary_nor_size || end != s->ram_base ||
                upper_end > s->ram_base + machine->ram_size ||
                (s->fujitsu_x16_nor_enabled &&
                 base < (uint64_t)s->secondary_nor_base +
                        s->secondary_nor_size &&
                 end > s->secondary_nor_base)) {
            error_report(
                "mapped-primary-x16-nor conflicts with the final memory map"
            );
            exit(EXIT_FAILURE);
        }
    }
    if (s->intel_adjacent_nv && !msm5xxx_poc_intel_adjacent_valid(s)) {
        error_report("intel-adjacent-nv requires exclusive contiguous ROM/NV/RAM layout");
        exit(EXIT_FAILURE);
    }
    if (s->sharp_nv_status_mirror && !s->sharp_primary_nv) {
        error_report("sharp-nv-status-mirror requires sharp-primary-nv");
        exit(EXIT_FAILURE);
    }
    if (s->sharp_nv_wp_high && !s->sharp_primary_nv) {
        error_report("sharp-nv-wp-high requires sharp-primary-nv");
        exit(EXIT_FAILURE);
    }
    if (s->sharp_primary_nv && !msm5xxx_poc_sharp_primary_valid(s)) {
        error_report("sharp-primary-nv requires an exclusive interior primary NV partition");
        exit(EXIT_FAILURE);
    }
    if (s->intel_x16_nor_enabled && !s->intel_adjacent_nv && !s->sharp_primary_nv) {
        uint64_t base = s->intel_x16_nor_base;
        uint64_t windows = s->mapped_primary_x16_nor_enabled ? 2 : 1;
        uint64_t end = base + windows * s->intel_x16_nor_size;
        uint64_t ram_end = s->ram_base + machine->ram_size;
        uint64_t audio_end = s->audio_base + s->audio_data_offset + 1;

        if (base != ram_end ||
                (!s->intel_x16_boot_page && base < MSM5XXX_POC_LCD_APERTURE_BASE) ||
                end > MSM5XXX_POC_LCD_APERTURE_BASE +
                      MSM5XXX_POC_LCD_APERTURE_SIZE ||
                upper_nor_enabled ||
                (s->audio_enabled && s->audio_base < end &&
                 audio_end > base)) {
            error_report("intel-x16-nor conflicts with the final memory map");
            exit(EXIT_FAILURE);
        }
    }
    if (!msm5xxx_poc_amd_mapping_valid(s, machine->ram_size)) {
        error_report("amd-x16-nor requires RAM containment or exclusive adjacent NV mode");
        exit(EXIT_FAILURE);
    }
    /* Reject an EEPROM boundary through either mapped halfword register. */
    if ((s->matrix_input_row_mask || s->matrix_input_loop || s->matrix_input_kp_low5 ||
         s->matrix_input_sv130_low5) && s->eeprom_gpio_enabled) {
        uint64_t start = s->eeprom_gpio_base;
        uint64_t end = start + MSM5XXX_POC_EEPROM_GPIO_SIZE;

        const unsigned loop_offsets[] = { 0x720, 0x728, 0x72c };
        for (unsigned port_index = 0; port_index < ((s->matrix_input_loop || s->matrix_input_kp_low5 || s->matrix_input_sv130_low5) ? 3 : 2); port_index++) {
            unsigned offset = (s->matrix_input_loop || s->matrix_input_kp_low5 || s->matrix_input_sv130_low5) ? loop_offsets[port_index] : 0x724 + 8 * port_index;
            uint64_t address = MSM5XXX_POC_MSM_BASE + offset;

            if (start < address + 2 && end > address &&
                (s->matrix_input_kp_low5 || s->matrix_input_sv130_low5 ||
                 !(start <= address && end >= address + 2))) {
                error_report("mapped halfword register partially overlaps "
                             "EEPROM GPIO aperture");
                exit(EXIT_FAILURE);
            }
        }
    }
    /* Loop selector and sense apertures cannot bypass unrelated owners. */
    if (s->matrix_input_loop || s->matrix_input_kp_low5 || s->matrix_input_sv130_low5) {
        const unsigned offsets[] = { 0x720, 0x728, 0x72c };
        for (unsigned port_index = 0; port_index < sizeof(offsets) / sizeof(offsets[0]); port_index++) {
            uint64_t address = MSM5XXX_POC_MSM_BASE + offsets[port_index];
            bool ready = s->ready_poll_enabled && !s->ready_poll_lcd_enabled;
            if ((s->board_revision_enabled &&
                 (uint64_t)s->board_revision_address < address + 2 &&
                 (uint64_t)s->board_revision_address + 4 > address) ||
                (s->board_status_input_enabled &&
                 !msm5xxx_poc_loop_status_matches(s) &&
                 (uint64_t)s->board_status_input_address < address + 2 &&
                 (uint64_t)s->board_status_input_address +
                    (s->board_status_input_descriptor ? 2 : 1) > address) ||
                (ready &&
                 ((s->ready_status_address >= address &&
                   s->ready_status_address < address + 2) ||
                  (s->ready_pulse_address >= address &&
                   s->ready_pulse_address < address + 2) ||
                  (s->ready_poll_control_enabled &&
                   s->ready_control_address >= address &&
                   s->ready_control_address < address + 2)))) {
                error_report("matrix-halfword-loop conflicts with an MMIO owner");
                exit(EXIT_FAILURE);
            }
        }
    }
    /* Diagnostic contact cannot replace an EEPROM protocol pin or another class. */
    if (s->experimental_matrix_contact_enabled) {
        uint64_t address = s->matrix_input_wires ? s->matrix_input_address :
            MSM5XXX_POC_MSM_BASE + 0x72c;
        bool pin_collision = s->eeprom_gpio_enabled &&
            (((uint64_t)s->eeprom_gpio_base + s->eeprom_data_offset == address &&
              (s->eeprom_data_mask & 0x10)) ||
             ((uint64_t)s->eeprom_gpio_base + s->eeprom_clock_offset == address &&
              (s->eeprom_clock_mask & 0x10)) ||
             ((uint64_t)s->eeprom_gpio_base + s->eeprom_direction_offset == address &&
              (s->eeprom_data_mask & 0x10)));

        if (!msm5xxx_poc_matrix_contact_site_valid(s) || pin_collision) {
            error_report("experimental-matrix-contact requires an exclusive "
                         "mapped halfword read site and unowned bit 0x10");
            exit(EXIT_FAILURE);
        }
    }
    /* Status diagnostic requires this EEPROM owner and an unowned input bit. */
    if (s->experimental_matrix_status_enabled) {
        uint64_t address = MSM5XXX_POC_MSM_BASE + 0x728;
        uint64_t base = s->eeprom_gpio_base;
        uint32_t site = s->experimental_matrix_status_site;
        bool ready = s->ready_poll_enabled && !s->ready_poll_lcd_enabled;
        bool owner_conflict =
            (s->board_revision_enabled &&
             (uint64_t)s->board_revision_address < address + 2 &&
             (uint64_t)s->board_revision_address + 4 > address) ||
            (s->board_status_input_enabled &&
             (uint64_t)s->board_status_input_address < address + 2 &&
             (uint64_t)s->board_status_input_address +
                 (s->board_status_input_descriptor ? 2 : 1) > address) ||
            (ready && ((s->ready_status_address >= address &&
                        s->ready_status_address < address + 2) ||
                       (s->ready_pulse_address >= address &&
                        s->ready_pulse_address < address + 2) ||
                       (s->ready_poll_control_enabled &&
                        s->ready_control_address >= address &&
                        s->ready_control_address < address + 2)));
        bool pin_collision =
            (base + s->eeprom_data_offset == address && (s->eeprom_data_mask & 2)) ||
            (base + s->eeprom_clock_offset == address && (s->eeprom_clock_mask & 2)) ||
            (base + s->eeprom_direction_offset == address && (s->eeprom_data_mask & 2));

        if (!s->matrix_input_halfword || !s->matrix_input_row_mask ||
            s->matrix_input_loop || s->matrix_input_low5 || s->matrix_input_gpio ||
            !s->eeprom_gpio_enabled || base > address ||
            base + MSM5XXX_POC_EEPROM_GPIO_SIZE < address + 2 ||
            s->primary_nor_size < 2 || (site & 1) ||
            site > s->primary_nor_size - 2 ||
            site == s->matrix_input_presence_site || site == s->matrix_input_sense_site ||
            (s->experimental_matrix_contact_enabled &&
             site == s->experimental_matrix_contact_site) || owner_conflict || pin_collision) {
            error_report("experimental-matrix-status requires exclusive mapped "
                         "halfword EEPROM read ownership and unowned bit 0x02");
            exit(EXIT_FAILURE);
        }
    }
    if (s->matrix_input_row734) {
        uint32_t sites[] = {s->matrix_input_presence_site, s->matrix_input_sense_site,
            s->matrix_row734_presence2, s->matrix_row734_sense2,
            s->matrix_row734_boot_site};
        uint32_t ports[] = {0x03000720, 0x03000728, 0x0300072c, 0x03000734};
        for (unsigned index = 0; index < ARRAY_SIZE(sites); index++) {
            if (s->primary_nor_size < 4 || sites[index] > s->primary_nor_size - 4) {
                error_report("matrix-row734 source site exceeds primary NOR");
                exit(EXIT_FAILURE);
            }
        }
        for (unsigned index = 0; index < 2; index++) {
            uint64_t address = s->matrix_row734_row_tables[index];
            if (address < s->ram_base || address + 12 >
                (uint64_t)s->ram_base + machine->ram_size) {
                error_report("matrix-row734 row table exceeds RAM");
                exit(EXIT_FAILURE);
            }
        }
        for (unsigned index = 0; index < ARRAY_SIZE(ports); index++) {
            if (s->eeprom_gpio_enabled && s->eeprom_gpio_base < ports[index] + 2 &&
                (uint64_t)s->eeprom_gpio_base + MSM5XXX_POC_EEPROM_GPIO_SIZE > ports[index]) {
                error_report("matrix-row734 conflicts with an EEPROM GPIO owner");
                exit(EXIT_FAILURE);
            }
        }
    }
    /* Final property ordering must preserve GPIO owners and code bounds. */
    if (s->matrix_input_gpio && msm5xxx_poc_matrix_gpio_conflict(s)) {
        error_report("matrix-gpio conflicts with the final memory map");
        exit(EXIT_FAILURE);
    }
    if (msm5xxx_poc_matrix_wires_conflict(s)) {
        error_report("matrix-halfword-wires conflicts with a GPIO owner");
        exit(EXIT_FAILURE);
    }
    if (msm5xxx_poc_matrix_encoded_conflict(s)) {
        error_report("matrix-encoded-ports conflicts with a GPIO owner");
        exit(EXIT_FAILURE);
    }
    if (s->matrix_input_encoded &&
        (s->primary_nor_size < 2 ||
         (s->matrix_input_descriptor & 3) ||
         (s->matrix_input_encoded_row_site & 1) ||
         (s->matrix_input_encoded_col_site & 1) ||
         (s->matrix_input_encoded_idle_site & 1) ||
         s->matrix_input_encoded_row_site >= s->primary_nor_size - 2 ||
         s->matrix_input_encoded_col_site >= s->primary_nor_size - 2 ||
         s->matrix_input_encoded_idle_site >= s->primary_nor_size - 2 ||
         s->matrix_input_encoded_row_site == s->matrix_input_encoded_col_site ||
         s->matrix_input_encoded_row_site == s->matrix_input_encoded_idle_site ||
         s->matrix_input_encoded_col_site == s->matrix_input_encoded_idle_site ||
         (s->matrix_input_encoded_aliases &&
          ((s->matrix_input_encoded_row_site2 & 1) ||
           (s->matrix_input_encoded_col_site2 & 1) ||
           s->matrix_input_encoded_row_site2 >= s->primary_nor_size - 2 ||
           s->matrix_input_encoded_col_site2 >= s->primary_nor_size - 2 ||
           s->matrix_input_encoded_row_site2 == s->matrix_input_encoded_row_site ||
           s->matrix_input_encoded_row_site2 == s->matrix_input_encoded_col_site ||
           s->matrix_input_encoded_row_site2 == s->matrix_input_encoded_idle_site ||
           s->matrix_input_encoded_row_site2 == s->matrix_input_encoded_col_site2 ||
           s->matrix_input_encoded_col_site2 == s->matrix_input_encoded_row_site ||
           s->matrix_input_encoded_col_site2 == s->matrix_input_encoded_col_site ||
           s->matrix_input_encoded_col_site2 == s->matrix_input_encoded_idle_site)) ||
         s->matrix_input_descriptor < s->ram_base ||
         (uint64_t)s->matrix_input_descriptor + 0x38 >
             (uint64_t)s->ram_base + machine->ram_size)) {
        error_report("matrix-encoded-ports has invalid source sites or RAM descriptor");
        exit(EXIT_FAILURE);
    }
    if (s->matrix_input_encoded_aux_site) {
        uint32_t sites[6] = {
            s->matrix_input_encoded_row_site,
            s->matrix_input_encoded_col_site,
            s->matrix_input_encoded_idle_site,
        };
        unsigned site_count = 3;
        if (s->matrix_input_encoded_aliases) {
            sites[site_count++] = s->matrix_input_encoded_row_site2;
            sites[site_count++] = s->matrix_input_encoded_col_site2;
        }
        sites[site_count++] = s->matrix_input_encoded_aux_site;
        for (unsigned site_index = 0; site_index < site_count; site_index++) {
            if (!sites[site_index] ||
                (sites[site_index] & 1) || s->primary_nor_size < 2 ||
                sites[site_index] >= s->primary_nor_size - 2) {
                error_report("matrix-encoded-ports has invalid contact sites");
                exit(EXIT_FAILURE);
            }
            for (unsigned previous = 0; previous < site_index; previous++) {
                if (sites[site_index] == sites[previous]) {
                    error_report("matrix-encoded-ports contact sites must be distinct");
                    exit(EXIT_FAILURE);
                }
            }
        }
    }
    if (s->matrix_input_wires) {
        if (s->primary_nor_size < 2 ||
            s->matrix_input_wire_site_count < 2 ||
            s->matrix_input_wire_site_count >
                ARRAY_SIZE(s->matrix_input_wire_sites) ||
            (s->matrix_input_wire_sense_override ?
             s->matrix_input_wire_sense_override : msm5xxx_poc_matrix_wire_registers(
                s->matrix_input_wire_port[0],
                s->matrix_input_wire_port[1])) != s->matrix_input_address) {
            error_report("matrix-halfword-wires has invalid sites or bank");
            exit(EXIT_FAILURE);
        }
        for (unsigned site_index = 0;
             site_index < s->matrix_input_wire_site_count; site_index++) {
            uint32_t site = s->matrix_input_wire_sites[site_index];

            if ((site & 1) || site > s->primary_nor_size - 2) {
                error_report("matrix-halfword-wires source site exceeds primary NOR");
                exit(EXIT_FAILURE);
            }
            for (unsigned prior_index = 0; prior_index < site_index;
                 prior_index++) {
                if (s->matrix_input_wire_sites[prior_index] == site) {
                    error_report("matrix-halfword-wires source sites must be distinct");
                    exit(EXIT_FAILURE);
                }
            }
        }
    }
    if ((s->matrix_input_kp_low5 || s->matrix_input_sv130_low5) &&
        s->board_status_input_enabled) {
        error_report("matrix-kp-low5 conflicts with board-status-input");
        exit(EXIT_FAILURE);
    }
    if (s->matrix_input_kp_low5 &&
        s->matrix_input_kp_contact2 >= s->primary_nor_size - 2) {
        error_report("matrix-kp-low5 contact outside primary NOR");
        exit(EXIT_FAILURE);
    }
    if (s->matrix_input_halfword &&
        (s->matrix_input_descriptor < s->ram_base ||
         (uint64_t)s->matrix_input_descriptor + 0x38 >
             (uint64_t)s->ram_base + machine->ram_size ||
         s->matrix_input_presence_site >= s->primary_nor_size - 2 ||
         s->matrix_input_sense_site >= s->primary_nor_size - 2 ||
         (s->matrix_input_sense_site2 &&
          s->matrix_input_sense_site2 >= s->primary_nor_size - 2) ||
         ((s->matrix_input_loop || s->matrix_input_kp_low5 || s->matrix_input_sv130_low5) &&
          s->matrix_input_contact_site >= s->primary_nor_size - 2) ||
         (s->board_status_input_enabled &&
          !msm5xxx_poc_matrix_wire_board_shared(s) &&
          s->board_status_input_address >=
              (s->matrix_input_wires ? s->matrix_input_address :
               MSM5XXX_POC_MSM_BASE + 0x72c) &&
          s->board_status_input_address <
              (s->matrix_input_wires ? s->matrix_input_address :
               MSM5XXX_POC_MSM_BASE + 0x72c) + 2))) {
        error_report("matrix-halfword conflicts with the final memory map");
        exit(EXIT_FAILURE);
    }
    if (s->matrix_input_contact_precheck[0] &&
        (s->primary_nor_size < 2 ||
         s->matrix_input_contact_precheck[0] >= s->primary_nor_size - 2 ||
         s->matrix_input_contact_precheck[1] >= s->primary_nor_size - 2 ||
         s->matrix_input_contact_precheck[2] >= s->primary_nor_size - 2)) {
        error_report("matrix-low5 contact sites outside primary NOR");
        exit(EXIT_FAILURE);
    }
    if (s->board_status_input_descriptor &&
        !(s->board_status_input_enabled && !s->matrix_input_enabled &&
          s->board_status_input_address == MSM5XXX_POC_MSM_BASE + 0x720 &&
          s->board_status_input_mask == 1 &&
          s->board_status_input_descriptor >= s->ram_base &&
          (uint64_t)s->board_status_input_descriptor + 8 <=
              (uint64_t)s->ram_base + machine->ram_size) &&
        (!s->board_status_input_enabled || !s->matrix_input_halfword ||
         s->matrix_input_row_mask ||
         s->board_status_input_descriptor != s->matrix_input_descriptor ||
         s->board_status_input_address != MSM5XXX_POC_MSM_BASE + 0x720 ||
         s->board_status_input_mask != (s->matrix_input_low5 ? 1 :
                                        s->matrix_input_loop ? 0x10 : 4) ||
         (s->matrix_input_low5 &&
          s->board_status_input_descriptor != 0x01816618 &&
          s->board_status_input_descriptor != 0x0181661c &&
          s->board_status_input_descriptor != 0x01103684))) {
        error_report("board-status-descriptor requires matching halfword "
                     "matrix and status GPIO class");
        exit(EXIT_FAILURE);
    }
    /* Status reads use native RAM backing; do not bypass EEPROM GPIO ownership. */
    if (msm5xxx_poc_loop_status_matches(s) && s->eeprom_gpio_enabled &&
        (uint64_t)s->eeprom_gpio_base < MSM5XXX_POC_MSM_BASE + 0x722 &&
        (uint64_t)s->eeprom_gpio_base + MSM5XXX_POC_EEPROM_GPIO_SIZE >
            MSM5XXX_POC_MSM_BASE + 0x720) {
        error_report("loop status conflicts with EEPROM GPIO ownership");
        exit(EXIT_FAILURE);
    }
    if (s->raw_nand_main_enabled &&
        (upper_nor_enabled || s->eeprom_gpio_enabled)) {
        error_report("raw-nand-main conflicts with upper NOR or EEPROM MTD");
        exit(EXIT_FAILURE);
    }
    if (s->raw_nand_ready_address &&
        (!s->raw_nand_main_enabled ||
         s->raw_nand_data_address != MSM5XXX_POC_RAW_NAND_MIDDLE_DATA_BASE)) {
        error_report("raw-nand-ready requires the middle NAND controller");
        exit(EXIT_FAILURE);
    }
    /* Machine properties arrive in any order, so total the rows here. */
    s->matrix_input_rows += ctpop16(s->matrix_input_wire_mask[2]);
    if (s->matrix_input_wire_mask[2] &&
        (!s->matrix_input_wires || s->matrix_input_wire_sense_override ||
         !s->matrix_input_wire_port[1] || s->matrix_input_rows > 8 ||
         s->matrix_input_wire_port[2] <= s->matrix_input_wire_port[1] ||
         msm5xxx_poc_matrix_wire_register(s->matrix_input_wire_port[2]) !=
             s->matrix_input_address)) {
        error_report("matrix-halfword-third-port requires two lower row ports in one bank");
        exit(EXIT_FAILURE);
    }
    if (s->matrix_key_irq_mask &&
        (!s->matrix_input_wires || !s->experimental_matrix_contact_enabled ||
         !s->rex_irq_c80 || s->rex_irq_read_consume ||
         s->rex_irq_status_address != MSM5XXX_POC_MSM_BASE + 0xc80 ||
         (s->matrix_key_irq_mask & s->rex_irq_mask) ||
         s->matrix_key_irq_slot < s->ram_base ||
         (uint64_t)s->matrix_key_irq_slot + 4 >
             (uint64_t)s->ram_base + machine->ram_size ||
         (s->matrix_key_irq_callback & ~1U) >= s->primary_nor_size)) {
        error_report("matrix-key-irq requires row wires, their contact and the C80 route");
        exit(EXIT_FAILURE);
    }
    if (s->sd810_fold_irq_enabled) {
        uint64_t ram_end = (uint64_t)s->ram_base + machine->ram_size;
        if (!s->board_status_input_enabled ||
            s->board_status_input_address != MSM5XXX_POC_MSM_BASE + 0x720 ||
            s->board_status_input_mask != 1 ||
            s->board_status_input_descriptor != 0x01816618 ||
            !s->rex_irq_c80 || s->rex_irq_read_consume ||
            s->rex_irq_status_address != 0x03000c80 ||
            s->rex_irq_enable_address != 0x03000c94 ||
            s->rex_irq_bank_count != 2 ||
            s->sd810_fold_group < s->ram_base ||
            (uint64_t)s->sd810_fold_group + 0x14 > ram_end ||
            s->sd810_fold_vector < s->ram_base ||
            (uint64_t)s->sd810_fold_vector + 4 > ram_end ||
            s->sd810_fold_parent_slot < s->ram_base ||
            (uint64_t)s->sd810_fold_parent_slot + 4 > ram_end ||
            (s->sd810_fold_callback & ~1u) >= s->primary_nor_size ||
            (s->sd810_fold_parent_handler & ~1u) >= s->primary_nor_size) {
            error_report("sd810-fold-irq requires the matching GPIO and two-bank IRQ route");
            exit(EXIT_FAILURE);
        }
    }
    if (s->rex_irq_c80) {
        uint64_t ram_end = s->ram_base + machine->ram_size;
        bool handler_in_nor =
            s->rex_irq_handler_address < s->primary_nor_size &&
            s->rex_irq_handler_size <=
                s->primary_nor_size - s->rex_irq_handler_address;
        bool handler_in_iram =
            s->rex_irq_handler_address >= MSM5XXX_POC_IRAM_BASE &&
            s->rex_irq_handler_address <
                MSM5XXX_POC_IRAM_BASE + MSM5XXX_POC_IRAM_SIZE &&
            s->rex_irq_handler_size <=
                MSM5XXX_POC_IRAM_BASE + MSM5XXX_POC_IRAM_SIZE -
                s->rex_irq_handler_address;
        bool vector_invalid = s->rex_irq_vector_target < s->ram_base ||
            s->rex_irq_vector_target > ram_end - 4;
        bool wrapper_invalid = s->rex_irq_copied ?
            (s->rex_irq_wrapper_address < 0x03800000 ||
             (uint64_t)s->rex_irq_wrapper_address + s->rex_irq_wrapper_size >
                 0x03810000) :
            s->rex_irq_wrapper_address >= s->primary_nor_size;

        if ((s->rex_irq_sv130_overlay && s->ma5_irq_configured) ||
                vector_invalid || wrapper_invalid ||
                (!handler_in_nor && !handler_in_iram) ||
                s->rex_irq_callback_address >= s->primary_nor_size ||
                s->rex_irq_handler_slot < s->ram_base ||
                s->rex_irq_handler_slot > ram_end - 4 ||
                s->rex_irq_callback_slot < s->ram_base ||
                s->rex_irq_callback_slot > ram_end - 4) {
            error_report("rex-static route exceeds final memory-profile");
            exit(EXIT_FAILURE);
        }
    }

    memory_region_init_rom(&s->nor, NULL, "msm5xxx-poc.nor",
                           s->primary_nor_size, &error_fatal);
    memory_region_add_subregion(get_system_memory(), 0, &s->nor);
    msm5xxx_poc_protected_realize(s);
    if (s->boot_status_nor) {
        if (!s->memory_profile_enabled || s->boot_dual_nor || s->boot_w18 ||
            s->boot_nand_size || s->raw_nand_main_enabled || s->small_nand_enabled ||
            s->primary_x16_nor_enabled || s->whole_primary_x16_enabled ||
            s->record_x16_nor_enabled || s->mapped_primary_x16_nor_enabled ||
            s->intel_x16_nor_enabled || s->amd_x16_nor_enabled ||
            s->fujitsu_x16_nor_enabled || s->upper_x8_nor_enabled || s->upper_x16_nor_enabled) {
            error_report("primary boot NOR conflicts with another storage route");
            exit(EXIT_FAILURE);
        }
        msm5xxx_boot_status_nor_create(&s->nor);
    }
    if ((s->boot_dual_nor_wide_lcd || s->boot_dual_nor_low_lcd) && !s->boot_dual_nor ||
            (s->boot_dual_nor_wide_lcd && s->boot_dual_nor_low_lcd)) {
        error_report("boot LCD variant requires one boot dual NOR route");
        exit(EXIT_FAILURE);
    }
    if (s->boot_dual_nor) {
        unsigned bank;
        MemoryRegionSection section;
        hwaddr second_base = s->boot_dual_nor_low_lcd ? 0x01000000 : 0x08000000;

        if (!s->standalone_boot_events || s->boot_nand_size ||
            s->primary_nor_size != 0x01000000 ||
            s->primary_x16_nor_enabled || s->record_x16_nor_enabled ||
            s->mapped_primary_x16_nor_enabled || s->intel_x16_nor_enabled ||
            s->amd_x16_nor_enabled || s->fujitsu_x16_nor_enabled ||
            s->upper_x8_nor_enabled || s->upper_x16_nor_enabled ||
            s->whole_primary_x16_enabled || s->protected_nor_enabled) {
            error_report("boot dual NOR conflicts with the selected storage route");
            exit(EXIT_FAILURE);
        }
        section = memory_region_find(get_system_memory(), second_base, 0x01000000);
        if (section.mr) {
            memory_region_unref(section.mr);
            error_report("boot second NOR overlaps an existing route");
            exit(EXIT_FAILURE);
        }
        /* shortcut: NOR IDs and 64 KiB virtual sectors are unverified; upgrade when physical geometry is proven. */
        for (bank = 0; bank < 2; bank++) {
            DeviceState *flash = qdev_new(TYPE_PFLASH_CFI01);
            DriveInfo *flash_drive = drive_get(IF_PFLASH, 0, bank);
            BlockBackend *backend = flash_drive ? blk_by_legacy_dinfo(flash_drive) : NULL;

            if (!backend || blk_supports_write_perm(backend) !=
                    (bank == 1 && s->boot_dual_nor_low_lcd) ||
                blk_getlength(backend) != 0x01000000) {
                error_report("boot dual NOR backends have incorrect size or write permissions");
                exit(EXIT_FAILURE);
            }
            qdev_prop_set_drive(flash, "drive", backend);
            qdev_prop_set_uint32(flash, "num-blocks", 0x100);
            qdev_prop_set_uint64(flash, "sector-length", 0x10000);
            qdev_prop_set_uint8(flash, "width", 2);
            qdev_prop_set_uint8(flash, "device-width", 2);
            qdev_prop_set_uint8(flash, "max-device-width", 2);
            qdev_prop_set_bit(flash, "big-endian", false);
            qdev_prop_set_string(flash, "name", bank ? "boot-nor-1" : "boot-nor-0");
            sysbus_realize_and_unref(SYS_BUS_DEVICE(flash), &error_fatal);
            sysbus_mmio_map_overlap(SYS_BUS_DEVICE(flash), 0,
                                    bank ? second_base : 0, 1);
        }
    }
    if (s->primary_x16_nor_enabled) {
        /* The source-selected Intel C3 uses command set 1, not AMD unlocks. */
        bool intel_c3 = s->whole_primary_x16_enabled &&
                        s->primary_x16_nor_id0 == 0x89 &&
                        s->primary_x16_nor_id1 == 0x88c3;
        DeviceState *dev = qdev_new(intel_c3 ? TYPE_PFLASH_CFI01 : TYPE_PFLASH_CFI02);
        unsigned region;

        /* The descriptor-selected Toshiba 0x84 device uses DQ7 to detect
         * completion of erase suspend.  Keep other primary NOR profiles on
         * their existing status behavior. */
        if (!intel_c3 && (s->whole_primary_x16_enabled ||
            (s->primary_x16_write_while_suspended &&
             s->primary_x16_nor_id0 == 0x98 &&
             s->primary_x16_nor_id1 == 0x84 &&
             s->primary_x16_nor_region_count == 3 &&
             s->primary_x16_nor_block_count[0] == 32 &&
             s->primary_x16_nor_region_size[0] == 0x10000 &&
             s->primary_x16_nor_block_count[1] == 8 &&
             s->primary_x16_nor_region_size[1] == 0x2000 &&
             s->primary_x16_nor_block_count[2] == 31 &&
             s->primary_x16_nor_region_size[2] == 0x10000))) {
            qdev_prop_set_bit(dev, "suspended-ready-dq7", true);
        }

        if (s->primary_x16_nor_base + s->primary_x16_nor_size >
            s->primary_nor_size) {
            error_report("primary-x16-nor exceeds primary NOR");
            exit(EXIT_FAILURE);
        }
        dinfo = drive_get(IF_PFLASH, 0, 0);
        if (!dinfo) {
            error_report("primary-x16-nor requires pflash unit 0");
            exit(EXIT_FAILURE);
        }
        qdev_prop_set_drive(dev, "drive", blk_by_legacy_dinfo(dinfo));
        if (s->primary_x16_nor_region_count && !intel_c3) {
            for (region = 0; region < s->primary_x16_nor_region_count;
                 region++) {
                g_autofree char *blocks =
                    g_strdup_printf("num-blocks%u", region);
                g_autofree char *length =
                    g_strdup_printf("sector-length%u", region);

                qdev_prop_set_uint32(
                    dev, blocks, s->primary_x16_nor_block_count[region]
                );
                qdev_prop_set_uint32(
                    dev, length, s->primary_x16_nor_region_size[region]
                );
            }
        } else {
            qdev_prop_set_uint32(
                dev, "num-blocks",
                s->primary_x16_nor_size / s->primary_x16_nor_sector_size
            );
            if (intel_c3) {
                qdev_prop_set_uint64(dev, "sector-length", s->primary_x16_nor_sector_size);
            } else {
                qdev_prop_set_uint32(dev, "sector-length", s->primary_x16_nor_sector_size);
            }
        }
        qdev_prop_set_uint8(dev, "width", 2);
        if (intel_c3) {
            qdev_prop_set_uint8(dev, "device-width", 2);
            qdev_prop_set_uint8(dev, "max-device-width", 2);
            qdev_prop_set_bit(dev, "big-endian", false);
            qdev_prop_set_bit(dev, "sharp-locks", true);
            qdev_prop_set_bit(dev, "defer-erase-confirm", true);
        } else {
            qdev_prop_set_uint8(dev, "mappings", 1);
            qdev_prop_set_uint8(dev, "big-endian", 0);
            qdev_prop_set_uint16(dev, "unlock-addr0", 0x555);
            qdev_prop_set_uint16(dev, "unlock-addr1", 0x2aa);
        }
        qdev_prop_set_uint16(dev, "id0", s->primary_x16_nor_id0);
        qdev_prop_set_uint16(dev, "id1", s->primary_x16_nor_id1);
        qdev_prop_set_uint16(dev, "id2", 0);
        qdev_prop_set_uint16(dev, "id3", 0);
        if (s->primary_x16_write_while_suspended && !intel_c3) {
            qdev_prop_set_bit(dev, "write-while-suspended", true);
        }
        qdev_prop_set_string(dev, "name", "msm5xxx-poc.primary-nor");
        sysbus_realize_and_unref(SYS_BUS_DEVICE(dev), &error_fatal);
        if (intel_c3) {
            /* Closed NV-only driver: instruction bytes below NV stay immutable. */
            s->cpu->legacy_nor_instructions = memory_region_get_ram_ptr(
                sysbus_mmio_get_region(SYS_BUS_DEVICE(dev), 0));
            s->cpu->legacy_nor_instruction_size = 0x180000;
        }
        sysbus_mmio_map_overlap(SYS_BUS_DEVICE(dev), 0,
                                s->primary_x16_nor_base, 1);
    }
    if (s->record_x16_nor_enabled) {
        DeviceState *dev = qdev_new(TYPE_PFLASH_CFI02);
        unsigned unit = s->primary_x16_nor_enabled;
        uint32_t device_size = pow2ceil(s->record_x16_nor_size);

        dinfo = drive_get(IF_PFLASH, 0, unit);
        if (!dinfo) {
            error_report("record-x16-nor requires one pflash drive");
            exit(EXIT_FAILURE);
        }
        qdev_prop_set_drive(dev, "drive", blk_by_legacy_dinfo(dinfo));
        qdev_prop_set_uint32(
            dev, "num-blocks",
            device_size / s->record_x16_nor_sector_size
        );
        qdev_prop_set_uint32(dev, "sector-length",
                             s->record_x16_nor_sector_size);
        qdev_prop_set_uint8(dev, "width", 2);
        qdev_prop_set_uint8(dev, "mappings", 1);
        qdev_prop_set_uint8(dev, "big-endian", 0);
        qdev_prop_set_uint16(dev, "id0", s->record_x16_nor_id0);
        qdev_prop_set_uint16(dev, "id1", s->record_x16_nor_id1);
        qdev_prop_set_uint16(dev, "id2", UINT16_MAX);
        qdev_prop_set_uint16(dev, "id3", UINT16_MAX);
        qdev_prop_set_uint16(dev, "unlock-addr0", 0x555);
        qdev_prop_set_uint16(dev, "unlock-addr1", 0x2aa);
        qdev_prop_set_string(dev, "name", "msm5xxx-poc.record-x16-nor");
        sysbus_realize_and_unref(SYS_BUS_DEVICE(dev), &error_fatal);
        memory_region_init_alias(
            &s->record_x16_nor_alias, OBJECT(machine),
            "msm5xxx-poc.record-x16-nor-aperture",
            sysbus_mmio_get_region(SYS_BUS_DEVICE(dev), 0), 0,
            s->record_x16_nor_size
        );
        memory_region_add_subregion_overlap(
            get_system_memory(), s->record_x16_nor_base,
            &s->record_x16_nor_alias, 1
        );
    }
    if (s->mapped_primary_x16_nor_enabled) {
        DeviceState *dev = qdev_new(TYPE_PFLASH_CFI01);
        DeviceState *upper;
        unsigned unit = s->primary_x16_nor_enabled +
                        s->record_x16_nor_enabled;

        dinfo = drive_get(IF_PFLASH, 0, unit);
        if (!dinfo) {
            error_report("mapped-primary-x16-nor requires two pflash drives");
            exit(EXIT_FAILURE);
        }
        qdev_prop_set_drive(dev, "drive", blk_by_legacy_dinfo(dinfo));
        qdev_prop_set_uint32(
            dev, "num-blocks",
            s->mapped_primary_x16_nor_size /
            s->mapped_primary_x16_nor_sector_size
        );
        qdev_prop_set_uint64(dev, "sector-length",
                             s->mapped_primary_x16_nor_sector_size);
        qdev_prop_set_uint8(dev, "width", 2);
        qdev_prop_set_uint8(dev, "device-width", 2);
        qdev_prop_set_uint8(dev, "max-device-width", 2);
        qdev_prop_set_bit(dev, "big-endian", false);
        qdev_prop_set_uint16(dev, "id0", UINT16_MAX);
        qdev_prop_set_uint16(dev, "id1", UINT16_MAX);
        qdev_prop_set_uint16(dev, "id2", UINT16_MAX);
        qdev_prop_set_uint16(dev, "id3", UINT16_MAX);
        qdev_prop_set_string(dev, "name",
                             "msm5xxx-poc.mapped-primary-x16-nor");
        sysbus_realize_and_unref(SYS_BUS_DEVICE(dev), &error_fatal);
        sysbus_mmio_map_overlap(SYS_BUS_DEVICE(dev), 0,
                                s->mapped_primary_x16_nor_base, 1);

        upper = qdev_new(TYPE_PFLASH_CFI01);
        dinfo = drive_get(IF_PFLASH, 0, unit + 1);
        if (!dinfo) {
            error_report("mapped-primary-x16-nor requires two pflash drives");
            exit(EXIT_FAILURE);
        }
        qdev_prop_set_drive(upper, "drive", blk_by_legacy_dinfo(dinfo));
        qdev_prop_set_uint32(
            upper, "num-blocks",
            s->mapped_primary_x16_nor_size /
            s->mapped_primary_x16_nor_sector_size
        );
        qdev_prop_set_uint64(upper, "sector-length",
                             s->mapped_primary_x16_nor_sector_size);
        qdev_prop_set_uint8(upper, "width", 2);
        qdev_prop_set_uint8(upper, "device-width", 2);
        qdev_prop_set_uint8(upper, "max-device-width", 2);
        qdev_prop_set_bit(upper, "big-endian", false);
        qdev_prop_set_uint16(upper, "id0", UINT16_MAX);
        qdev_prop_set_uint16(upper, "id1", UINT16_MAX);
        qdev_prop_set_uint16(upper, "id2", UINT16_MAX);
        qdev_prop_set_uint16(upper, "id3", UINT16_MAX);
        qdev_prop_set_string(
            upper, "name", "msm5xxx-poc.mapped-primary-x16-nor-upper"
        );
        sysbus_realize_and_unref(SYS_BUS_DEVICE(upper), &error_fatal);
        sysbus_mmio_map_overlap(
            SYS_BUS_DEVICE(upper), 0,
            s->mapped_primary_x16_nor_base + s->mapped_primary_x16_nor_size,
            1
        );
    }
    if (direct_x16_nor_enabled) {
        DeviceState *dev = qdev_new(
            s->amd_x16_nor_enabled ? TYPE_PFLASH_CFI02 : TYPE_PFLASH_CFI01
        );
        unsigned unit = s->primary_x16_nor_enabled +
                        s->record_x16_nor_enabled +
                        2 * s->mapped_primary_x16_nor_enabled;

        dinfo = drive_get(IF_PFLASH, 0, unit);
        if (!dinfo) {
            error_report("direct x16 NOR requires one pflash drive");
            exit(EXIT_FAILURE);
        }
        qdev_prop_set_drive(dev, "drive", blk_by_legacy_dinfo(dinfo));
        qdev_prop_set_uint32(
            dev, "num-blocks",
            s->intel_x16_nor_size / s->intel_x16_nor_sector_size
        );
        qdev_prop_set_uint64(dev, "sector-length",
                             s->intel_x16_nor_sector_size);
        if (s->amd_x16_nor_enabled) {
            qdev_prop_set_uint8(dev, "width", 2);
            qdev_prop_set_uint8(dev, "mappings", 1);
            qdev_prop_set_uint8(dev, "big-endian", 0);
            qdev_prop_set_uint16(dev, "unlock-addr0", 0x555);
            qdev_prop_set_uint16(dev, "unlock-addr1", 0x2aa);
            qdev_prop_set_bit(dev, "write-while-suspended",
                              s->amd_x16_nor_options & 1);
        } else {
            qdev_prop_set_uint8(dev, "width", 2);
            qdev_prop_set_uint8(dev, "device-width", s->intel_adjacent_nv && !s->intel_adjacent_x16 ? 1 : 2);
            qdev_prop_set_uint8(dev, "max-device-width", s->intel_adjacent_nv && !s->intel_adjacent_x16 ? 1 : 2);
            qdev_prop_set_bit(dev, "big-endian", false);
            if (s->intel_adjacent_x16 || s->sharp_primary_nv || s->intel_x16_boot_page) {
                qdev_prop_set_bit(dev, "defer-erase-confirm", true);
            }
            if (s->intel_x16_boot_page) {
                qdev_prop_set_bit(dev, "bottom-boot", true);
                qdev_prop_set_bit(dev, "page-program", true);
            }
            if (s->sharp_primary_nv && !msm5xxx_poc_sharp_boot_block(s)) {
                qdev_prop_set_bit(dev, "sharp-pcr", true);
                qdev_prop_set_bit(dev, "sharp-locks", true);
                qdev_prop_set_bit(dev, "sharp-wp-high", s->sharp_nv_wp_high);
                qdev_prop_set_uint8(dev, "sharp-status-mirror", s->sharp_nv_status_mirror);
            }
        }
        qdev_prop_set_uint16(dev, "id0", s->intel_x16_nor_id0);
        qdev_prop_set_uint16(dev, "id1", s->intel_x16_nor_id1);
        qdev_prop_set_uint16(dev, "id2", 0);
        qdev_prop_set_uint16(dev, "id3", 0);
        qdev_prop_set_string(
            dev, "name",
            s->amd_x16_nor_enabled ? "msm5xxx-poc.amd-x16-nor" :
                                     "msm5xxx-poc.intel-x16-nor"
        );
        sysbus_realize_and_unref(SYS_BUS_DEVICE(dev), &error_fatal);
        sysbus_mmio_map_overlap(SYS_BUS_DEVICE(dev), 0,
                                s->intel_x16_nor_base, 1);
        if (s->intel_x16_nor_enabled &&
                s->mapped_primary_x16_nor_enabled) {
            memory_region_init_alias(
                &s->intel_x16_nor_data_alias, OBJECT(machine),
                "msm5xxx-poc.intel-x16-nor-data-alias",
                sysbus_mmio_get_region(SYS_BUS_DEVICE(dev), 0), 0,
                s->intel_x16_nor_size
            );
            memory_region_add_subregion_overlap(
                get_system_memory(),
                s->intel_x16_nor_base + s->intel_x16_nor_size,
                &s->intel_x16_nor_data_alias, 1
            );
        }
    }
    if (s->fujitsu_x16_nor_enabled) {
        DeviceState *dev = qdev_new(TYPE_PFLASH_CFI02);
        uint32_t device_size = pow2ceil(s->secondary_nor_size);
        uint32_t remaining;
        bool bottom_boot;
        bool dual_boot;

        dinfo = drive_get(IF_PFLASH, 0,
                          s->primary_x16_nor_enabled +
                          s->record_x16_nor_enabled +
                          2 * s->mapped_primary_x16_nor_enabled +
                          direct_x16_nor_enabled);
        if (!dinfo) {
            error_report("fujitsu-x16-nor requires one pflash drive");
            exit(EXIT_FAILURE);
        }
        qdev_prop_set_drive(dev, "drive", blk_by_legacy_dinfo(dinfo));
        bottom_boot = s->secondary_nor_id0 == 0x0004 &&
                      s->secondary_nor_id1 == 0x005f;
        /* AM29DL640G and its Toshiba equivalent: 8 KiB sectors at both ends. */
        dual_boot = s->secondary_nor_size == 0x800000 &&
                    ((s->secondary_nor_id0 == 0x0001 &&
                      s->secondary_nor_id1 == 0x227e) ||
                     (s->secondary_nor_id0 == 0x0098 &&
                      s->secondary_nor_id1 == 0x009c) ||
                     (bottom_boot &&
                      s->secondary_nor_base < s->secondary_primary_size));
        if (bottom_boot || dual_boot) {
            qdev_prop_set_uint32(dev, "num-blocks0", 8);
            qdev_prop_set_uint32(dev, "sector-length0", 0x2000);
            remaining = s->secondary_nor_size - 0x10000;
            if (dual_boot) {
                remaining -= 0x10000;
                qdev_prop_set_uint32(dev, "num-blocks2", 8);
                qdev_prop_set_uint32(dev, "sector-length2", 0x2000);
            }
            qdev_prop_set_uint32(dev, "num-blocks1", remaining / 0x10000);
            qdev_prop_set_uint32(dev, "sector-length1", 0x10000);
        } else {
            qdev_prop_set_uint32(dev, "num-blocks",
                                 device_size / 0x10000);
            qdev_prop_set_uint32(dev, "sector-length", 0x10000);
        }
        qdev_prop_set_uint8(dev, "width", 2);
        qdev_prop_set_uint8(dev, "mappings", 1);
        qdev_prop_set_uint8(dev, "big-endian", 0);
        qdev_prop_set_uint16(dev, "id0", s->secondary_nor_id0);
        qdev_prop_set_uint16(dev, "id1", s->secondary_nor_id1);
        qdev_prop_set_uint16(dev, "id2", 0);
        qdev_prop_set_uint16(dev, "id3", 0);
        qdev_prop_set_uint16(dev, "unlock-addr0", 0x555);
        qdev_prop_set_uint16(dev, "unlock-addr1", 0x2aa);
        qdev_prop_set_string(dev, "name", "msm5xxx-poc.secondary-nor");
        sysbus_realize_and_unref(SYS_BUS_DEVICE(dev), &error_fatal);
        if (device_size != s->secondary_nor_size) {
            memory_region_init_alias(
                &s->secondary_nor_alias, OBJECT(machine),
                "msm5xxx-poc.secondary-nor-aperture",
                sysbus_mmio_get_region(SYS_BUS_DEVICE(dev), 0), 0,
                s->secondary_nor_size
            );
            memory_region_add_subregion(
                get_system_memory(), s->secondary_nor_base,
                &s->secondary_nor_alias
            );
        } else if (s->secondary_nor_base < s->primary_nor_size) {
            sysbus_mmio_map_overlap(SYS_BUS_DEVICE(dev), 0,
                                    s->secondary_nor_base, 1);
        } else {
            sysbus_mmio_map(SYS_BUS_DEVICE(dev), 0, s->secondary_nor_base);
        }
    }
    if (upper_nor_enabled) {
        DeviceState *dev = qdev_new(TYPE_PFLASH_CFI02);
        unsigned unit = s->primary_x16_nor_enabled +
                        s->record_x16_nor_enabled +
                        2 * s->mapped_primary_x16_nor_enabled +
                        direct_x16_nor_enabled +
                        s->fujitsu_x16_nor_enabled;

        dinfo = drive_get(IF_PFLASH, 0, unit);
        if (!dinfo) {
            error_report("upper NOR requires one pflash drive");
            exit(EXIT_FAILURE);
        }
        qdev_prop_set_drive(dev, "drive", blk_by_legacy_dinfo(dinfo));
        qdev_prop_set_uint32(
            dev, "num-blocks",
            MSM5XXX_POC_UPPER_NOR_SIZE /
            MSM5XXX_POC_UPPER_NOR_SECTOR_SIZE
        );
        qdev_prop_set_uint32(dev, "sector-length",
                             MSM5XXX_POC_UPPER_NOR_SECTOR_SIZE);
        qdev_prop_set_uint8(dev, "width",
                           s->upper_x16_nor_enabled ? 2 : 1);
        qdev_prop_set_uint8(dev, "mappings", 1);
        qdev_prop_set_uint8(dev, "big-endian", 0);
        qdev_prop_set_uint16(dev, "id0", UINT16_MAX);
        qdev_prop_set_uint16(dev, "id1", UINT16_MAX);
        qdev_prop_set_uint16(dev, "id2", UINT16_MAX);
        qdev_prop_set_uint16(dev, "id3", UINT16_MAX);
        qdev_prop_set_uint16(dev, "unlock-addr0",
                            s->upper_x16_nor_enabled ? 0x555 : 0xaaa);
        qdev_prop_set_uint16(dev, "unlock-addr1",
                            s->upper_x16_nor_enabled ? 0x2aa : 0x554);
        qdev_prop_set_string(dev, "name", "msm5xxx-poc.upper-nor");
        sysbus_realize_and_unref(SYS_BUS_DEVICE(dev), &error_fatal);
        sysbus_mmio_map(SYS_BUS_DEVICE(dev), 0,
                        MSM5XXX_POC_UPPER_NOR_BASE);
    }
    if (s->ram_reserved_size) {
        uint64_t low_size = s->ram_reserved_base - s->ram_base;
        uint64_t high_offset = low_size + s->ram_reserved_size;

        memory_region_init_alias(&s->ram_low_alias, OBJECT(machine),
                                 "msm5xxx-poc.ram-low", machine->ram, 0,
                                 low_size);
        memory_region_init_alias(&s->ram_high_alias, OBJECT(machine),
                                 "msm5xxx-poc.ram-high", machine->ram,
                                 high_offset, machine->ram_size - high_offset);
        memory_region_add_subregion(get_system_memory(), s->ram_base,
                                    &s->ram_low_alias);
        memory_region_add_subregion(get_system_memory(),
                                    (uint64_t)s->ram_base + high_offset,
                                    &s->ram_high_alias);
    } else {
        memory_region_add_subregion(get_system_memory(), s->ram_base,
                                    machine->ram);
    }
    memory_region_init_ram(&s->bootstrap, NULL, "msm5xxx-poc.bootstrap",
                           MSM5XXX_POC_BOOTSTRAP_SIZE, &error_fatal);
    memory_region_add_subregion(get_system_memory(), MSM5XXX_POC_BOOTSTRAP_BASE,
                                &s->bootstrap);
    if (s->pause_timer_enabled) {
        memory_region_init_io(&s->pause_timer, OBJECT(machine),
                              &msm5xxx_poc_pause_timer_ops, s,
                              "msm5xxx-poc.pause-timer",
                              MSM5XXX_POC_PAUSE_TIMER_SIZE);
        memory_region_add_subregion_overlap(
            get_system_memory(), s->pause_timer_address,
            &s->pause_timer, 1
        );
    }
    memory_region_init_ram(&s->msm, NULL, "msm5xxx-poc.msm",
                           MSM5XXX_POC_MSM_SIZE, &error_fatal);
    memory_region_add_subregion(get_system_memory(), MSM5XXX_POC_MSM_BASE,
                                &s->msm);
    if ((s->boot_sbi_fifo || s->boot_rex_timer || s->boot_power_key ||
         s->boot_wake_input) &&
        !s->boot_nand_word) {
        error_report("SBI/timer/key input requires the admitted word-bootstrap bus");
        exit(EXIT_FAILURE);
    }
    msm5xxx_poc_boot_nand_init(machine, s);
    if (s->boot_power_key || s->boot_wake_input) {
        MemoryRegionSection section = memory_region_find(
            get_system_memory(), 0x48000040, 4);
        if (!section.mr || !memory_region_is_ram(section.mr) ||
            section.offset_within_address_space != 0x48000040 ||
            !int128_ge(section.size, int128_make64(4)) ||
            section.offset_within_region > memory_region_size(section.mr) ||
            memory_region_size(section.mr) - section.offset_within_region < 4) {
            memory_region_unref(section.mr);
            error_report("boot GPIO inputs require the source-bound control backing");
            exit(EXIT_FAILURE);
        }
        s->boot_power_key_backing = (uint8_t *)memory_region_get_ram_ptr(section.mr) +
            section.offset_within_region;
        memory_region_unref(section.mr);
        memory_region_init_io(&s->boot_power_key_region, OBJECT(machine),
            &msm5xxx_poc_boot_power_key_ops, s, "boot-gpio-inputs", 4);
        memory_region_add_subregion_overlap(get_system_memory(), 0x48000040,
                                            &s->boot_power_key_region, 10);
    }
    if (s->boot_rex_timer) {
        s->boot_rex_deadline = timer_new_ns(QEMU_CLOCK_VIRTUAL,
                                          msm5xxx_poc_boot_rex_expired, s);
    }
    if (s->standalone_boot_events) {
        if (s->boot_nand_size) {
            error_report("standalone boot events conflict with bootstrap NAND");
            exit(EXIT_FAILURE);
        }
        MemoryRegionSection section = memory_region_find(
            get_system_memory(), 0x80000000, sizeof(s->boot_events_backing));
        bool conflict = section.mr != NULL;

        memory_region_unref(section.mr);
        if (conflict) {
            error_report("standalone boot events overlap an existing route");
            exit(EXIT_FAILURE);
        }
        memory_region_init_io(&s->boot_events_region, OBJECT(machine),
                              &msm5xxx_poc_boot_events_ops, s,
                              "boot-events", sizeof(s->boot_events_backing));
        memory_region_add_subregion(get_system_memory(), 0x80000000,
                                    &s->boot_events_region);
        if (s->boot_dual_nor) {
            unsigned i;

            msm5xxx_poc_boot_control_init(s);
            for (i = 0; i < 2; i++) {
                hwaddr base = i ? (s->boot_dual_nor_low_lcd ? 0x30040000 :
                                    s->boot_dual_nor_wide_lcd ? 0x28080000 : 0x28000100) :
                                    (s->boot_dual_nor_low_lcd ? 0x30000000 : 0x28000000);
                hwaddr length = !i && s->boot_dual_nor_wide_lcd ? 8 : 2;
                MemoryRegionSection port = memory_region_find(get_system_memory(), base, length);
                bool occupied = port.mr != NULL;

                memory_region_unref(port.mr);
                if (occupied) {
                    error_report("boot LCD port overlaps an existing route");
                    exit(EXIT_FAILURE);
                }
                s->boot_lcd_context[i].machine = s;
                s->boot_lcd_context[i].data = i != 0;
                memory_region_init_io(&s->boot_lcd_region[i], OBJECT(machine),
                    &msm5xxx_poc_boot_lcd_ops, &s->boot_lcd_context[i],
                    i ? "boot-lcd-data" : "boot-lcd-command", length);
                memory_region_add_subregion(get_system_memory(), base,
                                            &s->boot_lcd_region[i]);
            }
        }
        qemu_register_reset(msm5xxx_poc_standalone_boot_events_reset, s);
    }
    {
        static const hwaddr bases[] = { 0x58000000, 0x58000008, 0x60000240, 0x88004010 };
        static const char *names[] = { "boot-output-580-0", "boot-output-580-8",
                                      "boot-output-600", "boot-output-880" };
        /* The legacy clock already backs the output at window offset 0x10. */
        const bool enabled[] = { s->boot_output_580, s->boot_output_580,
                                 s->boot_output_600,
                                 s->boot_output_880 && !s->boot_legacy_clock };
        unsigned i;

        for (i = 0; i < ARRAY_SIZE(bases); i++) {
            unsigned size = i < 2 ? 2 : 4;
            MemoryRegionSection section;
            bool conflict;

            if (!enabled[i]) {
                continue;
            }
            section = memory_region_find(get_system_memory(), bases[i], size);
            conflict = section.mr != NULL;
            memory_region_unref(section.mr);
            if (conflict) {
                error_report("boot output overlaps an existing route");
                exit(EXIT_FAILURE);
            }
            memory_region_init_io(&s->boot_output_regions[i], OBJECT(machine),
                i < 2 ? &msm5xxx_poc_boot_output_16_ops : &msm5xxx_poc_boot_output_32_ops,
                &s->boot_output_values[i], names[i], size);
            memory_region_add_subregion(get_system_memory(), bases[i],
                                        &s->boot_output_regions[i]);
        }
    }
    if (s->boot_ebi_config) {
        msm5xxx_boot_control_init(&s->boot_ebi_control, OBJECT(machine));
    }
    msm5xxx_poc_a80_init(machine, s);
    if (!!s->external_ram_base != !!s->external_ram_size ||
        (s->external_ram_size &&
         ((uint64_t)s->external_ram_base + s->external_ram_size >
          (UINT64_C(1) << 32) || (s->external_ram_base & 0xfff) ||
          (s->external_ram_size & 0xfff)))) {
        error_report("external RAM requires aligned nonzero base and size within the 32-bit bus");
        exit(EXIT_FAILURE);
    }
    if (s->external_ram_size) {
        MemoryRegionSection section = memory_region_find(
            get_system_memory(), s->external_ram_base, s->external_ram_size);
        bool conflict = section.mr != NULL;

        memory_region_unref(section.mr);
        if (conflict) {
            error_report("external RAM overlaps a machine or external-device window");
            exit(EXIT_FAILURE);
        }
        memory_region_init_ram(&s->external_ram, NULL,
            "msm5xxx-poc.external-ram", s->external_ram_size, &error_fatal);
        memory_region_add_subregion(get_system_memory(), s->external_ram_base,
                                    &s->external_ram);
    }
    msm5xxx_poc_signal_memory_init(machine, s);
    msm5xxx_poc_boot_legacy_init(machine, s);
    msm5xxx_poc_boot_legacy_map_init(machine, s);
    if (s->boot_w18) {
        DriveInfo *drive = drive_get(IF_PFLASH, 0, 0);
        BlockBackend *backend = drive ? blk_by_legacy_dinfo(drive) : NULL;
        DeviceState *flash;
        if (!s->standalone_boot_events || s->boot_dual_nor || !backend ||
            !blk_supports_write_perm(backend) || blk_getlength(backend) != 0x800000) {
            error_report("W18 boot flash requires an exclusive writable 8 MiB backend");
            exit(EXIT_FAILURE);
        }
        flash = qdev_new(TYPE_PFLASH_CFI01);
        qdev_prop_set_drive(flash, "drive", backend);
        qdev_prop_set_uint32(flash, "num-blocks", 128);
        qdev_prop_set_uint64(flash, "sector-length", 0x10000);
        qdev_prop_set_uint8(flash, "width", 2);
        qdev_prop_set_uint8(flash, "device-width", 2);
        qdev_prop_set_uint8(flash, "max-device-width", 2);
        qdev_prop_set_uint16(flash, "id0", 0x89);
        qdev_prop_set_uint16(flash, "id1", 0x8865);
        qdev_prop_set_bit(flash, "w18", true);
        qdev_prop_set_string(flash, "name", "boot-w18");
        sysbus_realize_and_unref(SYS_BUS_DEVICE(flash), &error_fatal);
        sysbus_mmio_map_overlap(SYS_BUS_DEVICE(flash), 0, 0, 1);
    }

    if (s->byte_dcs_lcd) {
        static const hwaddr ports[] = { 0x40000000, 0x401e0004 };
        unsigned port;
        for (port = 0; port < ARRAY_SIZE(ports); port++) {
            MemoryRegionSection section = memory_region_find(get_system_memory(), ports[port], 1);
            bool conflict = section.mr != NULL;
            memory_region_unref(section.mr);
            if (conflict) {
                error_report("byte DCS LCD port overlaps an existing route");
                exit(EXIT_FAILURE);
            }
            s->byte_dcs_port[port].machine = s;
            s->byte_dcs_port[port].data = port != 0;
            memory_region_init_io(&s->byte_dcs_region[port], OBJECT(machine),
                &msm5xxx_poc_byte_dcs_ops, &s->byte_dcs_port[port],
                port ? "byte-dcs-data" : "byte-dcs-command", 1);
            memory_region_add_subregion(get_system_memory(), ports[port],
                                        &s->byte_dcs_region[port]);
        }
    }

    msm5xxx_poc_mdsp_init(machine, s);
    {
        const struct { hwaddr base; uint64_t size; bool enabled; } windows[] = {
            { 0x09000000, 0x1000, s->external_cs09_enabled },
            { 0x0a000000, 0x1000, s->external_cs0a_enabled },
            { 0x09000070, 1, s->external_strap_value && !s->external_cs09_enabled },
            { 0x08000000, 0x1000000, s->external_dsp_memory },
            { 0x08c00000, 0x1000, s->external_window_08c },
            { 0x1a000000, 0x1000, s->external_window_1a || s->external_lcd_1a },
            { 0x0b000408, 2, s->experimental_contract_status_0b408 },
            { 0x0b000000, 0x1000, s->experimental_contract_window_0b },
            { 0x18000000, 0x1000, s->experimental_contract_window_18 || s->external_lcd_18 },
            { 0x1c000000, 0x1000, s->experimental_contract_window_1c || s->external_lcd_1c },
        };

        for (i = 0; i < ARRAY_SIZE(windows); i++) {
            MemoryRegionSection section;
            bool conflict;

            if (!windows[i].enabled) {
                continue;
            }
            section = memory_region_find(get_system_memory(), windows[i].base,
                                         windows[i].size);
            conflict = section.mr != NULL;
            memory_region_unref(section.mr);
            if (conflict) {
                error_report("external window at 0x%08" HWADDR_PRIx
                             " conflicts with another memory owner",
                             windows[i].base);
                exit(EXIT_FAILURE);
            }
            if (msm5xxx_poc_external_ram_overlaps(s, windows[i].base,
                                                  windows[i].size)) {
                error_report("external RAM overlaps an external window");
                exit(EXIT_FAILURE);
            }
        }
    }
    if (s->external_indexed_18) {
        static const hwaddr addresses[] = { 0x18080000, 0x180c0000 };

        for (i = 0; i < ARRAY_SIZE(addresses); i++) {
            MemoryRegionSection section = memory_region_find(
                get_system_memory(), addresses[i], 2);
            bool conflict = section.mr != NULL;

            memory_region_unref(section.mr);
            if (conflict) {
                error_report("indexed register port conflicts with another memory owner");
                exit(EXIT_FAILURE);
            }
            s->external_indexed_18_context[i].machine = s;
            s->external_indexed_18_context[i].data = i == 1;
            memory_region_init_io(&s->external_indexed_18_regions[i],
                OBJECT(machine), &msm5xxx_poc_indexed_18_ops,
                &s->external_indexed_18_context[i],
                i ? "msm5xxx-poc.indexed-18-data" : "msm5xxx-poc.indexed-18-selector", 2);
            memory_region_add_subregion(get_system_memory(), addresses[i],
                                       &s->external_indexed_18_regions[i]);
        }
        qemu_register_reset(msm5xxx_poc_indexed_18_reset, s);
        msm5xxx_poc_indexed_18_reset(s);
    }
    if (s->external_cs09_enabled) {
        memory_region_init_ram(&s->external_cs09, NULL,
            "msm5xxx-poc.external-cs09", 0x1000, &error_fatal);
        memory_region_add_subregion(get_system_memory(), 0x09000000,
                                    &s->external_cs09);
    }
    if (s->external_cs0a_enabled) {
        memory_region_init_ram(&s->external_cs0a, NULL,
            "msm5xxx-poc.external-cs0a", 0x1000, &error_fatal);
        memory_region_add_subregion(get_system_memory(), 0x0a000000,
                                    &s->external_cs0a);
    }
    if (s->external_strap_value) {
        if (s->external_cs09_enabled) {
            ((uint8_t *)memory_region_get_ram_ptr(&s->external_cs09))[0x70] =
                s->external_strap_value;
        } else {
            memory_region_init_ram(&s->external_strap_region, NULL,
                "msm5xxx-poc.external-strap", 1, &error_fatal);
            *(uint8_t *)memory_region_get_ram_ptr(&s->external_strap_region) =
                s->external_strap_value;
            memory_region_add_subregion(get_system_memory(), 0x09000070,
                                        &s->external_strap_region);
        }
    }
    if (s->external_dsp_memory) {
        /* Source-bounded QDSP program/data aperture. Controller registers have
         * their existing overlay; uploading code never executes a host binary.
         * shortcut: DSP execution is not modeled; upgrade for a proven mailbox
         * consumer requiring DSP-generated responses.
         */
        memory_region_init_ram(&s->external_dsp_region, NULL,
            "msm5xxx-poc.external-dsp-memory", 0x1000000, &error_fatal);
        memory_region_add_subregion_overlap(get_system_memory(), 0x08000000,
                                            &s->external_dsp_region, -1);
    }
    if (s->external_window_08c) {
        memory_region_init_ram(&s->external_window_region_08c, NULL,
            "msm5xxx-poc.external-window-08c", 0x1000, &error_fatal);
        memory_region_add_subregion(get_system_memory(), 0x08c00000,
                                    &s->external_window_region_08c);
    }
    if (s->external_window_1a) {
        memory_region_init_ram(&s->external_window_region_1a, NULL,
            "msm5xxx-poc.external-window-1a", 0x1000, &error_fatal);
        memory_region_add_subregion_overlap(get_system_memory(), 0x1a000000,
                                            &s->external_window_region_1a, -100);
    }
    if (s->experimental_contract_window_0b) {
        memory_region_init_ram(&s->experimental_contract_region_0b, NULL,
            "msm5xxx-poc.experimental-contract-window-0b", 0x1000,
            &error_fatal);
        memory_region_add_subregion(get_system_memory(), 0x0b000000,
                                    &s->experimental_contract_region_0b);
    }
    if (s->experimental_contract_status_0b408) {
        memory_region_init_io(&s->experimental_contract_status_0b408_region,
            OBJECT(machine), &msm5xxx_poc_experimental_status_ops, s,
            "msm5xxx-poc.experimental-contract-status-0b408", 2);
        memory_region_add_subregion_overlap(get_system_memory(), 0x0b000408,
            &s->experimental_contract_status_0b408_region, 50);
    }
    if (s->experimental_contract_window_18) {
        memory_region_init_ram(&s->experimental_contract_region_18, NULL,
            "msm5xxx-poc.experimental-contract-window-18", 0x1000,
            &error_fatal);
        memory_region_add_subregion_overlap(get_system_memory(), 0x18000000,
                                            &s->experimental_contract_region_18, -100);
    }
    if (s->experimental_contract_window_1c) {
        memory_region_init_ram(&s->experimental_contract_region_1c, NULL,
            "msm5xxx-poc.experimental-contract-window-1c", 0x1000,
            &error_fatal);
        memory_region_add_subregion_overlap(get_system_memory(), 0x1c000000,
                                            &s->experimental_contract_region_1c, -100);
    }
    if (s->boot_upload_enabled) {
        uint64_t audio_end = (uint64_t)s->audio_base + s->audio_data_offset + 1;
        if (s->direct_lcd_enabled ||
            (s->audio_enabled && s->audio_base < 0x02820008 && audio_end > 0x02820000)) {
            error_report("boot upload conflicts with LCD/audio control");
            exit(EXIT_FAILURE);
        }
        s->boot_upload.program = g_malloc0(0x400000);
        msm5xxx_boot_upload_reset(&s->boot_upload);
        memory_region_init_io(&s->boot_upload_region, OBJECT(machine),
                              &msm5xxx_poc_boot_upload_ops, s,
                              "msm5xxx-poc.boot-upload", 8);
        memory_region_add_subregion(get_system_memory(), 0x02820000,
                                    &s->boot_upload_region);
    }
    if (s->external_uart_tx_log && !s->external_uart) {
        error_report("external UART TX logging requires external-uart=on");
        exit(EXIT_FAILURE);
    }
    if (s->experimental_contract_lcd_1c_selector && !s->external_lcd_1c) {
        error_report("experimental-contract-lcd-1c-selector requires external-lcd-1c=on");
        exit(EXIT_FAILURE);
    }
    if (s->external_lcd_18_window && !s->external_lcd_18) {
        error_report("external-lcd-18-window requires external-lcd-18=on");
        exit(EXIT_FAILURE);
    }
    if (s->external_lcd_18_dcs && !s->external_lcd_18) {
        error_report("external-lcd-18-dcs requires external-lcd-18=on");
        exit(EXIT_FAILURE);
    }
    if (!msm5xxx_poc_external_lcd_18_data_configuration_valid(s)) {
        error_report("external-lcd-18 window and DCS modes are exclusive; data offset must be 0x40000 or 0x80000 and requires either mode");
        exit(EXIT_FAILURE);
    }
    if (!msm5xxx_poc_external_uart_configuration_valid(s)) {
        error_report("external UART aperture conflicts with uart-console");
        exit(EXIT_FAILURE);
    }
    if (s->external_uart) {
        memory_region_init_io(&s->external_uart_region, OBJECT(machine),
            &msm5xxx_poc_external_uart_ops, s,
            "msm5xxx-poc.external-uart", 0x14);
        memory_region_add_subregion_overlap(get_system_memory(), 0x03000b10,
                                            &s->external_uart_region, 50);
    }
    {
        static const uint32_t bases[] = { 0x18000000, 0x1c000000, 0x1a000000 };
        static const char *names[] = {
            "msm5xxx-poc.external-lcd-18",
            "msm5xxx-poc.external-lcd-1c",
            "msm5xxx-poc.external-lcd-1a"
        };
        const bool enabled[] = { s->external_lcd_18, s->external_lcd_1c,
                                 s->external_lcd_1a };
        for (i = 0; i < ARRAY_SIZE(bases); i++) {
            if (enabled[i]) {
                s->external_lcd_context[i].machine = s;
                s->external_lcd_context[i].index = i;
                memory_region_init_io(&s->external_lcd_region[i], OBJECT(machine),
                    &msm5xxx_poc_external_lcd_ops,
                    &s->external_lcd_context[i], names[i], 0x1000);
                memory_region_add_subregion_overlap(get_system_memory(), bases[i],
                                                    &s->external_lcd_region[i], 50);
                if (i == 1 && !s->experimental_contract_lcd_1c_selector) {
                    MemoryRegionSection data = memory_region_find(
                        get_system_memory(), 0x1c002000, 2);
                    bool occupied = data.mr != NULL;

                    memory_region_unref(data.mr);
                    if (!occupied) {
                        /* shortcut: data-port readback aliases offset 2; upgrade when panel read semantics are known. */
                        memory_region_init_alias(&s->external_lcd_1c_data_region,
                            OBJECT(machine), "msm5xxx-poc.external-lcd-1c-data",
                            &s->external_lcd_region[i], 2, 2);
                        memory_region_add_subregion(get_system_memory(), 0x1c002000,
                                                    &s->external_lcd_1c_data_region);
                    }
                }
            }
        }
    }
    if (s->external_lcd_18_register_offset) {
        qemu_register_reset(msm5xxx_poc_external_lcd_register_reset, s);
        msm5xxx_poc_external_lcd_register_reset(s);
    }
    if (s->external_lcd_18_window || s->external_lcd_18_dcs) {
        uint32_t data_address = 0x18000000 +
            (s->external_lcd_18_data_offset ?
             s->external_lcd_18_data_offset : 0x40000);
        MemoryRegionSection section = memory_region_find(
            get_system_memory(), data_address, 2);
        bool conflict = section.mr != NULL;

        memory_region_unref(section.mr);
        if (conflict || msm5xxx_poc_external_ram_overlaps(
                s, data_address, 2)) {
            error_report("external LCD pixel port conflicts with another memory owner");
            exit(EXIT_FAILURE);
        }
        memory_region_init_io(&s->external_lcd_18_window_region,
            OBJECT(machine), &msm5xxx_poc_external_lcd_18_window_ops, s,
            "msm5xxx-poc.external-lcd-18-window", 2);
        memory_region_add_subregion(get_system_memory(), data_address,
                                    &s->external_lcd_18_window_region);
        qemu_register_reset(msm5xxx_poc_external_lcd_18_window_reset, s);
        msm5xxx_poc_external_lcd_18_window_reset(s);
    }
    if (s->experimental_contract_gpio_pmic_serial) {
        unsigned offset;
        bool conflict = s->gpio_ready_bit21 ||
                        s->experimental_contract_gpio_bit9_low ||
                        s->board_status_input_enabled ||
                        s->raw_nand_main_enabled || s->small_nand_enabled ||
                        s->board_revision_enabled || s->eeprom_gpio_enabled ||
                        s->matrix_input_enabled || s->ready_poll_enabled;

        for (offset = 0; offset < 0x3c && !conflict; offset++) {
            MemoryRegionSection section = memory_region_find(
                get_system_memory(), MSM5XXX_POC_MSM_BASE + 0x6e8 + offset, 1);
            conflict = section.mr != &s->msm ||
                       !int128_eq(section.size, int128_make64(1));
            memory_region_unref(section.mr);
        }
        if (conflict) {
            error_report("GPIO serial contract conflicts with another GPIO owner");
            exit(EXIT_FAILURE);
        }
    }
    if (s->gpio_ready_bit21 || s->experimental_contract_gpio_bit9_low) {
        MemoryRegionSection section = memory_region_find(
            get_system_memory(), 0x03000720, 4);
        uint64_t board_status_size = s->board_status_input_descriptor ? 2 : 1;
        bool board_status_overlap = s->board_status_input_enabled &&
            s->board_status_input_address < 0x03000724 &&
            (uint64_t)s->board_status_input_address + board_status_size >
                0x03000720;
        bool conflict = section.mr != &s->msm ||
                        !int128_eq(section.size, int128_make64(4)) ||
            (s->raw_nand_ready_address &&
             s->raw_nand_ready_address < 0x03000724 &&
             (uint64_t)s->raw_nand_ready_address + 2 > 0x03000720 &&
             s->raw_nand_ready_address != 0x03000720) ||
            (s->small_nand_ready_address &&
             s->small_nand_ready_address < 0x03000724 &&
             (uint64_t)s->small_nand_ready_address + 2 > 0x03000720 &&
             s->small_nand_ready_address != 0x03000720) ||
            (board_status_overlap &&
             (s->board_status_input_address != 0x03000720 ||
              s->board_status_input_descriptor)) ||
            (s->experimental_contract_gpio_bit9_low &&
             s->small_nand_enabled &&
             s->small_nand_ready_address == 0x03000720 &&
             (s->small_nand_ready_mask & 0x200)) ||
            (s->experimental_contract_gpio_bit9_low &&
             s->board_status_input_enabled &&
             s->board_status_input_address == 0x03000721 &&
             (s->board_status_input_mask & 2)) ||
            (s->experimental_contract_gpio_bit9_low &&
             s->board_status_input_enabled &&
             s->board_status_input_address == 0x03000720 &&
             (s->board_status_input_mask & 0x200)) ||
            (s->board_revision_enabled && s->board_revision_address < 0x03000724 &&
             (uint64_t)s->board_revision_address + 4 > 0x03000720) ||
            (s->eeprom_gpio_enabled && s->eeprom_gpio_base < 0x03000724 &&
             (uint64_t)s->eeprom_gpio_base + MSM5XXX_POC_EEPROM_GPIO_SIZE >
                0x03000720) ||
            s->matrix_input_loop || s->matrix_input_kp_low5 ||
            s->matrix_input_sv130_low5 || s->matrix_input_row734 ||
            (s->ready_poll_enabled &&
             (s->ready_status_address == 0x03000720 ||
              s->ready_pulse_address == 0x03000720 ||
              (s->ready_poll_control_enabled &&
               s->ready_control_address == 0x03000720)));
        memory_region_unref(section.mr);
        if (conflict) {
            error_report("GPIO input contract conflicts with another GPIO owner");
            exit(EXIT_FAILURE);
        }
    }
    if (s->ma5_irq_configured) {
        /* Target-rate clocks qualify only after guest PLL writes infer CLKI. */
        if (!s->ma5_byte_ns || (!s->ma5_clki_hz && !s->ma5_target_rate_hz) ||
            !s->rex_irq_enabled ||
            !s->rex_irq_c80 || s->rex_irq_read_consume ||
            s->rex_irq_status_address != 0x03000c80 ||
            s->rex_irq_enable_address != 0x03000c94 ||
            s->rex_irq_handler_address != (s->ma5_irq_route[MA5R_SOC_DISPATCH] & ~1u) ||
            s->rex_irq_handler_slot != s->ma5_irq_route[MA5R_EXCEPTION_SLOT] ||
            (s->eeprom_gpio_enabled && s->eeprom_gpio_base < 0x03000758 &&
             (uint64_t)s->eeprom_gpio_base + MSM5XXX_POC_EEPROM_GPIO_SIZE > 0x0300074c)) {
            error_report("experimental-ma5-irq-route requires matching MA5/c80 route and exclusive triggers");
            exit(EXIT_FAILURE);
        }
        /* Three GPIO banks share this aperture with two SoC IRQ banks. */
        s->rex_irq_controller_size = MAX(s->rex_irq_controller_size, 0x3a);
        memory_region_init_io(&s->ma5_trigger_region, OBJECT(machine),
                              &msm5xxx_poc_ma5_trigger_ops, s,
                              "msm5xxx-poc.ma5-gpio-trigger", 12);
        memory_region_add_subregion_overlap(get_system_memory(), 0x0300074c,
                                            &s->ma5_trigger_region, 1);
        warn_report("experimental MA5 GPIO/parent IRQ: live callback gates; auxiliary paths unverified");
    }
    if (s->ma3_gpio_irq_configured) {
        if (s->ma5_irq_configured || !s->audio_ma3 || !s->rex_irq_enabled ||
            s->rex_irq_read_consume ||
            !msm5xxx_poc_ma3_gpio_irq_rex_profile_valid(
                s->rex_irq_c80, s->rex_irq_copied,
                s->rex_irq_status_address, s->rex_irq_enable_address,
                s->rex_irq_mask, s->rex_irq_vector_target,
                s->rex_irq_wrapper_address, s->rex_irq_handler_slot,
                s->rex_irq_handler_address, s->rex_irq_handler_size,
                s->rex_irq_callback_slot, s->rex_irq_callback_address,
                s->rex_irq_bank_count) ||
            (s->eeprom_gpio_enabled && s->eeprom_gpio_base < 0x03000758 &&
             (uint64_t)s->eeprom_gpio_base + MSM5XXX_POC_EEPROM_GPIO_SIZE >
                 0x0300074c)) {
            error_report("ma3-gpio-irq requires the C80/MA3 route and exclusive GPIO trigger aperture");
            exit(EXIT_FAILURE);
        }
        s->rex_irq_controller_size = MAX(s->rex_irq_controller_size, 0x3a);
        memory_region_init_io(&s->ma5_trigger_region, OBJECT(machine),
                              &msm5xxx_poc_ma5_trigger_ops, s,
                              "msm5xxx-poc.ma3-gpio-trigger", 12);
        memory_region_add_subregion_overlap(get_system_memory(), 0x0300074c,
                                            &s->ma5_trigger_region, 1);
        warn_report("MA3 GPIO parent IRQ: live callback and relocated descriptor gates");
    }
    if (s->sleep_counter) {
        memory_region_init_io(&s->sleep_counter_region, OBJECT(machine),
                              &msm5xxx_poc_sleep_counter_ops, s,
                              "msm5xxx-poc.sleep-counter", 1);
        memory_region_add_subregion_overlap(get_system_memory(), 0x03000740,
                                            &s->sleep_counter_region, 2);
    }
    if (s->board_revision_enabled) {
        memory_region_init_io(&s->board_revision, OBJECT(machine),
                              &msm5xxx_poc_board_revision_ops, s,
                              "msm5xxx-poc.board-revision", 4);
        memory_region_add_subregion_overlap(
            get_system_memory(), s->board_revision_address,
            &s->board_revision, 1
        );
    }
    if (s->dmd_5500_enabled) {
        memory_region_init_io(&s->dmd_5500_start, OBJECT(machine),
                              &msm5xxx_poc_dmd_5500_start_ops, s,
                              "msm5xxx-poc.dmd-5500-start",
                              MSM5XXX_POC_DMD5500_SIZE);
        memory_region_add_subregion_overlap(
            get_system_memory(), msm5xxx_poc_dmd_5500_start_address(s),
            &s->dmd_5500_start, 1
        );
        memory_region_init_io(&s->dmd_5500_completion, OBJECT(machine),
                              &msm5xxx_poc_dmd_5500_completion_ops, s,
                              "msm5xxx-poc.dmd-5500-completion",
                              MSM5XXX_POC_DMD5500_SIZE);
        memory_region_add_subregion_overlap(
            get_system_memory(), msm5xxx_poc_dmd_5500_completion_address(s),
            &s->dmd_5500_completion, 1
        );
    }
    if (s->raw_nand_main_enabled) {
        int64_t length;
        int ret;

        s->raw_nand_blk = blk_by_name(MSM5XXX_POC_RAW_NAND_DRIVE);
        if (!s->raw_nand_blk) {
            error_report("raw-nand-main requires drive "
                         MSM5XXX_POC_RAW_NAND_DRIVE);
            exit(EXIT_FAILURE);
        }
        ret = blk_set_perm(s->raw_nand_blk,
                           BLK_PERM_CONSISTENT_READ | BLK_PERM_WRITE,
                           BLK_PERM_ALL, &error_fatal);
        if (ret < 0) {
            exit(EXIT_FAILURE);
        }
        length = blk_getlength(s->raw_nand_blk);
        if (length < 0) {
            error_report("raw NAND state length failed: %s",
                         strerror(-length));
            exit(EXIT_FAILURE);
        }
        if (length != s->raw_nand_data_size) {
            error_report("raw NAND state is 0x%" PRIx64
                         " bytes, expected 0x%x", length,
                         s->raw_nand_data_size);
            exit(EXIT_FAILURE);
        }
        s->raw_nand_backing = g_malloc(s->raw_nand_data_size);
        s->raw_nand_program = g_malloc(s->raw_nand_page_size);
        ret = blk_pread(s->raw_nand_blk, 0, s->raw_nand_data_size,
                        s->raw_nand_backing, 0);
        if (ret < 0) {
            error_report("raw NAND state read failed: %s", strerror(-ret));
            exit(EXIT_FAILURE);
        }
        msm5xxx_poc_raw_nand_controller_reset(s);
    }
    if (s->eeprom_gpio_enabled) {
        DeviceState *dev = qdev_new(TYPE_MSM5XXX_24LCXX);
        MSM5xxx24LCxxState *eeprom = MSM5XXX_24LCXX(dev);
        I2CBus *bus = i2c_init_bus(DEVICE(s->cpu), "eeprom-i2c");
        DriveInfo *eeprom_dinfo = drive_get(IF_MTD, 0, 0);

        if (!eeprom_dinfo) {
            error_report("eeprom-24lcxx-gpio requires one MTD drive");
            exit(EXIT_FAILURE);
        }
        eeprom->capacity = s->eeprom_capacity;
        qdev_prop_set_drive(dev, "drive", blk_by_legacy_dinfo(eeprom_dinfo));
        qdev_prop_set_uint8(dev, "address", 0x50);
        qdev_realize_and_unref(dev, BUS(bus), &error_fatal);
        bitbang_i2c_init(&s->eeprom_i2c, bus);
        s->eeprom_sda = 1;
        memory_region_init_io(&s->eeprom_gpio, OBJECT(machine),
                              &msm5xxx_poc_eeprom_gpio_ops, s,
                              "msm5xxx-poc.eeprom-gpio",
                              MSM5XXX_POC_EEPROM_GPIO_SIZE);
        memory_region_add_subregion_overlap(
            get_system_memory(), s->eeprom_gpio_base,
            &s->eeprom_gpio, 1
        );
    }
    if (s->rex_irq_enabled) {
        if (s->rex_irq_sv130_overlay) {
            MemoryRegionSection section = memory_region_find(
                get_system_memory(), 0x030007a0, 4);
            bool conflict = section.mr != &s->msm ||
                section.offset_within_region != 0x7a0 ||
                !int128_eq(section.size, int128_make64(4));
            if (section.mr) {
                memory_region_unref(section.mr);
            }
            if (conflict || !s->memory_profile_enabled ||
                (uint64_t)0x00de5d00 + 0x27c > s->primary_nor_size ||
                0xe416 > s->primary_nor_size) {
                error_report("SV130 IRQ requires exclusive arm and bounded ROM source");
                exit(EXIT_FAILURE);
            }
        }
        if (!s->rex_irq_read_consume &&
            s->rex_irq_status_address == 0x03000620 &&
            s->rex_irq_enable_address == 0x03000628) {
            /* Include the source-backed FIQ mask halfwords at 638/63c. */
            s->rex_irq_controller_size = MAX(s->rex_irq_controller_size, 0x1e);
        }
        s->rex_irq_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL,
                                        msm5xxx_poc_rex_irq_tick, s);
        memory_region_init_io(&s->rex_irq_controller, OBJECT(machine),
                              &msm5xxx_poc_rex_irq_ops, s,
                              "msm5xxx-poc.rex-irq",
                              s->rex_irq_controller_size);
        memory_region_add_subregion_overlap(
            get_system_memory(), s->rex_irq_status_address,
            &s->rex_irq_controller, 1
        );
        if (s->rex_irq_c80 && !s->rex_irq_read_consume &&
            !s->rex_irq_arm_address) {
            s->rex_irq_armed = true;
            s->rex_irq_next = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) +
                              s->rex_irq_interval;
            msm5xxx_poc_rex_irq_schedule(s);
        } else if (s->rex_irq_copied) {
            MemoryRegionSection section;
            uint64_t ram_end = (uint64_t)s->ram_base + machine->ram_size;
            bool conflict;

            section = memory_region_find(get_system_memory(), 0x030007a0, 4);
            conflict = section.mr != &s->msm ||
                       section.offset_within_region != 0x7a0 ||
                       !int128_eq(section.size, int128_make64(4));
            if (section.mr) {
                memory_region_unref(section.mr);
            }
            if (conflict || !s->memory_profile_enabled ||
                s->rex_irq_wrapper_rom + (uint64_t)s->rex_irq_wrapper_size > s->primary_nor_size ||
                s->rex_irq_vector_rom + (uint64_t)16 > s->primary_nor_size ||
                s->rex_irq_halfword_arm_pc + (uint64_t)2 > s->primary_nor_size ||
                s->rex_irq_handler_address + (uint64_t)s->rex_irq_handler_size > s->primary_nor_size ||
                s->rex_irq_callback_address + (uint64_t)2 > s->primary_nor_size ||
                s->rex_irq_vector_target < s->ram_base ||
                s->rex_irq_vector_target + (uint64_t)16 > ram_end ||
                s->rex_irq_handler_slot < s->ram_base ||
                s->rex_irq_handler_slot + (uint64_t)4 > ram_end ||
                s->rex_irq_callback_slot < s->ram_base ||
                s->rex_irq_callback_slot + (uint64_t)4 > ram_end) {
                error_report("Copied IRQ route requires bounded primary sources, RAM slots and exclusive arm backing");
                exit(EXIT_FAILURE);
            }
            memory_region_init_io(&s->rex_irq_arm, OBJECT(machine),
                &msm5xxx_poc_rex_copied_arm_ops, s,
                "msm5xxx-poc.rex-copied-arm", 4);
            memory_region_add_subregion_overlap(get_system_memory(),
                0x030007a0, &s->rex_irq_arm, 1);
        } else if (s->rex_irq_sv130_overlay) {
            memory_region_init_io(&s->rex_irq_arm, OBJECT(machine),
                                  &msm5xxx_poc_sv130_arm_ops, s,
                                  "msm5xxx-poc.sv130-arm", 4);
            memory_region_add_subregion_overlap(get_system_memory(),
                                                0x030007a0, &s->rex_irq_arm, 1);
        } else {
            memory_region_init_io(&s->rex_irq_arm, OBJECT(machine),
                                  &msm5xxx_poc_rex_irq_arm_ops, s,
                                  "msm5xxx-poc.rex-irq-arm", 1);
            memory_region_add_subregion_overlap(
                get_system_memory(), s->rex_irq_arm_address,
                &s->rex_irq_arm, 1
            );
        }
    }
    s->sbi_raw_input_realized = true;
    if (s->sbi_raw_input_enabled) {
        if (!msm5xxx_poc_sbi_raw_input_valid(s)) {
            error_report("sbi-raw-input-profile requires full SBI, a byte input "
                         "and a read PC inside primary NOR");
            exit(EXIT_FAILURE);
        }
        qemu_register_reset(msm5xxx_poc_sbi_raw_input_reset, s);
        s->sbi_raw_input_registered = true;
        msm5xxx_poc_sbi_raw_input_reset(s);
    }
    s->sbi_status = s->sbi_enabled ? MSM5XXX_POC_SBI_OBSERVING :
                                     MSM5XXX_POC_SBI_DISABLED;
    if (s->sbi_enabled) {
        memory_region_init_io(&s->sbi, OBJECT(machine), &msm5xxx_poc_sbi_ops,
                              s, "msm5xxx-poc.sbi", MSM5XXX_POC_SBI_SIZE);
        memory_region_add_subregion_overlap(get_system_memory(),
                                            MSM5XXX_POC_SBI_BASE,
                                            &s->sbi, 1);
    }
    if (s->external_intel_nv) {
        DeviceState *dev = qdev_new(TYPE_PFLASH_CFI01);
        uint32_t *f = s->external_intel_fields;
        MemoryRegionSection section = memory_region_find(get_system_memory(), f[0], f[1]);
        bool conflict = section.mr != NULL;

        memory_region_unref(section.mr);
        dinfo = drive_get(IF_PFLASH, 0, 0);
        if (conflict || !dinfo || s->primary_x16_nor_enabled ||
            s->record_x16_nor_enabled || s->mapped_primary_x16_nor_enabled ||
            s->intel_x16_nor_enabled || s->amd_x16_nor_enabled ||
            s->fujitsu_x16_nor_enabled || s->protected_nor_enabled) {
            error_report("external Intel NOR conflicts with another storage owner");
            exit(EXIT_FAILURE);
        }
        qdev_prop_set_drive(dev, "drive", blk_by_legacy_dinfo(dinfo));
        qdev_prop_set_uint32(dev, "num-blocks", f[1] / f[2]);
        qdev_prop_set_uint64(dev, "sector-length", f[2]);
        qdev_prop_set_uint8(dev, "width", 2);
        qdev_prop_set_uint8(dev, "device-width", 2);
        qdev_prop_set_uint8(dev, "max-device-width", 2);
        qdev_prop_set_bit(dev, "big-endian", false);
        qdev_prop_set_bit(dev, "sharp-pcr", true);
        qdev_prop_set_bit(dev, "sharp-locks", true);
        qdev_prop_set_uint8(dev, "sharp-status-mirror", 1);
        qdev_prop_set_uint16(dev, "id0", f[4]);
        qdev_prop_set_uint16(dev, "id1", f[5]);
        qdev_prop_set_string(dev, "name", "msm5xxx-poc.external-intel-nv");
        sysbus_realize_and_unref(SYS_BUS_DEVICE(dev), &error_fatal);
        sysbus_mmio_map(SYS_BUS_DEVICE(dev), 0, f[0]);
        if (f[3] != f[0]) {
            if (f[3] > s->primary_nor_size - 4) {
                error_report("external Intel identify aperture exceeds primary ROM");
                exit(EXIT_FAILURE);
            }
            memory_region_init_io(&s->external_intel_probe, OBJECT(machine),
                                  &msm5xxx_poc_external_intel_probe_ops, s,
                                  "msm5xxx-poc.external-intel-probe", 4);
            memory_region_add_subregion_overlap(get_system_memory(), f[3],
                                                &s->external_intel_probe, 2);
        }
        qemu_register_reset(msm5xxx_poc_external_intel_reset, s);
    }
    if (s->sbi_a00_enabled) {
        qemu_register_reset(msm5xxx_poc_sbi_a00_reset, s);
        msm5xxx_poc_sbi_a00_reset(s);
        memory_region_init_io(&s->sbi_a00, OBJECT(machine),
                              &msm5xxx_poc_sbi_a00_ops, s,
                              "msm5xxx-poc.sbi-a00", 0x18);
        memory_region_add_subregion_overlap(get_system_memory(), 0x03000a00,
                                            &s->sbi_a00, 1);
        memory_region_init_io(&s->sbi_a80, OBJECT(machine),
                              &msm5xxx_poc_sbi_a80_ops, s,
                              "msm5xxx-poc.sbi-a80", 4);
        memory_region_add_subregion_overlap(get_system_memory(), 0x03000a80,
                                            &s->sbi_a80, 1);
    }
    if (s->dc0_board_adc_value <= UINT8_MAX) {
        memory_region_init_io(&s->dc0, OBJECT(machine), &msm5xxx_poc_dc0_ops,
                              s, "msm5xxx-poc.dc0", MSM5XXX_POC_DC0_SIZE);
        memory_region_add_subregion_overlap(get_system_memory(),
                                            MSM5XXX_POC_DC0_BASE,
                                            &s->dc0, 1);
    }
    if (s->raw_nand_main_enabled) {
        memory_region_init_io(&s->raw_nand_data, OBJECT(machine),
                              &msm5xxx_poc_raw_nand_data_ops, s,
                              "msm5xxx-poc.raw-nand-data", 2);
        memory_region_add_subregion(get_system_memory(),
                                    s->raw_nand_data_address,
                                    &s->raw_nand_data);
        memory_region_init_io(&s->raw_nand_address, OBJECT(machine),
                              &msm5xxx_poc_raw_nand_address_ops, s,
                              "msm5xxx-poc.raw-nand-address", 1);
        memory_region_add_subregion(get_system_memory(),
                                    s->raw_nand_address_address,
                                    &s->raw_nand_address);
        memory_region_init_io(&s->raw_nand_command, OBJECT(machine),
                              &msm5xxx_poc_raw_nand_command_ops, s,
                              "msm5xxx-poc.raw-nand-command", 1);
        memory_region_add_subregion(get_system_memory(),
                                    s->raw_nand_command_address,
                                    &s->raw_nand_command);

    }
    s->lcd029_realized = true;
    if (s->lcd029_enabled) {
        MemoryRegionSection section = memory_region_find(
            get_system_memory(), 0x02900000, sizeof(s->lcd029_backing));
        bool conflict = section.mr != NULL || s->raw_nand_main_enabled;
        if (section.mr) {
            memory_region_unref(section.mr);
        }
        if (conflict) {
            error_report("LCD029 experiment conflicts with an existing memory/NAND owner");
            exit(EXIT_FAILURE);
        }
        memory_region_init_io(&s->lcd029_region, OBJECT(machine),
            &msm5xxx_poc_lcd029_ops, s, "msm5xxx-poc.lcd029", sizeof(s->lcd029_backing));
        memory_region_add_subregion(get_system_memory(), 0x02900000,
                                     &s->lcd029_region);
    }
    memory_region_init_io(&s->lcd_aperture, OBJECT(machine),
                          &msm5xxx_poc_lcd_aperture_ops, s,
                          "msm5xxx-poc.lcd-aperture",
                          MSM5XXX_POC_LCD_APERTURE_SIZE);
    memory_region_add_subregion_overlap(
        get_system_memory(), MSM5XXX_POC_LCD_APERTURE_BASE,
        &s->lcd_aperture, -1
    );
    for (i = 0; i < MSM5XXX_POC_LCD_PORTS; i++) {
        if ((upper_nor_enabled &&
             msm5xxx_poc_lcd_bases[i] >= MSM5XXX_POC_UPPER_NOR_BASE) ||
            (direct_x16_nor_enabled &&
             msm5xxx_poc_lcd_bases[i] >= s->intel_x16_nor_base &&
             msm5xxx_poc_lcd_bases[i] <
                 s->intel_x16_nor_base + s->intel_x16_nor_size) ||
            (s->raw_nand_main_enabled &&
             msm5xxx_poc_lcd_bases[i] == s->raw_nand_data_address)) {
            continue;
        }
        s->lcd_port[i].machine = s;
        s->lcd_port[i].index = i;
        memory_region_init_io(&s->lcd[i], OBJECT(machine),
                              msm5xxx_poc_ma5_shared_lcd_port(s) == (int)i ?
                              &msm5xxx_poc_ma5_shared_lcd_ops :
                              &msm5xxx_poc_lcd_ops, &s->lcd_port[i],
                              "msm5xxx-poc.lcd", MSM5XXX_POC_LCD_SIZE);
        memory_region_add_subregion(get_system_memory(),
                                    msm5xxx_poc_lcd_bases[i],
                                    &s->lcd[i]);
        if (msm5xxx_poc_ma5_shared_lcd_port(s) == (int)i) {
            s->audio_shared_lcd = true;
        }
    }
    if (s->direct_lcd_enabled) {
        memory_region_init_io(&s->direct_lcd_vram, OBJECT(machine),
                              &msm5xxx_poc_direct_lcd_ops, s,
                              "msm5xxx-poc.direct-lcd-vram",
                              sizeof(s->direct_lcd_pixels));
        memory_region_add_subregion_overlap(get_system_memory(), 0x02800000,
                                            &s->direct_lcd_vram, 2);
        memory_region_init_io(&s->direct_lcd_control, OBJECT(machine),
                              &msm5xxx_poc_direct_lcd_control_ops, s,
                              "msm5xxx-poc.direct-lcd-control",
                              sizeof(s->direct_lcd_registers));
        memory_region_add_subregion(get_system_memory(), 0x02820000,
                                    &s->direct_lcd_control);
    }
    if (s->uart2_tx_ready_enabled) {
        memory_region_init_io(&s->uart2_tx_ready_region, OBJECT(machine),
                              &msm5xxx_poc_uart2_tx_ready_ops, s,
                              "msm5xxx-poc.uart2-tx-ready", 1);
        memory_region_add_subregion_overlap(get_system_memory(), 0x030007c0,
                                            &s->uart2_tx_ready_region, 2);
    }
    if (s->lcd_trace_enabled) {
        memory_region_init_ram(&s->lcd_trace, NULL,
                               "msm5xxx-poc.lcd-trace",
                               MSM5XXX_POC_LCD_TRACE_SIZE, &error_fatal);
        s->lcd_trace_backing = memory_region_get_ram_ptr(&s->lcd_trace);
        memory_region_add_subregion(get_system_memory(),
                                    MSM5XXX_POC_LCD_TRACE_BASE,
                                    &s->lcd_trace);
    }
    if (s->lcd_trace_chardev) {
        Chardev *chr = qemu_chr_find(s->lcd_trace_chardev);

        if (!chr) {
            error_report("lcd-trace-chardev '%s' not found",
                         s->lcd_trace_chardev);
            exit(EXIT_FAILURE);
        }
        qemu_chr_fe_init(&s->lcd_trace_chr, chr, &error_fatal);
        s->lcd_trace_buffer = g_byte_array_sized_new(4096);
        if (s->display_native) {
            s->display_bridge = msm5xxx_display_bridge_new(
                &s->lcd_trace_chr, s->lcd_trace_buffer);
        }
        s->lcd_trace_timer = timer_new_ms(QEMU_CLOCK_VIRTUAL,
                                          msm5xxx_poc_lcd_trace_flush, s);
        timer_mod(s->lcd_trace_timer,
                  qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + 33);
    }
    if (s->input_chardev) {
        Chardev *chr = qemu_chr_find(s->input_chardev);

        if (!chr) {
            error_report("input-chardev '%s' not found", s->input_chardev);
            exit(EXIT_FAILURE);
        }
        qemu_chr_fe_init(&s->input_chr, chr, &error_fatal);
        qemu_chr_fe_set_handlers(
            &s->input_chr, msm5xxx_poc_host_input_can_read,
            msm5xxx_poc_host_input_read, NULL, NULL, s, NULL, true
        );
        if (s->board_status_input_enabled) {
            /* Positive capability/readback; old transports ignore kind 10. */
            msm5xxx_poc_board_status_stream_write(s, false);
        }
    } else if (s->matrix_input_host_enabled) {
        error_report("matrix-input requires input-chardev");
        exit(EXIT_FAILURE);
    }
    if (s->audio_stream_chardev) {
        Chardev *chr = qemu_chr_find(s->audio_stream_chardev);

        if (!chr) {
            error_report("audio-stream-chardev '%s' not found",
                         s->audio_stream_chardev);
            exit(EXIT_FAILURE);
        }
        qemu_chr_fe_init(&s->audio_stream_chr, chr, &error_fatal);
    }
    s->ready_poll_status = s->ready_poll_enabled ?
        MSM5XXX_POC_READY_OBSERVING : MSM5XXX_POC_READY_DISABLED;
    if (s->ready_poll_enabled && !s->ready_poll_lcd_enabled) {
        memory_region_init_io(&s->ready_status, OBJECT(machine),
                              &msm5xxx_poc_ready_status_ops, s,
                              "msm5xxx-poc.ready-status", 1);
        memory_region_add_subregion_overlap(get_system_memory(),
                                            s->ready_status_address,
                                            &s->ready_status, 1);
        memory_region_init_io(&s->ready_pulse, OBJECT(machine),
                              &msm5xxx_poc_ready_pulse_ops, s,
                              "msm5xxx-poc.ready-pulse", 1);
        memory_region_add_subregion_overlap(get_system_memory(),
                                            s->ready_pulse_address,
                                            &s->ready_pulse, 1);
        if (s->ready_poll_control_enabled) {
            memory_region_init_io(&s->ready_control, OBJECT(machine),
                                  &msm5xxx_poc_ready_control_ops, s,
                                  "msm5xxx-poc.ready-control", 1);
            memory_region_add_subregion_overlap(get_system_memory(),
                                                s->ready_control_address,
                                                &s->ready_control, 1);
        }
    }
    msm5xxx_poc_uart_register_file_from_ready(s);
    s->uart_console_realized = true;
    if (s->uart_console_enabled) {
        memory_region_init_io(&s->uart_console_region, OBJECT(machine),
                              &msm5xxx_poc_uart_console_ops, s,
                              "msm5xxx-poc.uart-console",
                              s->uart_console_register_file ? 0x38 : 0x24);
        memory_region_add_subregion_overlap(get_system_memory(),
                                            s->uart_console_base,
                                            &s->uart_console_region, 2);
        s->uart_console_mapped = true;
        qemu_register_reset(msm5xxx_poc_uart_console_reset, s);
        msm5xxx_poc_uart_console_reset(s);
    }
    if (s->board_status_input_enabled) {
        s->board_status_input_backing =
            s->board_status_input_level & s->board_status_input_mask;
        memory_region_init_io(&s->board_status_input, OBJECT(machine),
                              ((s->gpio_ready_bit21 ||
                                s->experimental_contract_gpio_bit9_low) &&
                               s->board_status_input_address ==
                                   MSM5XXX_POC_MSM_BASE + 0x720) ?
                                  &msm5xxx_poc_gpio_bank_ops :
                              s->board_status_input_descriptor ?
                                  &msm5xxx_poc_board_status_halfword_ops :
                                  &msm5xxx_poc_board_status_input_ops, s,
                              "msm5xxx-poc.board-status-input",
                              ((s->gpio_ready_bit21 ||
                                s->experimental_contract_gpio_bit9_low) &&
                               s->board_status_input_address ==
                                   MSM5XXX_POC_MSM_BASE + 0x720) ? 4 :
                              s->board_status_input_descriptor ? 2 : 1);
        if (!msm5xxx_poc_matrix_wire_board_shared(s)) {
            memory_region_add_subregion_overlap(
                get_system_memory(), s->board_status_input_address,
                &s->board_status_input, 2
            );
        }
    }
    if ((s->gpio_ready_bit21 ||
         (s->legacy_cdma && s->legacy_profile_enabled && s->legacy_profile[7] == 0x118) ||
         s->experimental_contract_gpio_bit9_low ||
         s->experimental_contract_gpio_pmic_serial) &&
        !(s->board_status_input_enabled &&
          s->board_status_input_address == 0x03000720 &&
          !s->board_status_input_descriptor) &&
        !(s->raw_nand_main_enabled &&
          s->raw_nand_ready_address == 0x03000720) &&
        !(s->small_nand_enabled &&
          s->small_nand_ready_address == 0x03000720)) {
        uint64_t primary_start = s->ram_base;
        bool primary_ram_overlaps_msm = machine->ram_size &&
            primary_start < (uint64_t)MSM5XXX_POC_MSM_BASE +
                            MSM5XXX_POC_MSM_SIZE &&
            (primary_start >= MSM5XXX_POC_MSM_BASE ||
             machine->ram_size >
                 (uint64_t)MSM5XXX_POC_MSM_BASE - primary_start);

        /* Unprofiled overlapping RAM would outrank the late MSM aliases. */
        if (!s->memory_profile_enabled && primary_ram_overlaps_msm) {
            error_report("generic GPIO inputs require non-overlapping primary RAM "
                         "without memory-profile");
            exit(EXIT_FAILURE);
        }
        memory_region_transaction_begin();
        /* Keep RAM direct outside the selected GPIO input aperture. */
        memory_region_del_subregion(get_system_memory(), &s->msm);
        uint32_t gpio_bank = s->experimental_contract_gpio_pmic_serial ?
                             0x6e8 : 0x720;

        memory_region_init_alias(&s->msm_gpio_low_alias, OBJECT(machine),
                                 "msm5xxx-poc.msm-gpio-low", &s->msm,
                                 0, gpio_bank);
        memory_region_init_alias(&s->msm_gpio_high_alias, OBJECT(machine),
                                 "msm5xxx-poc.msm-gpio-high", &s->msm,
                                 0x724, MSM5XXX_POC_MSM_SIZE - 0x724);
        /* Keep late RAM aliases below earlier MMIO owners in priority. */
        memory_region_add_subregion_overlap(
            get_system_memory(), MSM5XXX_POC_MSM_BASE,
            &s->msm_gpio_low_alias, -1);
        memory_region_add_subregion_overlap(get_system_memory(),
                                            MSM5XXX_POC_MSM_BASE + 0x724,
                                            &s->msm_gpio_high_alias, -1);
        memory_region_init_io(&s->gpio_bank_region, OBJECT(machine),
                              &msm5xxx_poc_gpio_bank_ops, s,
                              "msm5xxx-poc.gpio-bank",
                              s->experimental_contract_gpio_pmic_serial ?
                                  0x3c : 4);
        memory_region_add_subregion(get_system_memory(),
                                    MSM5XXX_POC_MSM_BASE +
                                      (s->experimental_contract_gpio_pmic_serial ?
                                       0x6e8 : 0x720),
                                    &s->gpio_bank_region);
        if (s->experimental_contract_gpio_pmic_serial) {
            qemu_register_reset(msm5xxx_poc_gpio_pmic_serial_reset, s);
            msm5xxx_poc_gpio_pmic_serial_reset(s);
        }
        memory_region_transaction_commit();
    }
    if (s->board_status_input_enabled &&
        (!s->matrix_input_enabled || s->matrix_input_low5) &&
        s->board_status_input_descriptor == 0x01816618 &&
        s->board_status_input_address == MSM5XXX_POC_MSM_BASE + 0x720 &&
        s->board_status_input_mask == 1) {
        memory_region_init_io(&s->sd810_accessory_input, OBJECT(machine),
                              &msm5xxx_poc_sd810_accessory_ops, s,
                              "msm5xxx-poc.sd810-accessory-input", 2);
        memory_region_add_subregion_overlap(get_system_memory(),
            MSM5XXX_POC_MSM_BASE + 0x724, &s->sd810_accessory_input, 2);
    }
    if (s->matrix_input_external_wires) {
        uint32_t addresses[] = { s->matrix_input_address,
            s->matrix_input_wire_port[0], s->matrix_input_wire_port[1] };

        if (!s->external_cs09_enabled || s->matrix_input_halfword ||
            s->matrix_input_gpio || s->matrix_input_wires) {
            error_report("matrix-external-wires requires an exclusive CS09 sense plane");
            exit(EXIT_FAILURE);
        }
        for (unsigned index = 0; index < ARRAY_SIZE(addresses); index++) {
            MemoryRegionSection section;
            bool valid;

            if (!msm5xxx_poc_matrix_external_word_address(addresses[index])) {
                error_report("matrix-external-wires address exceeds CS09 backing");
                exit(EXIT_FAILURE);
            }
            section = memory_region_find(get_system_memory(), addresses[index], 4);
            valid = section.mr == &s->external_cs09 &&
                section.offset_within_region == addresses[index] - 0x09000000 &&
                int128_eq(section.size, int128_make64(4));
            if (section.mr) {
                memory_region_unref(section.mr);
            }
            if (!valid) {
                error_report("matrix-external-wires overlaps another register owner");
                exit(EXIT_FAILURE);
            }
        }
    }
    if (s->matrix_input_enabled) {
        memory_region_init_io(&s->matrix_input, OBJECT(machine),
                              s->matrix_input_external_wires ?
                                  &msm5xxx_poc_matrix_external_ops :
                              s->matrix_input_halfword ?
                                  &msm5xxx_poc_matrix_halfword_ops :
                                  &msm5xxx_poc_matrix_input_ops, s,
                              "msm5xxx-poc.matrix-input",
                              s->matrix_input_external_wires ? 4 :
                              s->matrix_input_halfword ? 2 : 1);
        memory_region_add_subregion_overlap(
            get_system_memory(), s->matrix_input_address,
            &s->matrix_input, 1
        );
    }
    if (s->matrix_input_encoded) {
        memory_region_init_io(&s->matrix_input_encoded_row, OBJECT(machine),
                              &msm5xxx_poc_matrix_encoded_row_ops, s,
                              "msm5xxx-poc.matrix-encoded-row", 2);
        memory_region_add_subregion_overlap(
            get_system_memory(), MSM5XXX_POC_MSM_BASE + 0x728,
            &s->matrix_input_encoded_row, 1
        );
    }
    if (s->audio_packet_clear_pulse && !s->audio_packet_sequence) {
        error_report("audio-packet-clear-pulse requires audio-packet-sequence");
        exit(EXIT_FAILURE);
    }
    if (s->audio_packet_sequence && !s->audio_packet_begin) {
        error_report("audio-packet-sequence requires experimental-audio-packet-bus");
        exit(EXIT_FAILURE);
    }
    if (s->audio_packet_begin) {
        if (!s->memory_profile_enabled || s->audio_enabled ||
            s->audio_packet_begin < 6 || (s->audio_packet_begin & 1) ||
            s->primary_nor_size < 72 ||
            s->audio_packet_begin - 6 > s->primary_nor_size - 72) {
            error_report("experimental-audio-packet-bus requires a primary "
                         "NOR wrapper, memory-profile and no other audio profile");
            exit(EXIT_FAILURE);
        }
        warn_report("experimental audio packet interface: synchronous partial "
                    "register/RAM consumer; timing, queries and renderer unavailable");
    }
    if (s->audio_sites_enabled) {
        bool have_index_site = false;
        bool have_data_site = false;
        unsigned index;

        if (!s->audio_ma3 && s->audio_site_count > 64) {
            error_report("non-MA3 audio-sites limited to 64 entries");
            exit(EXIT_FAILURE);
        }
        for (index = 0; index < s->audio_site_count; index++) {
            if (!s->audio_enabled ||
                s->audio_site_port[index] > s->audio_data_offset) {
                error_report("audio-sites port is outside audio-aperture");
                exit(EXIT_FAILURE);
            }
            have_index_site |= s->audio_site_write[index] &&
                               s->audio_site_port[index] == 0;
            have_data_site |= s->audio_site_write[index] &&
                              s->audio_site_port[index] ==
                              s->audio_data_offset;
        }
        if (!have_index_site || !have_data_site) {
            error_report("audio-sites requires index and data write sites");
            exit(EXIT_FAILURE);
        }
    }
    if (s->ma5_clki_hz && !s->ma5_byte_ns) {
        error_report("experimental-ma5-clki-hz requires experimental-ma5-byte-ns");
        exit(EXIT_FAILURE);
    }
    if (s->ma5_target_rate_hz &&
        (!s->ma5_byte_ns || s->ma5_clki_hz || s->ma5_target_rate_hz < 8000u ||
         s->ma5_target_rate_hz > 96000u)) {
        error_report("experimental-ma5-target-rate-hz requires byte timing, "
                     "no explicit CLKI, and an 8..96 kHz target");
        exit(EXIT_FAILURE);
    }
    if (s->ma5_pcm_output_enabled &&
        (!s->audio_enabled || !s->audio_ma5 || !s->ma5_byte_ns ||
         !s->audio_sites_enabled || !s->audio_pcm_enabled)) {
        error_report("experimental-ma5-pcm-output requires MA5 byte transport, "
                     "owned audio sites and host PCM enabled");
        exit(EXIT_FAILURE);
    }
    if (s->ma5_clki_hz) {
        warn_report("experimental MA5 counter: supplied CLKI=%" PRIu64
                    " Hz; START-driven empty-FIFO clock is unverified; "
                    "cumulative delayed deadlines and late-packet catchup are "
                    "experimental; no calibrated physical clock", s->ma5_clki_hz);
    }
    if (s->ma5_target_rate_hz) {
        warn_report("temporary MA5 clock inference: runtime PLL bytes derive CLKI "
                    "for target=%" PRIu64 " Hz; not a physical oscillator measurement",
                    s->ma5_target_rate_hz);
    }
    if (s->ma5_byte_ns) {
        bool status_read = false, data_read = false;

        for (unsigned site = 0; site < s->audio_site_count; site++) {
            status_read |= !s->audio_site_write[site] && !s->audio_site_port[site];
            data_read |= !s->audio_site_write[site] &&
                         s->audio_site_port[site] == s->audio_data_offset;
        }
        if (!s->audio_enabled || !s->audio_ma5 || !s->audio_sites_enabled ||
            !status_read || !data_read || s->experimental_audio_readback) {
            error_report("experimental-ma5-byte-ns requires MA5 byte "
                         "index/data read/write sites and exclusive readback");
            exit(EXIT_FAILURE);
        }
        if (s->ma5_target_rate_hz) {
            warn_report("temporary MA5 class: byte service period=%" PRIu64
                        " ns; PLL-derived CLKI targets %" PRIu64
                        " Hz, both uncalibrated; unsupported PLL/readback falls back",
                        s->ma5_byte_ns, s->ma5_target_rate_hz);
        } else {
            warn_report("experimental MA5: service period=%" PRIu64 " ns; "
                        "uncalibrated byte scheduling, cold reset only, "
                        "B1 requires supplied or inferred CLKI; GPIO IRQ needs separate route; "
                        "WT PCM only under separate opt-in", s->ma5_byte_ns);
        }
        s->ma5_audio_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL,
                                         msm5xxx_poc_ma5_audio_tick, s);
    } else if (s->audio_ma5 && s->audio_base != 0x02840000) {
        error_report("unqualified MA5 aperture requires experimental-ma5-byte-ns");
        exit(EXIT_FAILURE);
    }
    if (s->experimental_audio_readback) {
        bool status_read = false, data_read = false;
        unsigned index;
        for (index = 0; index < s->audio_site_count; index++) {
            status_read |= !s->audio_site_write[index] &&
                           s->audio_site_port[index] == 0;
            data_read |= !s->audio_site_write[index] &&
                         s->audio_site_port[index] == s->audio_data_offset;
        }
        if (!s->audio_enabled || s->audio_ma2 || !s->audio_sites_enabled ||
            !status_read || !data_read) {
            error_report("experimental-audio-readback requires an opaque "
                         "audio aperture and index/data read/write sites");
            exit(EXIT_FAILURE);
        }
        warn_report("experimental audio readback: inferred reset values and "
                    "synchronous capacity; unknown results remain rejected");
    }
    if (s->audio_enabled && !s->audio_ma2 && !s->audio_sites_enabled) {
        error_report("opaque audio-aperture requires audio-sites");
        exit(EXIT_FAILURE);
    }
    if (s->audio_ma2 && !s->audio_sites_enabled &&
        (s->audio_shared_lcd ||
         (s->audio_base >= MSM5XXX_POC_LCD_APERTURE_BASE +
                           MSM5XXX_POC_LCD_APERTURE_SIZE &&
          s->audio_base != 0x02880000))) {
        error_report("shared or relocated MA2 aperture requires owned audio sites");
        exit(EXIT_FAILURE);
    }
    if (s->audio_ma3) {
        if (!s->audio_sites_enabled) {
            error_report("MA3 requires owned audio sites");
            exit(EXIT_FAILURE);
        }
        if (s->audio_base < (uint64_t)s->ram_base + machine->ram_size &&
            (uint64_t)s->audio_base + s->audio_data_offset + 1 >
                s->ram_base) {
            if (!msm5xxx_poc_ma3_ram_overlap_profile_valid(
                    s, machine->ram_size)) {
                error_report("MA3 RAM overlap requires the confirmed SC indexed profile and exact four owner sites");
                exit(EXIT_FAILURE);
            }
            s->audio_ram_overlap_enabled = true;
        }
        s->ma3_audio_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL,
                                          msm5xxx_poc_ma3_audio_tick, s);
    }
    if (s->audio_enabled) {
        bool ma5_pcm_output = s->audio_ma5 && s->ma5_pcm_output_enabled &&
                              s->audio_sites_enabled;

        if (((s->audio_ma2 || s->audio_ma3) && s->audio_sites_enabled) || ma5_pcm_output) {
            struct audsettings settings = {
                MSM5XXX_AUDIO_SAMPLE_RATE, 2, AUDIO_FORMAT_S16, 0
            };

            qemu_mutex_init(&s->audio_synth_lock);
            qemu_mutex_init(&s->audio_core_lock);
            s->audio_synth_lock_initialized = true;
            s->audio_core_lock_initialized = true;
            if (ma5_pcm_output) {
                if (msm5xxx_ma5_pcm_output_init(
                        &s->ma5_pcm_output, &s->ma5_pcm_storage[0][0],
                        MSM5XXX_AUDIO_MAX_FRAMES) != MSM5XXX_MA5_PCM_OK) {
                    warn_report("experimental MA5 PCM queue initialization failed; "
                                "MA5 device remains enabled");
                    s->ma5_pcm_output_enabled = false;
                } else {
                    s->ma5_pcm_initialized = true;
                    s->ma5_wt_engine = ma5_wt_engine_new(
                        qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL),
                        msm5xxx_poc_ma5_pcm_emit, s);
                    if (!s->ma5_wt_engine) {
                        warn_report("experimental MA5 WT renderer allocation failed; "
                                    "MA5 device remains enabled");
                        s->ma5_pcm_output_enabled = false;
                        s->ma5_pcm_initialized = false;
                    } else {
                        const char *path = getenv("MSM5XXX_MA5_ROM");
                        if (path && *path) {
                            uint8_t contents[0x4000];
                            FILE *file = fopen(path, "rb");
                            bool ok = file &&
                                fread(contents, 1, sizeof(contents), file) == sizeof(contents) &&
                                fgetc(file) == EOF && !ferror(file);
                            if (file && fclose(file)) ok = false;
                            if (!ok || !ma5_wt_engine_set_rom(s->ma5_wt_engine,
                                                               contents, sizeof(contents))) {
                                error_report("MA5 ROM load failed: expected 16384 readable bytes");
                                exit(1);
                            }
                        }
                    }
                }
            }
            if (s->audio_pcm_enabled && !s->audio_stream_chardev &&
                (!ma5_pcm_output || s->ma5_pcm_initialized)) {
                Error *audio_error = NULL;

                s->audio_backend = machine->audiodev ?
                    audio_be_by_name(machine->audiodev, &audio_error) :
                    audio_get_default_audio_be(&audio_error);
                if (s->audio_backend) {
                    s->audio_voice = AUD_open_out(
                        s->audio_backend, NULL, "msm5xxx-audio", s,
                        msm5xxx_poc_audio_backend_callback, &settings);
                }
                if (!s->audio_voice) {
                    if (audio_error) {
                        error_report_err(audio_error);
                    } else {
                        warn_report("MSM5xxx audio backend unavailable");
                    }
                } else {
                    AUD_set_active_out(s->audio_voice, false);
                }
            }
            if (s->audio_ma2) {
                s->ma2_audio_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL,
                                                  msm5xxx_poc_ma2_audio_tick, s);
            }
        }
        if (s->audio_ma2 && !s->audio_shared_lcd &&
            s->audio_base >= MSM5XXX_POC_LCD_APERTURE_BASE +
                             MSM5XXX_POC_LCD_APERTURE_SIZE) {
            MemoryRegionSection section = memory_region_find(
                get_system_memory(), s->audio_base, s->audio_data_offset + 1);
            bool conflict = section.mr != NULL;
            if (section.mr) {
                memory_region_unref(section.mr);
            }
            if (conflict) {
                error_report("MA2 audio-aperture overlaps an existing region");
                exit(EXIT_FAILURE);
            }
            memory_region_init_io(&s->audio_opaque, OBJECT(machine),
                                  &msm5xxx_poc_ma2_window_ops, s,
                                  "msm5xxx-poc.ma2-window",
                                  s->audio_data_offset + 1);
            memory_region_add_subregion(get_system_memory(), s->audio_base,
                                        &s->audio_opaque);
        }
        if (!s->audio_ma2 && !s->audio_shared_lcd) {
            if (upper_nor_enabled &&
                s->audio_base < MSM5XXX_POC_UPPER_NOR_BASE +
                                MSM5XXX_POC_UPPER_NOR_SIZE &&
                (uint64_t)s->audio_base + s->audio_data_offset + 1 >
                    MSM5XXX_POC_UPPER_NOR_BASE) {
                error_report("opaque audio-aperture overlaps upper NOR");
                exit(EXIT_FAILURE);
            }
            if (s->audio_ram_overlap_enabled) {
                memory_region_init_io(
                    &s->audio_ram_overlap, OBJECT(machine),
                    &msm5xxx_poc_audio_ram_overlap_ops, s,
                    "msm5xxx-poc.audio-ram-overlap",
                    s->audio_data_offset + 7
                );
                memory_region_add_subregion_overlap(
                    get_system_memory(), (uint64_t)s->audio_base - 3,
                    &s->audio_ram_overlap, 1
                );
            } else {
                memory_region_init_io(
                    &s->audio_opaque, OBJECT(machine),
                    &msm5xxx_poc_audio_opaque_ops, s,
                    "msm5xxx-poc.audio-opaque", s->audio_data_offset + 1
                );
                memory_region_add_subregion(get_system_memory(), s->audio_base,
                                            &s->audio_opaque);
            }
        }
    }
    if (!msm5xxx_poc_tone_source_sites_valid(s)) {
        error_report("tone-write-sites requires distinct mapped Thumb stores and tone");
        exit(EXIT_FAILURE);
    }
    if (s->tone_enabled) {
        if (!s->audio_synth_lock_initialized) {
            qemu_mutex_init(&s->audio_synth_lock);
            qemu_mutex_init(&s->audio_core_lock);
            s->audio_synth_lock_initialized = true;
            s->audio_core_lock_initialized = true;
        }
        msm5xxx_tone_init(&s->tone);
        s->tone_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL,
                                     msm5xxx_poc_tone_tick, s);
        if (s->audio_pcm_enabled && !s->audio_stream_chardev &&
            !s->audio_voice) {
            struct audsettings settings = {
                MSM5XXX_AUDIO_SAMPLE_RATE, 2, AUDIO_FORMAT_S16, 0
            };
            Error *audio_error = NULL;

            s->audio_backend = machine->audiodev ?
                audio_be_by_name(machine->audiodev, &audio_error) :
                audio_get_default_audio_be(&audio_error);
            if (s->audio_backend) {
                s->audio_voice = AUD_open_out(
                    s->audio_backend, NULL, "msm5xxx-tone", s,
                    msm5xxx_poc_audio_backend_callback, &settings);
            }
            if (!s->audio_voice) {
                if (audio_error) {
                    error_report_err(audio_error);
                } else {
                    warn_report("MSM5xxx tone audio backend unavailable");
                }
            } else {
                AUD_set_active_out(s->audio_voice, false);
            }
        }
        memory_region_init_io(&s->tone_region, OBJECT(machine),
                              s->tone_source_site_count ?
                              &msm5xxx_poc_tone_source_ops :
                              &msm5xxx_poc_tone_ops, s,
                              "msm5xxx-poc.tone", MSM5XXX_TONE_REGISTER_BYTES);
        memory_region_add_subregion_overlap(get_system_memory(), 0x030006b8,
                                            &s->tone_region, 2);
    }
    if (s->legacy_cdma && s->legacy_masks_i && s->legacy_masks_q) {
        if (!s->rex_irq_enabled || !s->rex_irq_c80 ||
            s->rex_irq_status_address != 0x03000c80 ||
            s->legacy_masks_i > s->primary_nor_size - 1024 ||
            s->legacy_masks_q > s->primary_nor_size - 1024 ||
            s->search2_probe_description || s->search2_virtual_description) {
            error_report("legacy search requires C80 and bounded PN tables");
            exit(EXIT_FAILURE);
        }
        s->search2_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL,
                                        msm5xxx_poc_legacy_search_complete, s);
        memory_region_init_io(&s->search2_region, OBJECT(machine),
                              &msm5xxx_poc_legacy_search_ops, s,
                              "msm5xxx-poc.legacy-search", 0x18);
        memory_region_add_subregion_overlap(get_system_memory(), 0x03000290,
                                            &s->search2_region, 1);
        memory_region_init_io(&s->legacy_pn_reset, OBJECT(machine),
                              &msm5xxx_poc_legacy_pn_ops, s,
                              "msm5xxx-poc.legacy-pn-reset", 1);
        memory_region_add_subregion_overlap(get_system_memory(), 0x03000130,
                                            &s->legacy_pn_reset, 1);
        memory_region_init_io(&s->finger_region, OBJECT(machine),
                              &msm5xxx_poc_legacy_finger_ops, s,
                              "msm5xxx-poc.legacy-fingers", 0x60);
        memory_region_add_subregion_overlap(get_system_memory(), 0x03000060,
                                            &s->finger_region, 1);
        memory_region_init_io(&s->legacy_finger_status, OBJECT(machine),
                              &msm5xxx_poc_legacy_finger_status_ops, s,
                              "msm5xxx-poc.legacy-finger-status", 4);
        memory_region_add_subregion_overlap(get_system_memory(), 0x030000e4,
                                            &s->legacy_finger_status, 1);
        memory_region_init_io(&s->legacy_rf_gpio, OBJECT(machine),
                              &msm5xxx_poc_legacy_rf_ops, s,
                              "msm5xxx-poc.legacy-rf-gpio", 2);
        memory_region_add_subregion_overlap(get_system_memory(), 0x03000724,
                                            &s->legacy_rf_gpio, 1);
        if (s->legacy_decoder_enabled) {
            s->legacy_decoder_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL,
                                             msm5xxx_poc_legacy_decoder_tick, s);
            s->legacy_roll_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL,
                                               msm5xxx_poc_legacy_roll_tick, s);
            memory_region_init_io(&s->legacy_decoder_region, OBJECT(machine),
                                  &msm5xxx_poc_legacy_decoder_ops, s,
                                  "msm5xxx-poc.legacy-decoder", 0x64);
            memory_region_add_subregion_overlap(get_system_memory(), 0x03000d00,
                                                &s->legacy_decoder_region, 1);
            memory_region_init_io(&s->legacy_combiner_region, OBJECT(machine),
                                  &msm5xxx_poc_legacy_combiner_ops, s,
                                  "msm5xxx-poc.legacy-combiner", 6);
            memory_region_add_subregion_overlap(get_system_memory(), 0x030000f4,
                                                &s->legacy_combiner_region, 1);
        }
    }
    if (s->legacy_decoder_enabled && !s->legacy_decoder_timer) {
        error_report("legacy-decoder requires the legacy search receiver");
        exit(EXIT_FAILURE);
    }
    if (s->search2_probe_description || s->search2_virtual_description) {
        const unsigned code_fields[] = {0, 1, 3, 4, 6, 7};
        const unsigned code_sizes[] = {36, 22, 0x32, 0x80, 0x174, 0x260};

        if (!s->memory_profile_enabled || !s->rex_irq_enabled ||
            s->rex_irq_c80 || s->rex_irq_read_consume ||
            s->rex_irq_status_address != 0x03000620 ||
            s->rex_irq_enable_address != 0x03000628) {
            error_report("search2-probe requires the legacy native W1C controller");
            exit(EXIT_FAILURE);
        }
        for (i = 0; i < G_N_ELEMENTS(code_fields); i++) {
            uint32_t pc = s->search2_route[code_fields[i]];

            if (pc & 1 || pc >= s->primary_nor_size ||
                code_sizes[i] > s->primary_nor_size - pc) {
                error_report("search2-probe code outside primary NOR");
                exit(EXIT_FAILURE);
            }
        }
        for (i = 2; i <= 5; i += 3) {
            uint32_t slot = s->search2_route[i];

            if (slot & 3 || slot < s->ram_base || machine->ram_size < 4 ||
                slot - s->ram_base > machine->ram_size - 4) {
                error_report("search2-probe slot outside RAM");
                exit(EXIT_FAILURE);
            }
        }
        s->search2_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL,
                                       msm5xxx_poc_search2_complete, s);
        memory_region_init_io(&s->search2_region, OBJECT(machine),
                              &msm5xxx_poc_search2_ops, s,
                              "msm5xxx-poc.search2-probe", 0x1c);
        memory_region_add_subregion_overlap(get_system_memory(), 0x03000800,
                                            &s->search2_region, 1);
    }
    if (s->search1_enabled) {
        if (!s->search2_virtual || !s->search2_timer ||
            s->search1_first_store < 4 || (s->search1_first_store & 1) ||
            s->search1_first_store >= s->primary_nor_size ||
            s->primary_nor_size - s->search1_first_store < 176 ||
            (s->search1_result_loop & 1) ||
            s->search1_result_loop >= s->primary_nor_size ||
            s->primary_nor_size - s->search1_result_loop < 24 ||
            (s->search1_abort_pc && (s->search1_abort_pc < 0x3e ||
             (s->search1_abort_pc & 1) || s->search1_result_loop < 0x26 ||
             s->search1_abort_pc >= s->primary_nor_size ||
             s->primary_nor_size - s->search1_abort_pc < 0x3e))) {
            error_report("search1-virtual requires search2-virtual and bounded primary-NOR code");
            exit(EXIT_FAILURE);
        }
        s->search1_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL,
                                       msm5xxx_poc_search1_complete, s);
        memory_region_init_io(&s->search1_region, OBJECT(machine),
                              &msm5xxx_poc_search1_ops, s,
                              "msm5xxx-poc.search1-virtual", 0x50);
        memory_region_add_subregion_overlap(get_system_memory(), 0x03000000,
                                            &s->search1_region, 1);
    }
    if (s->finger_enabled) {
        if (!s->memory_profile_enabled || !s->search2_virtual ||
            s->finger_read_pc < 56 || (s->finger_read_pc & 1) ||
            s->finger_read_pc >= s->primary_nor_size ||
            s->primary_nor_size - s->finger_read_pc < 68 ||
            (s->finger_masks_i & 1) || (s->finger_masks_q & 1) ||
            s->finger_masks_i >= s->primary_nor_size ||
            s->finger_masks_q >= s->primary_nor_size ||
            s->primary_nor_size - s->finger_masks_i < 1024 ||
            s->primary_nor_size - s->finger_masks_q < 1024) {
            error_report("finger-virtual requires search2-virtual and bounded getter/mask tables");
            exit(EXIT_FAILURE);
        }
        memory_region_init_io(&s->finger_region, OBJECT(machine),
                              &msm5xxx_poc_fingers_ops, s,
                              "msm5xxx-poc.finger-virtual", 0x60);
        memory_region_add_subregion_overlap(get_system_memory(), 0x03000060,
                                            &s->finger_region, 1);
    }
    if (s->decoder_init_enabled) {
        uint32_t pcs[] = {s->decoder_init_reader, s->decoder_init_write_pc,
                          s->decoder_init_isr};
        unsigned spans[] = {20, 2, 0x5a};

        if (!s->memory_profile_enabled || !s->search2_virtual ||
            !s->search2_timer || s->decoder_init_write_pc < 0x24) {
            error_report("decoder-init-probe requires search2-virtual and bounded NOR code");
            exit(EXIT_FAILURE);
        }
        for (i = 0; i < G_N_ELEMENTS(pcs); i++) {
            if (pcs[i] & 1 || pcs[i] >= s->primary_nor_size ||
                s->primary_nor_size - pcs[i] < spans[i]) {
                error_report("decoder-init-probe code outside primary NOR");
                exit(EXIT_FAILURE);
            }
        }
        s->decoder_init_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL,
                                             msm5xxx_poc_decoder_init_complete, s);
        memory_region_init_io(&s->decoder_init_region, OBJECT(machine),
                              &msm5xxx_poc_decoder_init_ops, s,
                              "msm5xxx-poc.decoder-init-probe", 4);
        memory_region_add_subregion_overlap(get_system_memory(), 0x03000a08,
                                            &s->decoder_init_region, 1);
    }
    if (s->decoder_sync_enabled) {
        if (!s->decoder_init_timer || s->decoder_init_delay_ns != 80000000 ||
            (s->combiner_position_reader & 1) ||
            s->combiner_position_reader >= s->primary_nor_size ||
            s->primary_nor_size - s->combiner_position_reader < 40 ||
            (s->combiner_roll_isr & 1) || s->combiner_roll_isr >= s->primary_nor_size ||
            s->primary_nor_size - s->combiner_roll_isr < 0x2a8 ||
            (s->decoder_sync_consumer & 1) || s->decoder_sync_consumer >= s->primary_nor_size ||
            s->primary_nor_size - s->decoder_sync_consumer < 0x70) {
            error_report("decoder-sync-source requires bounded getter/ISR and 80ms decoder-init-probe");
            exit(EXIT_FAILURE);
        }
        memory_region_init_io(&s->combiner_position_region, OBJECT(machine),
                              &msm5xxx_poc_combiner_position_ops, s,
                              "msm5xxx-poc.combiner-position", 12);
        memory_region_add_subregion_overlap(get_system_memory(), 0x030000f4,
                                            &s->combiner_position_region, 1);
        memory_region_init_io(&s->decoder_output_region, OBJECT(machine),
                              &msm5xxx_poc_decoder_output_ops, s,
                              "msm5xxx-poc.decoder-output", 0x1c);
        memory_region_add_subregion_overlap(get_system_memory(), 0x03000a58,
                                            &s->decoder_output_region, 1);
    }
    if (s->decoder_paging_enabled) {
        uint32_t pcs[] = {s->decoder_paging_isr, s->decoder_paging_reader,
                          s->decoder_paging_status, s->decoder_paging_initializer,
                          s->decoder_paging_consumer, s->decoder_paging_layout};
        unsigned spans[] = {0x1ec, 22, 24, 0x52, 0xca, 32};

        if (!s->decoder_sync_enabled || s->decoder_paging_count & 1 ||
            s->decoder_paging_count < s->ram_base ||
            s->decoder_paging_count - s->ram_base > machine->ram_size ||
            machine->ram_size - (s->decoder_paging_count - s->ram_base) < 2 ||
            s->decoder_paging_layout < 6 || s->decoder_paging_cache < s->ram_base ||
            s->decoder_paging_cache - s->ram_base > machine->ram_size ||
            machine->ram_size - (s->decoder_paging_cache - s->ram_base) < 0x60) {
            error_report("decoder-paging-source requires sync source and bounded RAM word count");
            exit(EXIT_FAILURE);
        }
        for (i = 0; i < G_N_ELEMENTS(pcs); i++) {
            if (pcs[i] & 1 || pcs[i] >= s->primary_nor_size ||
                s->primary_nor_size - pcs[i] < spans[i]) {
                error_report("decoder-paging-source code outside primary NOR");
                exit(EXIT_FAILURE);
            }
        }
    }
    if (s->decoder_traffic_enabled) {
        const unsigned code_fields[] = {0, 1, 2, 3, 6, 7};
        const unsigned spans[] = {0x5f6, 146, 120, 166, 48, 20};
        const unsigned ram_fields[] = {4, 5}, ram_spans[] = {4, 48};
        uint32_t *r = s->decoder_traffic_route;
        if (!s->decoder_paging_enabled || !s->decoder_sync_enabled ||
            !s->access_assignment_code) {
            error_report("decoder-traffic-source requires paging, sync and access assignment");
            exit(EXIT_FAILURE);
        }
        for (i = 0; i < G_N_ELEMENTS(code_fields); i++) {
            uint32_t pc = r[code_fields[i]];
            if ((pc & 1) || pc > s->primary_nor_size ||
                s->primary_nor_size - pc < spans[i]) {
                error_report("decoder-traffic-source outside primary NOR");
                exit(EXIT_FAILURE);
            }
        }
        for (i = 0; i < G_N_ELEMENTS(ram_fields); i++) {
            uint32_t address = r[ram_fields[i]];
            if (address < s->ram_base || address - s->ram_base > machine->ram_size ||
                machine->ram_size - (address - s->ram_base) < ram_spans[i]) {
                error_report("decoder-traffic-source outside RAM");
                exit(EXIT_FAILURE);
            }
        }
    }
    if (s->decoder_traffic_frame_enabled && !s->decoder_traffic_enabled) {
        error_report("decoder-traffic-frame requires decoder-traffic-source");
        exit(EXIT_FAILURE);
    }
    if (s->decoder_traffic_response_enabled && (!s->tx_fifo_enabled || !s->tx_frame_period_ns)) {
        error_report("decoder-traffic-response requires the bounded TX FIFO class");
        exit(EXIT_FAILURE);
    }
    if (s->traffic_service_enabled && (!s->access_response_probe || !s->access_assignment_code ||
        !s->decoder_traffic_enabled || !msm5xxx_poc_traffic_service_addresses(s))) {
        error_report("traffic-service-source requires a matched packet/decoder/encoder class");
        exit(EXIT_FAILURE);
    }
    if (s->access_assignment_code && !s->access_response_probe) {
        error_report("access-assignment-code requires access-response-probe");
        exit(EXIT_FAILURE);
    }
    if (s->access_response_probe && (!s->tx_fifo_enabled || !s->tx_frame_period_ns)) {
        error_report("access-response-probe requires the bounded TX FIFO class");
        exit(EXIT_FAILURE);
    }
    if (s->access_response_probe && !msm5xxx_poc_access_response_layout(s)) {
        error_report("access-response-probe requires the legacy paging layout");
        exit(EXIT_FAILURE);
    }
    if (s->tx_init_enabled) {
        const unsigned code_fields[] = {0, 4, 5, 6};
        const unsigned spans[] = {0x24, 4, 4, 4};
        const unsigned ram_fields[] = {1, 2, 3};
        const unsigned ram_spans[] = {4, 16, 4};

        if (!s->decoder_paging_enabled || !s->search2_virtual ||
            s->tx_init_route[4] < 8 || s->tx_init_route[6] < 4 ||
            s->tx_init_route[1] < s->ram_base ||
            s->tx_init_route[1] - s->ram_base < 20) {
            error_report("tx-init-probe requires paging source and bounded callback context");
            exit(EXIT_FAILURE);
        }
        for (i = 0; i < G_N_ELEMENTS(code_fields); i++) {
            uint32_t pc = s->tx_init_route[code_fields[i]];
            if ((pc & 1) || pc >= s->primary_nor_size ||
                s->primary_nor_size - pc < spans[i]) {
                error_report("tx-init-probe code outside primary NOR");
                exit(EXIT_FAILURE);
            }
        }
        for (i = 0; i < G_N_ELEMENTS(ram_fields); i++) {
            uint32_t address = s->tx_init_route[ram_fields[i]];
            if (address < s->ram_base || address - s->ram_base > machine->ram_size ||
                machine->ram_size - (address - s->ram_base) < ram_spans[i] ||
                (ram_fields[i] != 2 && (address & 3))) {
                error_report("tx-init-probe state outside mapped RAM");
                exit(EXIT_FAILURE);
            }
        }
        if (s->tx_fifo_enabled) {
            if ((s->tx_fifo_mode_base & 3) || s->tx_fifo_mode_base > UINT32_MAX - 15 ||
                s->tx_fifo_mode_base < s->ram_base ||
                machine->ram_size < 16 ||
                s->tx_fifo_mode_base - s->ram_base > machine->ram_size - 16 ||
                (s->tx_fifo_writer & 1) || s->tx_fifo_writer >= s->primary_nor_size ||
                s->primary_nor_size - s->tx_fifo_writer < 38) {
                error_report("tx-init-probe FIFO class outside mapped code/state");
                exit(EXIT_FAILURE);
            }
            msm5xxx_access_init(&s->tx_access);
            memory_region_init_io(&s->tx_fifo_region, OBJECT(machine),
                                  &msm5xxx_poc_tx_fifo_ops, s,
                                  "msm5xxx-poc.encoder-fifo", 2);
            memory_region_add_subregion_overlap(get_system_memory(), 0x03000298,
                                                &s->tx_fifo_region, 1);
        }
        s->tx_init_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL,
                                       msm5xxx_poc_tx_init_fire, s);
    }
    memory_region_init_io(&s->mmio, OBJECT(machine), &msm5xxx_poc_ops, s,
                          "msm5xxx-poc.mmio", MSM5XXX_POC_MMIO_SIZE);
    memory_region_add_subregion(get_system_memory(), MSM5XXX_POC_MMIO_BASE,
                                &s->mmio);
    msm5xxx_poc_small_nand_init(machine, s, &error_fatal);
    msm5xxx_poc_mdocplus_init(machine, s, &error_fatal);
    msm5xxx_poc_spi_nv_init(machine, s, &error_fatal);
    msm5xxx_poc_boot_keysense_init(machine, s, &error_fatal);
    msm5xxx_poc_boot_contact_init(machine, s, &error_fatal);
    msm5xxx_poc_gpio_lcd_init(machine, s, &error_fatal);
    msm5xxx_poc_gpio728_raster_init(machine, s);
    if (s->uart_console_rearm_enabled) {
        if (!msm5xxx_poc_uart_rearm_valid(s)) {
            error_report("uart-console-rearm requires FF/DD and an exclusive passive MSM RAM CR underlay");
            exit(EXIT_FAILURE);
        }
        memory_region_init_io(&s->uart_console_rearm_region, OBJECT(machine),
            &msm5xxx_poc_uart_rearm_ops, s, "msm5xxx-poc.uart-console-rearm", 4);
        memory_region_set_enabled(&s->uart_console_rearm_region, false);
        memory_region_add_subregion_overlap(get_system_memory(),
            s->uart_console_base + 0x10, &s->uart_console_rearm_region, 3);
        s->uart_console_rearm_mapped = true;
    }
    if (s->dmd5100_enabled) {
        if (!msm5xxx_poc_dmd5100_topology(s)) {
            error_report("dmd5100-program requires readonly source metadata and exclusive passive MSM RAM ports");
            exit(EXIT_FAILURE);
        }
        s->dmd5100_ram_verified = true;
        s->dmd5100_even = g_new0(uint16_t, s->dmd5100_count);
        s->dmd5100_odd = g_new0(uint16_t, s->dmd5100_count);
        for (unsigned index = 0; index < 5; index++) {
            s->dmd5100_port[index] = (MSM5xxxPOCDMD5100Port){s, index};
            memory_region_init_io(&s->dmd5100_region[index], OBJECT(machine),
                &msm5xxx_poc_dmd5100_ops, &s->dmd5100_port[index], "msm5xxx-poc.dmd5100", 4);
            memory_region_set_enabled(&s->dmd5100_region[index], false);
            memory_region_add_subregion_overlap(get_system_memory(), msm5xxx_poc_dmd5100_port_address(s, index),
                &s->dmd5100_region[index], 3);
        }
        s->dmd5100_mapped = true;
        qemu_register_reset(msm5xxx_poc_dmd5100_reset, s);
        msm5xxx_poc_dmd5100_reset(s);
    }
    if (s->watchdog_register || s->watchdog_mask) {
        if (!msm5xxx_poc_watchdog_valid(s)) {
            error_report("watchdog requires memory-profile, MSM pulse port, single byte mask and timeout 1..3600000 ms");
            exit(EXIT_FAILURE);
        }
        s->watchdog_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL,
                                         msm5xxx_poc_watchdog_expire, s);
        memory_region_init_io(&s->watchdog_region, OBJECT(machine),
            &msm5xxx_poc_watchdog_ops, s, "msm5xxx-poc.watchdog", 1);
        memory_region_add_subregion_overlap(get_system_memory(),
            s->watchdog_register, &s->watchdog_region, 4);
        qemu_register_reset(msm5xxx_poc_watchdog_reset, s);
        msm5xxx_poc_watchdog_reset(s);
    }
    if (s->raw_nand_main_enabled &&
        s->raw_nand_data_address == MSM5XXX_POC_RAW_NAND_MIDDLE_DATA_BASE) {
        MemoryRegionSection section;
        bool conflict;
        bool gpio_bank_owner = s->gpio_ready_bit21 ||
                               s->experimental_contract_gpio_bit9_low;
        bool shared_board_input =
            s->board_status_input_enabled &&
            !s->board_status_input_descriptor &&
            ((s->board_status_input_address == 0x03000720 &&
              s->board_status_input_mask == 4 &&
              s->raw_nand_ready_address == 0x03000720 &&
              s->raw_nand_ready_mask == 2) ||
             (s->board_status_input_address == 0x03000728 &&
              s->board_status_input_mask == 2 &&
              s->raw_nand_ready_address == 0x03000728 &&
              s->raw_nand_ready_mask == 1));

        /* Mapped keypad sense and NAND R/B may occupy separate bytes.
         * The final map check below, not a global keypad flag, proves that
         * this ready aperture is free (or shares only an independent pin). */
        if (!s->raw_nand_ready_address || s->matrix_input_loop ||
            (s->board_status_input_enabled &&
             s->board_status_input_address < s->raw_nand_ready_address + 2 &&
             s->raw_nand_ready_address < s->board_status_input_address + 2 &&
             !shared_board_input)) {
            error_report("middle raw NAND requires an exclusive source-declared ready input");
            exit(EXIT_FAILURE);
        }
        /* Inspect the final map: never shadow another GPIO device, even partly. */
        section = memory_region_find(get_system_memory(),
                                     s->raw_nand_ready_address, 2);
        conflict = shared_board_input ?
            (section.mr != &s->board_status_input ||
             !int128_eq(section.size, int128_make64(
                 gpio_bank_owner && s->raw_nand_ready_address == 0x03000720 ?
                     2 : 1))) :
            (section.mr != &s->msm ||
             !int128_eq(section.size, int128_make64(2)));
        memory_region_unref(section.mr);
        if (!conflict && shared_board_input) {
            section = memory_region_find(get_system_memory(),
                                         s->raw_nand_ready_address + 1, 1);
            conflict = section.mr != (gpio_bank_owner ?
                                       &s->board_status_input : &s->msm) ||
                       !int128_eq(section.size, int128_make64(1));
            memory_region_unref(section.mr);
        }
        if (conflict) {
            error_report("middle raw NAND ready input conflicts with another GPIO owner");
            exit(EXIT_FAILURE);
        }
        if (!(gpio_bank_owner && shared_board_input &&
              s->raw_nand_ready_address == 0x03000720)) {
            memory_region_init_io(&s->raw_nand_ready, OBJECT(machine),
                                  msm5xxx_poc_raw_nand_ready_ops_for(s), s,
                                  "msm5xxx-poc.raw-nand-ready",
                                  s->gpio_ready_bit21 &&
                                      s->raw_nand_ready_address == 0x03000720 ? 4 : 2);
            memory_region_add_subregion_overlap(get_system_memory(),
                s->raw_nand_ready_address, &s->raw_nand_ready, 1);
        }
    }
    if (s->board_status_peer_address) {
        MemoryRegionSection section = memory_region_find(
            get_system_memory(), s->board_status_peer_address, 1);
        bool conflict = !s->board_status_input_enabled ||
            (section.mr != &s->msm &&
             !(msm5xxx_poc_board_status_peer_eeprom_shared(s) &&
               section.mr == &s->eeprom_gpio)) ||
            !int128_eq(section.size, int128_make64(1));

        memory_region_unref(section.mr);
        if (conflict) {
            error_report("board-status-input-peer requires a separate MSM byte or independent EEPROM GPIO pins");
            exit(EXIT_FAILURE);
        }
        memory_region_init_io(&s->board_status_input_peer, OBJECT(machine),
            &msm5xxx_poc_board_status_peer_ops, s,
            "msm5xxx-poc.board-status-input-peer", 1);
        memory_region_add_subregion_overlap(get_system_memory(),
            s->board_status_peer_address, &s->board_status_input_peer, 2);
    }
    if (s->experimental_contract_gpio_pmic_serial) {
        for (unsigned offset = 0; offset < 0x3c; offset++) {
            MemoryRegionSection section = memory_region_find(
                get_system_memory(), MSM5XXX_POC_MSM_BASE + 0x6e8 + offset, 1);
            bool conflict = section.mr != &s->gpio_bank_region ||
                            !int128_eq(section.size, int128_make64(1));

            memory_region_unref(section.mr);
            if (conflict) {
                error_report("GPIO serial contract conflicts with the final memory map");
                exit(EXIT_FAILURE);
            }
        }
    }
    msm5xxx_poc_pmic_control_init(machine, s);
    msm5xxx_poc_companion_init(machine, s, &error_fatal);
    if (s->serial_rf_synth) {
        if (!s->memory_profile_enabled || !s->external_cs09_enabled) {
            error_report("serial-rf-synth requires MSM and external GPIO backing");
            exit(EXIT_FAILURE);
        }
        msm5xxx_rf_synth_create(&s->msm, &s->external_cs09);
    }
    if (s->sio_dte_address) {
        MemoryRegionSection section = memory_region_find(
            get_system_memory(), s->sio_dte_address, 1);
        bool claimed = (s->board_status_input_enabled &&
            s->board_status_input_address == s->sio_dte_address &&
            (s->board_status_input_mask & s->sio_dte_mask)) ||
            (s->board_status_peer_address == s->sio_dte_address &&
             (s->board_status_peer_mask & s->sio_dte_mask)) ||
            (s->raw_nand_ready_address == s->sio_dte_address &&
             (s->raw_nand_ready_mask & s->sio_dte_mask)) ||
            (s->small_nand_ready_address == s->sio_dte_address &&
             (s->small_nand_ready_mask & s->sio_dte_mask));

        if (s->matrix_input_enabled &&
            s->matrix_input_address == s->sio_dte_address &&
            ((s->matrix_input_no_key | s->matrix_input_sideband_mask) &
             s->sio_dte_mask)) {
            claimed = true;
        }
        if (s->eeprom_gpio_enabled &&
            ((s->sio_dte_address == s->eeprom_gpio_base + s->eeprom_data_offset &&
              (s->eeprom_data_mask & s->sio_dte_mask)) ||
             (s->sio_dte_address == s->eeprom_gpio_base + s->eeprom_direction_offset &&
              (s->eeprom_data_mask & s->sio_dte_mask)) ||
             (s->sio_dte_address == s->eeprom_gpio_base + s->eeprom_clock_offset &&
              (s->eeprom_clock_mask & s->sio_dte_mask)))) {
            claimed = true;
        }
        if ((s->gpio_ready_bit21 &&
             s->sio_dte_address == MSM5XXX_POC_MSM_BASE + 0x722 &&
             (s->sio_dte_mask & 0x20)) ||
            (s->experimental_contract_gpio_bit9_low &&
             s->sio_dte_address == MSM5XXX_POC_MSM_BASE + 0x721 &&
             (s->sio_dte_mask & 0x02))) {
            claimed = true;
        }
        for (unsigned i = 0; i < 3; i++) {
            if (s->matrix_input_wires &&
                s->sio_dte_address >= s->matrix_input_wire_port[i] &&
                s->sio_dte_address < s->matrix_input_wire_port[i] + 2 &&
                ((s->matrix_input_wire_mask[i] >>
                  (8 * (s->sio_dte_address - s->matrix_input_wire_port[i]))) &
                 s->sio_dte_mask)) {
                claimed = true;
            }
        }
        if (claimed || !section.mr ||
            !int128_eq(section.size, int128_make64(1))) {
            if (section.mr) {
                memory_region_unref(section.mr);
            }
            s->sio_dte_address = 0;
        } else {
            s->sio_dte_source = section.mr;
            s->sio_dte_source_ref = memory_region_owner(section.mr) !=
                                    OBJECT(machine);
            if (!s->sio_dte_source_ref) {
                memory_region_unref(section.mr);
            }
            s->sio_dte_source_offset = section.offset_within_region;
            memory_region_init_io(&s->sio_dte_region, OBJECT(machine),
                                  &msm5xxx_poc_sio_dte_ops, s,
                                  "msm5xxx-poc.sio-dte-idle", 1);
            memory_region_add_subregion_overlap(get_system_memory(),
                s->sio_dte_address, &s->sio_dte_region, 100);
        }
    }
    if (s->rex_fast_pc) {
        if (icount_enabled() != ICOUNT_PRECISE) {
            error_report("rex-idle-fast-forward requires fixed-shift icount");
            exit(1);
        }
        s->rex_fast_probe = timer_new_ns(QEMU_CLOCK_VIRTUAL,
                                         msm5xxx_poc_rex_fast_probe, s);
    }
    MSM5XXX_POC_FOR_EACH_BLOCK(block) {
        if (block->init) {
            block->init(s);
        }
    }
    qemu_register_reset(msm5xxx_poc_reset, s);
    msm5xxx_poc_reset(s);
}
/* split-source-end: d532feb9a3e85a28 */
/* split-source: 36d4378908be96cc */


static void msm5xxx_poc_instance_init(Object *obj)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    s->watchdog_timeout_ms = 30000;

    s->sbi_enabled = false;
    s->tx_init_last_mode = UINT8_MAX;
    s->sbi_bootstrap_only = false;
    s->sbi_bootstrap_repeat = false;
    s->lcd_trace_enabled = false;
    s->audio_pcm_enabled = true;
    s->ram_base = MSM5XXX_POC_RAM_BASE;
    s->board_adc_value = UINT8_MAX + 1;
    s->dc0_board_adc_value = UINT8_MAX + 1;
    s->dc0_battery_mux = UINT8_MAX + 1;
    s->primary_nor_size = MSM5XXX_POC_NOR_SIZE;
    s->rex_irq_controller_size = MSM5XXX_POC_REX_CONTROLLER_SIZE;
    s->rex_irq_bank_count = 2;
    msm5xxx_search2_init(&s->search2);
    msm5xxx_fingers_reset(&s->fingers);
}
/* split-source-end: 36d4378908be96cc */
/* split-source: 711afe60fa5fd103 */


static void msm5xxx_poc_instance_finalize(Object *obj)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    if (s->sio_dte_source_ref) {
        memory_region_unref(s->sio_dte_source);
    }
    qemu_unregister_reset(msm5xxx_poc_reset, s);
    if (s->rex_fast_probe) {
        timer_free(s->rex_fast_probe);
    }
    if (s->ma_hw && (s->audio_ma2 || s->audio_ma3)) {
        msm5xxx_poc_ma_hw_translation_log(s);
    }
    if (s->ma_hw_timer) {
        timer_free(s->ma_hw_timer);
    }
    if (s->audio_voice) {
        AUD_set_active_out(s->audio_voice, false);
    }
    if (s->audio_synth_lock_initialized) {
        qemu_mutex_lock(&s->audio_synth_lock);
    }
    msm5xxx_ma_hw_free(s->ma_hw);
    s->ma_hw = NULL;
    if (s->audio_synth_lock_initialized) {
        qemu_mutex_unlock(&s->audio_synth_lock);
    }
    g_free(s->ma2_hw_dll);
    g_free(s->ma3_hw_dll);
    g_free(s->ma5_hw_dll);
    g_free(s->ma_hw_helper);
    g_free(s->ma_hw_wine);
    g_free(s->ma7_hw_so);
    g_free(s->ma7_hw_fallback_so);
    g_free(s->ma7_ma5_rom);
    if (s->mdsp_mailbox && s->signal_memory_realized) {
        qemu_unregister_reset(msm5xxx_poc_mdsp_reset, s);
    }
    if (s->boot_ebi_config) {
        msm5xxx_boot_control_cleanup(&s->boot_ebi_control);
    }
    if (s->standalone_boot_events) {
        qemu_unregister_reset(msm5xxx_poc_standalone_boot_events_reset, s);
    }
    if (s->a80_timer) {
        qemu_unregister_reset(msm5xxx_poc_a80_reset, s);
        timer_free(s->a80_timer);
    }
    if (s->boot_rex_deadline) {
        timer_free(s->boot_rex_deadline);
    }
    if (s->boot_legacy_map) {
        qemu_unregister_reset(msm5xxx_poc_boot_legacy_map_reset, s);
    }
    if (s->boot_legacy_deadline) {
        qemu_unregister_reset(msm5xxx_poc_boot_legacy_reset, s);
        timer_free(s->boot_legacy_deadline);
    }
    if (s->boot_legacy_key_deadline) {
        timer_free(s->boot_legacy_key_deadline);
    }
    if (s->boot_nand_blk) {
        qemu_unregister_reset(msm5xxx_poc_boot_nand_reset, s);
        blk_unref(s->boot_nand_blk);
    }
    g_free(s->boot_nand_media);
    if (s->signal_memory_realized && s->signal_memory_count) {
        qemu_unregister_reset(msm5xxx_poc_signal_memory_reset, s);
    }
    if (s->external_lcd_18_window || s->external_lcd_18_dcs) {
        qemu_unregister_reset(msm5xxx_poc_external_lcd_18_window_reset, s);
    }
    if (s->external_lcd_18_register_offset) {
        qemu_unregister_reset(msm5xxx_poc_external_lcd_register_reset, s);
    }
    if (s->external_indexed_18) {
        qemu_unregister_reset(msm5xxx_poc_indexed_18_reset, s);
    }
    if (s->watchdog_timer) {
        qemu_unregister_reset(msm5xxx_poc_watchdog_reset, s);
        timer_free(s->watchdog_timer);
    }
    if (s->sbi_raw_input_registered) {
        qemu_unregister_reset(msm5xxx_poc_sbi_raw_input_reset, s);
    }
    if (s->uart_console_mapped) {
        qemu_unregister_reset(msm5xxx_poc_uart_console_reset, s);
    }
    if (s->dmd5100_enabled) {
        qemu_unregister_reset(msm5xxx_poc_dmd5100_reset, s);
    }
    g_free(s->dmd5100_even);
    g_free(s->dmd5100_odd);

    if (s->protected_nor.initialized) {
        qemu_unregister_reset(msm5xxx_poc_protected_reset, s);
        g_free(s->protected_nor.image);
        blk_unref(s->protected_nor_blk);
    }
    if (s->spi_nv_timer) {
        msm5xxx_poc_spi_nv_sync(s);
        timer_free(s->spi_nv_timer);
    }
    if (s->spi_nv_blk) {
        blk_unref(s->spi_nv_blk);
    }
    g_free(s->spi_nv.image);

    if (s->small_nand.initialized) {
        qemu_unregister_reset(msm5xxx_poc_small_nand_reset, s);
        msm5xxx_poc_small_nand_sync(s, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL));
        if (s->small_nand.pending == MSM5XXX_NAND_PENDING_PROGRAM ||
            s->small_nand.pending == MSM5XXX_NAND_PENDING_ERASE) {
            msm5xxx_poc_small_nand_poison(s, "shutdown interrupted mutation");
        }
    }
    if (s->small_nand_timer) {
        timer_free(s->small_nand_timer);
    }
    if (s->small_nand_blk) {
        blk_unref(s->small_nand_blk);
    }
    g_free(s->small_nand_raw);

    msm5xxx_poc_audio_pcm_cancel_watch(s);
    if (s->ma5_audio_timer) {
        timer_free(s->ma5_audio_timer);
    }
    ma5_wt_engine_free(s->ma5_wt_engine);
    if (s->search2_timer) {
        timer_free(s->search2_timer);
    }
    if (s->legacy_decoder_timer) {
        timer_free(s->legacy_decoder_timer);
        timer_free(s->legacy_roll_timer);
    }
    g_free(s->legacy_decoder_description);
    g_free(s->search2_probe_description);
    g_free(s->search2_virtual_description);
    if (s->search1_timer) {
        timer_free(s->search1_timer);
    }
    g_free(s->search1_description);
    g_free(s->finger_description);
    if (s->decoder_init_timer) {
        timer_free(s->decoder_init_timer);
    }
    if (s->tx_init_timer) {
        timer_free(s->tx_init_timer);
    }
    g_free(s->tx_init_description);
    g_free(s->decoder_init_description);
    g_free(s->decoder_sync_description);
    g_free(s->decoder_paging_description);
    g_free(s->decoder_traffic_description);
    g_free(s->decoder_traffic_frame_description);
    g_free(s->traffic_service_description);
}
/* split-source-end: 711afe60fa5fd103 */
/* split-source: b244bb8e73aa474c */


static const TypeInfo msm5xxx_poc_machine_typeinfo = {
    .name = TYPE_MSM5XXX_POC_MACHINE,
    .parent = TYPE_MACHINE,
    .instance_size = sizeof(MSM5xxxPOCMachineState),
    .instance_init = msm5xxx_poc_instance_init,
    .instance_finalize = msm5xxx_poc_instance_finalize,
    .class_init = msm5xxx_poc_machine_class_init,
    .interfaces = arm_machine_interfaces,
};
/* split-source-end: b244bb8e73aa474c */
/* split-source: 2a596ee09d5a0cbd */


static void msm5xxx_poc_machine_register_types(void)
{
    type_register_static(&msm5xxx_24lcxx_typeinfo);
    type_register_static(&msm5xxx_poc_machine_typeinfo);
}
/* split-source-end: 2a596ee09d5a0cbd */
/* split-source: 05473576623e4b23 */


type_init(msm5xxx_poc_machine_register_types)

/* split-source-end: 05473576623e4b23 */

