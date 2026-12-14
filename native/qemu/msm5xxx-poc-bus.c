#include "msm5xxx-poc-internal.h"

static uint64_t msm5xxx_poc_sv130_arm_read(void *opaque, hwaddr offset,
                                            unsigned size);
static void msm5xxx_poc_sv130_arm_write(void *opaque, hwaddr offset,
                                         uint64_t value, unsigned size);
static uint64_t msm5xxx_poc_experimental_status_read(void *opaque,
                                                      hwaddr offset,
                                                      unsigned size);
static void msm5xxx_poc_experimental_status_write(void *opaque, hwaddr offset,
                                                  uint64_t value,
                                                  unsigned size);
/* split-source: c99d9450dff01cfa */


uint64_t msm5xxx_poc_backing_read(const uint8_t *backing,
                                         hwaddr offset, unsigned size)
{
    uint64_t value = 0;
    unsigned i;

    for (i = 0; i < size; i++) {
        value |= (uint64_t)backing[offset + i] << (i * 8);
    }
    return value;
}
/* split-source-end: c99d9450dff01cfa */
/* split-source: 38f898e1c6b28a4c */


void msm5xxx_poc_backing_write(uint8_t *backing, hwaddr offset,
                                      uint64_t value, unsigned size)
{
    unsigned i;

    for (i = 0; i < size; i++) {
        backing[offset + i] = value >> (i * 8);
    }
}
/* split-source-end: 38f898e1c6b28a4c */
/* split-source: 5b4f50c3e91ebbee */


bool msm5xxx_poc_arm_b_target(uint32_t word, uint32_t address,
                                    uint32_t *target)
{
    uint32_t displacement;

    if ((word & 0xff000000) != 0xea000000) {
        return false;
    }
    displacement = (word & 0x00ffffff) << 2;
    if (displacement & (1U << 25)) {
        displacement -= 1U << 26;
    }
    *target = address + 8 + displacement;
    return true;
}
/* split-source-end: 5b4f50c3e91ebbee */
/* split-source: db6877f5f0a292b7 */


uint32_t msm5xxx_poc_guest_u32(hwaddr address)
{
    uint32_t value;

    cpu_physical_memory_read(address, &value, sizeof(value));
    return le32_to_cpu(value);
}
/* split-source-end: db6877f5f0a292b7 */
/* split-source: 32f96d48c51403de */


static uint64_t msm5xxx_poc_sv130_arm_read(void *opaque, hwaddr offset,
                                            unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    return msm5xxx_poc_backing_read(memory_region_get_ram_ptr(&s->msm),
                                   0x7a0 + offset, size);
}
/* split-source-end: 32f96d48c51403de */
/* split-source: e590e078b5cccf0f */


static void msm5xxx_poc_sv130_arm_write(void *opaque, hwaddr offset,
                                         uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint32_t pc;
    uint8_t opcode[2];

    msm5xxx_poc_backing_write(memory_region_get_ram_ptr(&s->msm),
                             0x7a0 + offset, value, size);
    memory_region_set_dirty(&s->msm, 0x7a0 + offset, size);
    if (offset || size != 1 || value != 2 || !s->cpu->env.thumb ||
        !msm5xxx_poc_boot_storage_guest(s) ||
        !msm5xxx_poc_mmio_access_pc(s, &pc) || pc != 0xe414 ||
        s->cpu->env.regs[1] != 0x030007a0 ||
        (s->cpu->env.regs[0] & 0xff) != 2 || s->rex_irq_armed) {
        return;
    }
    cpu_physical_memory_read(pc, opcode, 2);
    if (lduw_le_p(opcode) != 0x7008) { /* STRB r0, [r1] */
        return;
    }
    s->rex_irq_armed = true;
    s->rex_irq_next = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) +
                      s->rex_irq_interval;
    msm5xxx_poc_rex_irq_schedule(s);
}
/* split-source-end: e590e078b5cccf0f */
/* split-source: a2bb78ff75e887d1 */


const MemoryRegionOps msm5xxx_poc_sv130_arm_ops = {
    .read = msm5xxx_poc_sv130_arm_read,
    .write = msm5xxx_poc_sv130_arm_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
};
/* split-source-end: a2bb78ff75e887d1 */
/* split-source: 8799c6a586610c76 */


uint64_t msm5xxx_poc_read(void *opaque, hwaddr offset, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    s->reads++;
    switch (offset) {
    case 0x00:
        return s->value;
    case 0x04:
        return s->reads;
    case 0x08:
        return s->writes;
    case 0x0c:
        return s->irq_level;
    case 0x10:
        return icount_get_raw();
    case 0x14:
        return s->sbi_status;
    case 0x18:
        return s->sbi_bootstrap_phase | (s->sbi_validation_phase << 8);
    case 0x1c:
        return s->sbi_reads;
    case 0x20:
        return s->sbi_writes;
    case 0x24:
        return s->lcd_writes[0] + s->lcd_writes[1] + s->lcd_writes[2] +
               s->lcd_writes[3] + s->lcd_aperture_writes;
    case 0x28:
    case 0x2c:
    case 0x30:
        return s->lcd_writes[(offset - 0x28) / 4];
    case 0x34:
        return s->sbi_board_adc_responses;
    case 0x38:
        return s->lcd_trace_count;
    case 0x3c:
        return s->lcd_trace_overflow;
    case 0x40:
        return s->ready_poll_status;
    case 0x44:
        return s->ready_poll_reads;
    case 0x48:
        return s->ready_poll_cycles;
    case 0x4c:
        return s->ready_poll_responses;
    case 0x50:
        return s->rex_irq_ticks;
    case 0x54:
        return s->rex_irq_assertions;
    case 0x58:
        return s->rex_idle_gate_pc;
    case 0x5c:
        return s->rex_idle_seen;
    case 0x60:
        return s->rex_irq_gate_status;
    case 0x64:
        return s->rex_irq_gate_attempts;
    case 0x68:
        return s->rex_irq_acks;
    case 0x6c:
        return s->rex_irq_pending[0];
    case 0x70:
        return s->dc0_board_adc_responses;
    case 0x74:
        return s->pause_timer_writes;
    case 0x78:
        return s->pause_timer_fallbacks;
    case 0x7c:
        return s->pause_timer_rejected;
    case 0x80:
        return (uint32_t)s->pause_timer_added_ns;
    case 0x84:
        return s->pause_timer_added_ns >> 32;
    case 0x88:
        return s->ma2_audio_events;
    case 0x8c:
        return s->ma2_audio_gate_offs;
    case 0x90:
        return s->ma2_audio_ends;
    case 0x94:
        return msm5xxx_ma2_reject_reason(&s->ma2_audio);
    case 0x98:
        return s->ma2_audio_timer_rejected;
    case 0x9c:
        return s->ma2_audio.fm_state_unhandled;
    case 0xa0:
        return s->dmd_5500_starts;
    case 0xa4:
        return s->dmd_5500_responses;
    case 0xa8:
        return s->dmd_5500_rejections;
    case 0xac:
        return s->raw_nand_reads;
    case 0xb0:
        return s->raw_nand_writes;
    case 0xb4:
        return s->raw_nand_rejections;
    case 0xb8:
        return (uint32_t)s->raw_nand_mode |
               (uint32_t)s->raw_nand_status << 8 |
               (uint32_t)s->raw_nand_address_count << 16 |
               (uint32_t)s->raw_nand_cursor_valid << 24 |
               (uint32_t)s->raw_nand_spare_selected << 25;
    case 0xbc:
        return s->reset_callbacks;
    case 0xc0:
        return s->last_reset_callback_pc;
    case 0xc4:
        return s->audio_irq_gate_status;
    case 0xc8:
        return s->audio_irq_assertions;
    case 0xcc:
    case 0xd0:
    case 0xd4:
    case 0xd8: {
        unsigned stream = (offset - 0xcc) / 4;
        uint32_t result;
        if (!s->audio_core_lock_initialized) {
            return 0;
        }
        qemu_mutex_lock(&s->audio_core_lock);
        result = s->ma2_audio.fifo_count[stream] |
                 ((uint32_t)s->audio_command_pending_count[stream] << 16);
        qemu_mutex_unlock(&s->audio_core_lock);
        return result;
    }
    case 0xdc:
    case 0xe0:
    case 0xe4:
    case 0xe8: {
        unsigned stream = (offset - 0xdc) / 4;
        uint32_t result;
        MSM5xxxMA2SequenceState *sequence = &s->ma2_audio.sequence[stream];
        if (!s->audio_core_lock_initialized) {
            return 0;
        }
        qemu_mutex_lock(&s->audio_core_lock);
        result = sequence->started | (sequence->running << 1) |
                 (sequence->pending << 2) | (sequence->end_pending << 3) |
                 (sequence->ended << 4) | ((uint32_t)sequence->parser.length << 16);
        qemu_mutex_unlock(&s->audio_core_lock);
        return result;
    }
    case 0xec: {
        uint32_t result;
        if (!s->audio_core_lock_initialized) {
            return 0;
        }
        qemu_mutex_lock(&s->audio_core_lock);
        result = s->ma2_audio.control | ((uint32_t)s->ma2_audio.fm_irq_ctrl << 8) |
                 ((uint32_t)s->ma2_audio.fifo_control << 16) |
                 ((uint32_t)msm5xxx_poc_ma2_fifo_flags(s) << 24);
        qemu_mutex_unlock(&s->audio_core_lock);
        return result;
    }
    case 0xf0:
        return s->search2_submits;
    case 0xf4:
        return s->search2_completions;
    case 0xf8:
        return s->search2_result_reads;
    case 0xfc:
        return s->search2_rejections;
    case 0x100:
        return s->search2.epoch;
    case 0x104:
        return s->search2.status | (s->search2.dump_enable << 8) |
               (s->search2.active << 16) | (s->search2_probe_done << 17) |
               (s->search2_probe_rejected << 18);
    case 0x108:
        return s->search2_reject_reason;
    case 0x10c:
        return s->search2_reject_pc;
    case 0x110:
        return s->search2_reject_value;
    case 0x114:
        return s->search2_reject_expected_pc;
    case 0x118:
        return s->search2.queued_records | (s->search2.result_records << 8) |
               (s->search2.queue_sub << 16);
    case 0x11c:
        return s->search2_position;
    case 0x120:
        return s->search1_submits;
    case 0x124:
        return s->search1_completions;
    case 0x128:
        return s->search1_result_reads;
    case 0x12c:
        return s->search1_rejections;
    case 0x130:
        return s->search1_sub | (s->search1_active << 8) |
               (s->search1_have_results << 9) | (s->search1_rejected << 10);
    case 0x134:
        return s->search1_position;
    case 0x264:
        return s->legacy_search_hits;
    case 0x268: {
        bool valid = msm5xxx_poc_legacy_gate(s);
        return valid | (s->legacy_rf_tuned << 1) |
               (s->legacy_rf_integer_valid << 2) | (s->legacy_decoder_mode << 8) |
               (s->legacy_rf_reference << 16);
    }
    case 0x26c:
        return s->legacy_frame;
    case 0x150:
        return s->finger_latches;
    case 0x154:
        return s->finger_reads;
    case 0x158:
        return s->finger_fallback_writes;
    case 0x15c:
        return s->fingers.selected | (s->fingers.filter_gain << 8);
    case 0x160:
        return s->fingers.bank[0].position;
    case 0x164:
        return s->fingers.bank[0].rssi;
    case 0x168:
        return s->fingers.bank[0].seen |
               (s->fingers.bank[0].supported << 16) |
               (s->fingers.bank[0].latched << 17);
    case 0x16c:
        return s->fingers.bank[0].unsupported_offset |
               (s->fingers.bank[0].unsupported_value << 8);
    case 0x174:
        return s->decoder_init_active | (s->decoder_init_done << 1);
    case 0x178:
        return s->decoder_init_fires;
    case 0x17c:
        return s->decoder_init_rejections;
    case 0x180:
        return s->decoder_init_mask;
    case 0x184:
        return s->decoder_init_reject_reason;
    case 0x188:
        return s->decoder_sync_roll;
    case 0x18c:
        return s->decoder_sync_frames;
    case 0x190:
        return s->decoder_sync_reads;
    case 0x194:
        return s->decoder_sync_overruns;
    case 0x198:
        return s->combiner_position_snapshot | (s->combiner_position_latched << 16);
    case 0x19c:
        return s->combiner_position_latches;
    case 0x1a0:
        return s->decoder_paging_bootstraps;
    case 0x1a4:
        return s->decoder_paging_frames;
    case 0x1a8:
        return s->decoder_radio_tick;
    case 0x1ac:
        return s->decoder_paging_started;
    case 0x1b0:
        return s->search1_reject_reason;
    case 0x1b4:
        return s->search1_reject_pc;
    case 0x1b8:
        return s->search1_reject_access;
    case 0x1bc:
        return s->search1_reject_value;
    case 0x1c0:
        return s->search1_aborts;
    case 0x1c4:
        return s->tx_init_active;
    case 0x1c8:
        return s->tx_init_fires;
    case 0x1cc:
        return s->tx_init_cancels;
    case 0x1d0:
        return s->tx_init_seen;
    case 0x1d4:
        return s->tx_frame_fires;
    case 0x1d8:
        return s->tx_frame_overruns;
    case 0x1dc:
        return s->tx_frame_running;
    case 0x1e0:
        return s->tx_access.pieces;
    case 0x1e4:
        return s->tx_access.packets;
    case 0x1e8:
        return s->tx_access.gaps;
    case 0x1ec:
        return s->tx_access.crc_rejections;
    case 0x1f0:
        return s->tx_access.header_rejections;
    case 0x1f4:
        return s->tx_fifo_rejections;
    case 0x1f8:
        return s->tx_access.last.length | ((uint32_t)s->tx_access.last.type << 8) |
               ((uint32_t)s->tx_access.last.format << 16) |
               ((uint32_t)s->tx_access.last.sequence << 24);
    case 0x1fc:
        return s->tx_access.last.address_mode |
               ((uint32_t)s->tx_access.last.address_length << 8) |
               ((uint32_t)s->tx_access.last.address_valid << 16);
    case 0x200:
        return s->tx_fifo_reject_reason;
    case 0x204:
        return s->tx_fifo_reject_pc;
    case 0x208:
        return s->access_ack_queued;
    case 0x20c:
        return s->access_ack_encoded;
    case 0x210:
        return s->access_ack_rejections;
    case 0x214:
        return s->access_ack_reject_reason;
    case 0x218:
        return s->access_response_probe | (s->access_response_blocked << 1) |
               (s->access_paging.reply_pending << 2) |
               (s->access_paging.reply_active << 3) |
               ((uint32_t)s->access_station_sequence << 8);
    case 0x21c:
        return s->access_ack_resets;
    case 0x220:
        return s->decoder_traffic_frames;
    case 0x224:
        return s->decoder_traffic_reads;
    case 0x228:
        return s->decoder_traffic_reject_reason;
    case 0x22c:
        return s->decoder_traffic_count | (s->decoder_traffic_enabled << 16) |
               (s->decoder_traffic_frame_enabled << 17);
    case 0x230:
        return s->decoder_traffic_crc_passes;
    case 0x234:
        return s->decoder_traffic_crc_failures;
    case 0x238:
        return s->decoder_traffic_frame_rejections;
    case 0x23c:
        return s->decoder_traffic_acks;
    case 0x240:
        return s->decoder_traffic_response.pending |
               (s->decoder_traffic_response.delivered << 1) |
               (s->decoder_traffic_response_enabled << 2) |
               (s->traffic_service_tx_seen << 3);
    case 0x244:
        return s->decoder_traffic_ack_rejections;
    case 0x248:
        return s->decoder_traffic_response_frames;
    case 0x24c:
        return s->traffic_service_requests;
    case 0x250:
        return s->traffic_service_rejections;
    case 0x254:
        return s->traffic_service_duplicates;
    case 0x258:
        return s->traffic_service_reject_reason;
    case 0x25c:
        return s->traffic_service_revision;
    case 0x260:
        return s->traffic_service_option;
    case 0x170:
        return s->fingers.bank[0].registers[0] |
               (s->fingers.bank[0].registers[1] << 8) |
               (s->fingers.bank[0].registers[11] << 16);
    case 0x138:
    case 0x13c:
    case 0x140:
    case 0x144:
    case 0x148: {
        unsigned at = offset - 0x138;
        unsigned bytes = MIN(4U, MSM5XXX_SEARCH1_PARAMETERS - at);
        return msm5xxx_poc_backing_read(s->search1_packet, at, bytes);
    }
    default:
        return 0;
    }
}
/* split-source-end: 8799c6a586610c76 */
/* split-source: 93d79db9d9b0bbcf */


void msm5xxx_poc_write(void *opaque, hwaddr offset,
                              uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    s->writes++;
    switch (offset) {
    case 0x00:
        s->value = value;
        break;
    case 0x0c:
        s->irq_level = value & 1;
        qemu_set_irq(s->cpu_irq, s->irq_level || s->rex_irq_level || s->a80_irq_level || s->boot_events_irq_level);
        break;
    default:
        break;
    }
}
/* split-source-end: 93d79db9d9b0bbcf */
/* split-source: 86f3c6c37550b432 */


static uint64_t msm5xxx_poc_experimental_status_read(void *opaque,
                                                      hwaddr offset,
                                                      unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (offset > sizeof(s->experimental_contract_status_0b408_backing) ||
        size > sizeof(s->experimental_contract_status_0b408_backing) - offset) {
        return 0;
    }
    return msm5xxx_poc_backing_read(
        s->experimental_contract_status_0b408_backing, offset, size);
}
/* split-source-end: 86f3c6c37550b432 */
/* split-source: 152277d1842ff5b8 */


static void msm5xxx_poc_experimental_status_write(void *opaque, hwaddr offset,
                                                  uint64_t value,
                                                  unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (offset > sizeof(s->experimental_contract_status_0b408_backing) ||
        size > sizeof(s->experimental_contract_status_0b408_backing) - offset) {
        return;
    }
    msm5xxx_poc_backing_write(s->experimental_contract_status_0b408_backing,
                              offset, value, size);
}
/* split-source-end: 152277d1842ff5b8 */
/* split-source: 5aa1eeb6de0995d0 */


const MemoryRegionOps msm5xxx_poc_experimental_status_ops = {
    .read = msm5xxx_poc_experimental_status_read,
    .write = msm5xxx_poc_experimental_status_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 2, .unaligned = true },
};
/* split-source-end: 5aa1eeb6de0995d0 */

