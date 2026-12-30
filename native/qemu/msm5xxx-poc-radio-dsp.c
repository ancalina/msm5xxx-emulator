#include "msm5xxx-poc-internal.h"

static void msm5xxx_poc_fingers_latch(MSM5xxxPOCMachineState *s);
static bool msm5xxx_poc_tx_traffic_callback(MSM5xxxPOCMachineState *s,
                                           uint32_t registered);
static bool msm5xxx_poc_tx_context_ready(MSM5xxxPOCMachineState *s);
static uint64_t msm5xxx_poc_decoder_init_read(void *opaque, hwaddr offset,
                                            unsigned size);
static void msm5xxx_poc_decoder_init_write(void *opaque, hwaddr offset,
                                          uint64_t value, unsigned size);
/* split-source: 40d9bba93aa55133 */

static void msm5xxx_poc_legacy_search_start(MSM5xxxPOCMachineState *s);
/* split-source-end: 40d9bba93aa55133 */

static void msm5xxx_poc_fingers_latch(MSM5xxxPOCMachineState *s);
static bool msm5xxx_poc_tx_traffic_callback(MSM5xxxPOCMachineState *s,
                                           uint32_t registered);
static uint64_t msm5xxx_poc_decoder_init_read(void *opaque, hwaddr offset,
                                            unsigned size);
static void msm5xxx_poc_decoder_init_write(void *opaque, hwaddr offset,
                                          uint64_t value, unsigned size);
/* split-source: 54ec22c754ae37ed */



static bool msm5xxx_poc_mmio_access_pc(MSM5xxxPOCMachineState *s,
                                         uint32_t *pc)
{
    CPUState *cpu = CPU(s->cpu);
    uint64_t data[INSN_START_WORDS];
    uint32_t page_mask = qemu_target_page_mask();

    *pc = CPU_GET_CLASS(cpu)->get_pc(cpu) & ~1U;
    /* TCG may leave get_pc at an earlier instruction; unwind without restoring
     * CPU state or changing the instruction counter. */
    if (current_cpu != cpu || !cpu->mem_io_pc ||
        !cpu_unwind_state_data(cpu, cpu->mem_io_pc, data) || data[0] > UINT32_MAX) {
        return false;
    }
    if (tcg_cflags_has(cpu, CF_PCREL)) {
        if (data[0] & page_mask) {
            return false;
        }
        *pc = (*pc & page_mask) | data[0];
    } else {
        *pc = data[0];
    }
    *pc &= ~1U;
    return true;
}
/* split-source-end: 54ec22c754ae37ed */
/* split-source: 215f915b4a46b8aa */


static void msm5xxx_poc_legacy_finger_latch(MSM5xxxPOCMachineState *s)
{
    uint8_t bytes[1024];
    uint16_t masks_i[512], masks_q[512];
    unsigned i;

    cpu_physical_memory_read(s->legacy_masks_i, bytes, sizeof(bytes));
    for (i = 0; i < 512; i++) {
        masks_i[i] = lduw_le_p(bytes + 2 * i);
    }
    cpu_physical_memory_read(s->legacy_masks_q, bytes, sizeof(bytes));
    for (i = 0; i < 512; i++) {
        masks_q[i] = lduw_le_p(bytes + 2 * i);
    }
    msm5xxx_fingers_latch(&s->fingers, s->search2_pilot_phase,
                          s->legacy_rf_tuned ? s->search2_peak_energy : 0,
                          masks_i, masks_q);
    s->finger_latches++;
}
/* split-source-end: 215f915b4a46b8aa */
/* split-source: 54bb5bedd599b7cf */


void msm5xxx_poc_legacy_search_complete(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (!msm5xxx_search2_complete(&s->search2, &s->search2.job,
                                  s->search2_samples)) {
        return;
    }
    s->search2_position = s->search2_pending_position;
    s->search2_completions++;
    if (s->search2_samples[0]) {
        s->legacy_search_hits++;
    }
    msm5xxx_poc_legacy_finger_latch(s);
    if (msm5xxx_search2_dump_requested(&s->search2)) {
        s->rex_irq_pending[0] |= 0x80;
        msm5xxx_poc_rex_irq_update(s);
    }
    msm5xxx_poc_legacy_search_start(s);
}
/* split-source-end: 54bb5bedd599b7cf */
/* split-source: fe311c483dd5b975 */


static void msm5xxx_poc_legacy_search_start(MSM5xxxPOCMachineState *s)
{
    MSM5xxxSearch2Job job;
    MSM5xxxSearch2Parameters p;
    uint16_t masks[2];
    uint8_t bytes[2];
    unsigned i;

    if (s->search2.active || !s->search2.queued_records ||
        s->search2.result_records == MSM5XXX_SEARCH2_DEPTH ||
        !msm5xxx_search2_begin(&s->search2, &job)) {
        return;
    }
    if (!msm5xxx_search2_decode(&job, &p)) {
        memset(s->search2_samples, 0, sizeof(s->search2_samples));
        s->search2_pending_position = s->search2_position;
    } else {
        for (i = 0; i < 2; i++) {
            cpu_physical_memory_read((i ? s->legacy_masks_q : s->legacy_masks_i) +
                                     2 * p.phase_index, bytes, sizeof(bytes));
            masks[i] = bytes[0] | (bytes[1] << 8);
        }
        if (!msm5xxx_search2_virtual_result(&p, s->search2_position,
            s->search2_pilot_phase,
            s->legacy_rf_tuned && p.mask_i == masks[0] && p.mask_q == masks[1] ?
                s->search2_peak_energy : 0,
            s->search2_samples, &s->search2_pending_position)) {
            memset(s->search2_samples, 0, sizeof(s->search2_samples));
            s->search2_pending_position = s->search2_position;
        }
    }
    timer_mod(s->search2_timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 1000000);
}
/* split-source-end: fe311c483dd5b975 */
/* split-source: a24ae45a15aa63e6 */


static uint64_t msm5xxx_poc_legacy_search_read(void *opaque, hwaddr offset,
                                                unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint16_t value;

    if (!msm5xxx_poc_legacy_gate(s)) {
        return msm5xxx_poc_backing_read(memory_region_get_ram_ptr(&s->msm),
                                        0x290 + offset, size);
    }
    if (size == 2 && (offset == 0 || offset == 4)) {
        return (s->search2_position >> (offset * 4)) & 0xffff;
    }
    if (msm5xxx_search2_read(&s->search2, offset, size, &value)) {
        if (offset == 12) {
            s->search2_result_reads++;
            msm5xxx_poc_legacy_search_start(s);
        }
        return value;
    }
    return msm5xxx_poc_backing_read(memory_region_get_ram_ptr(&s->msm),
                                    0x290 + offset, size);
}
/* split-source-end: a24ae45a15aa63e6 */
/* split-source: c5ad97e723e567cf */


static void msm5xxx_poc_legacy_search_write(void *opaque, hwaddr offset,
                                             uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    msm5xxx_poc_backing_write(memory_region_get_ram_ptr(&s->msm),
                              0x290 + offset, value, size);
    if (!msm5xxx_poc_legacy_gate(s)) {
        return;
    }
    if (msm5xxx_search2_write(&s->search2, offset, size, value)) {
        if (offset == 4 && size == 2 && !s->search2.queue_sub) {
            s->search2_submits++;
        }
        if (msm5xxx_search2_dump_requested(&s->search2)) {
            s->rex_irq_pending[0] |= 0x80;
            msm5xxx_poc_rex_irq_update(s);
        }
        msm5xxx_poc_legacy_search_start(s);
    }
}
/* split-source-end: c5ad97e723e567cf */
/* split-source: e307f17fe8d56ce0 */


const MemoryRegionOps msm5xxx_poc_legacy_search_ops = {
    .read = msm5xxx_poc_legacy_search_read,
    .write = msm5xxx_poc_legacy_search_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1, .valid.max_access_size = 4,
    .impl.min_access_size = 1, .impl.max_access_size = 4,
};
/* split-source-end: e307f17fe8d56ce0 */
/* split-source: c1e69cee92a4eccd */


static uint64_t msm5xxx_poc_legacy_pn_read(void *opaque, hwaddr offset,
                                            unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    return msm5xxx_poc_backing_read(memory_region_get_ram_ptr(&s->msm),
                                    0x130 + offset, size);
}
/* split-source-end: c1e69cee92a4eccd */
/* split-source: a040cbbfedc1ca7d */


static void msm5xxx_poc_legacy_pn_write(void *opaque, hwaddr offset,
                                         uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    msm5xxx_poc_backing_write(memory_region_get_ram_ptr(&s->msm),
                              0x130 + offset, value, size);
    if (msm5xxx_poc_legacy_gate(s) && !offset && size == 1 && !value) {
        s->search2_position = 0;
        s->search2_pending_position = 0;
        s->search1_position = 0;
        for (unsigned i = 0; i < MSM5XXX_FINGER_COUNT; i++) {
            s->fingers.bank[i].position = 0;
            s->fingers.bank[i].latched_position = 0;
            s->fingers.bank[i].rssi = 0;
            s->fingers.bank[i].latched = false;
        }
    }
}
/* split-source-end: a040cbbfedc1ca7d */
/* split-source: f23d0b710690ddca */


const MemoryRegionOps msm5xxx_poc_legacy_pn_ops = {
    .read = msm5xxx_poc_legacy_pn_read,
    .write = msm5xxx_poc_legacy_pn_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1, .valid.max_access_size = 1,
    .impl.min_access_size = 1, .impl.max_access_size = 1,
};
/* split-source-end: f23d0b710690ddca */
/* split-source: 65cc8d5917c08664 */


static uint64_t msm5xxx_poc_legacy_finger_read(void *opaque, hwaddr offset,
                                                unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint16_t value;
    unsigned reg = offset + 0x60;

    if (!msm5xxx_poc_legacy_gate(s)) {
        return msm5xxx_poc_backing_read(memory_region_get_ram_ptr(&s->msm), reg, size);
    }
    if (msm5xxx_fingers_read(&s->fingers, reg, size, &value)) {
        s->finger_reads++;
        return value;
    }
    if (reg == 0x8c && size == 2) {
        return 0;
    }
    return msm5xxx_poc_backing_read(memory_region_get_ram_ptr(&s->msm),
                                    reg, size);
}
/* split-source-end: 65cc8d5917c08664 */
/* split-source: 8a343eca05169346 */


static void msm5xxx_poc_legacy_finger_write(void *opaque, hwaddr offset,
                                             uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    unsigned reg = offset + 0x60;

    msm5xxx_poc_backing_write(memory_region_get_ram_ptr(&s->msm), reg,
                              value, size);
    if (!msm5xxx_poc_legacy_gate(s)) {
        return;
    }
    if (size == 1) {
        msm5xxx_fingers_write(&s->fingers, reg, 1, value);
    } else if (size == 2 && (reg == 0x94 || reg == 0x9c || reg == 0xa4 ||
                             reg == 0xb0)) {
        msm5xxx_fingers_write(&s->fingers, reg, 1, value & 0xff);
        msm5xxx_fingers_write(&s->fingers, reg + 4, 1, (value >> 8) & 0xff);
    } else if (size == 2 && reg == 0xb8) {
        msm5xxx_fingers_write(&s->fingers, reg, 1, value & 0xff);
    }
}
/* split-source-end: 8a343eca05169346 */
/* split-source: eac8dc4367aaf56e */


const MemoryRegionOps msm5xxx_poc_legacy_finger_ops = {
    .read = msm5xxx_poc_legacy_finger_read,
    .write = msm5xxx_poc_legacy_finger_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1, .valid.max_access_size = 2,
    .impl.min_access_size = 1, .impl.max_access_size = 2,
};
/* split-source-end: eac8dc4367aaf56e */
/* split-source: 985bf7dda782fe83 */


static uint64_t msm5xxx_poc_legacy_finger_status_read(void *opaque,
                                                       hwaddr offset,
                                                       unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    unsigned i, status = 0;


    if (msm5xxx_poc_legacy_gate(s) && !offset && size == 1) {
        for (i = 0; i < MSM5XXX_FINGER_COUNT; i++) {
            if (s->fingers.bank[i].latched && s->fingers.bank[i].rssi) {
                status |= 8 << i;
            }
        }
        return status;
    }
    return msm5xxx_poc_backing_read(memory_region_get_ram_ptr(&s->msm),
                                    0xe4 + offset, size);
}
/* split-source-end: 985bf7dda782fe83 */
/* split-source: 93dbcf8e24500ff1 */


static void msm5xxx_poc_legacy_finger_status_write(void *opaque, hwaddr offset,
                                                    uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    msm5xxx_poc_backing_write(memory_region_get_ram_ptr(&s->msm),
                              0xe4 + offset, value, size);
}
/* split-source-end: 93dbcf8e24500ff1 */
/* split-source: ffea438ea979ff0c */


const MemoryRegionOps msm5xxx_poc_legacy_finger_status_ops = {
    .read = msm5xxx_poc_legacy_finger_status_read,
    .write = msm5xxx_poc_legacy_finger_status_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1, .valid.max_access_size = 2,
    .impl.min_access_size = 1, .impl.max_access_size = 2,
};
/* split-source-end: ffea438ea979ff0c */
/* split-source: a579b6a778a2f0ba */


static void msm5xxx_poc_search2_reject(MSM5xxxPOCMachineState *s,
                                      uint32_t reason, uint32_t pc,
                                      uint32_t value, uint32_t expected_pc)
{
    s->search2_rejections++;
    s->search2_rejected = true;
    s->search2_reject_reason = reason;
    s->search2_reject_pc = pc;
    s->search2_reject_value = value;
    s->search2_reject_expected_pc = expected_pc;
}
/* split-source-end: a579b6a778a2f0ba */
/* split-source: c09e933987fa82ba */


static void msm5xxx_poc_searcher_record_access(MSM5xxxPOCMachineState *s,
                                                unsigned block,
                                                hwaddr offset, unsigned size,
                                                bool write)
{
    MSM5xxxPOCRegisterAccess *access;

    if (block >= 3 || offset >= 0x88 || size < 1 || size > 4) {
        return;
    }
    access = &s->searcher_register_access[block][offset];
    if (write) {
        access->writes[size - 1]++;
    } else {
        access->reads[size - 1]++;
    }
}
/* split-source-end: c09e933987fa82ba */
/* split-source: 82370bd56399715f */


static void msm5xxx_poc_search2_start(MSM5xxxPOCMachineState *s)
{
    MSM5xxxSearch2Job job;
    MSM5xxxSearch2Parameters parameters;

    if (!s->search2_virtual || s->search2.active || !s->search2.queued_records ||
        s->search2.result_records == MSM5XXX_SEARCH2_DEPTH ||
        (!s->searcher_register_model && s->search2_rejected)) {
        return;
    }
    if (!msm5xxx_search2_begin(&s->search2, &job) ||
        !msm5xxx_search2_decode(&job, &parameters) ||
        !msm5xxx_search2_virtual_result(&parameters, s->search2_position,
                                        s->search2_pilot_phase,
                                        s->search2_peak_energy,
                                        s->search2_samples,
                                        &s->search2_pending_position)) {
        msm5xxx_poc_search2_reject(s, MSM5XXX_SEARCH2_REJECT_PARAMETERS,
                                  0, 0, 0);
        return;
    }
    timer_mod(s->search2_timer,
              qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + s->search2_delay_ns);
}
/* split-source-end: 82370bd56399715f */
/* split-source: 9da14c5e8646213b */


void msm5xxx_poc_search2_complete(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (!msm5xxx_search2_complete(&s->search2, &s->search2.job,
                                  s->search2_samples)) {
        msm5xxx_poc_search2_reject(s, MSM5XXX_SEARCH2_REJECT_COMPLETION,
                                   0, 0, 0);
        return;
    }
    s->search2_completions++;
    if (s->search2.job.parameters[0] & 0x8000) {
        msm5xxx_poc_fingers_latch(s);
    }
    if (s->search2_virtual) {
        s->search2_position = s->search2_pending_position;
    }
    if (msm5xxx_search2_dump_requested(&s->search2)) {
        s->rex_irq_pending[0] |= s->searcher_irq_mask;
        msm5xxx_poc_rex_irq_update(s);
    }
    if (s->search2_virtual) {
        msm5xxx_poc_search2_start(s);
    }
}
/* split-source-end: 9da14c5e8646213b */
/* split-source: 6e27d90b130c84bb */


static uint64_t msm5xxx_poc_search2_read(void *opaque, hwaddr offset,
                                         unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t *backing = memory_region_get_ram_ptr(&s->msm);
    uint16_t value;

    msm5xxx_poc_searcher_record_access(s, 1, offset, size, false);
    if (s->searcher_register_model) {
        if (s->search2_virtual && size == 2 &&
            (offset == 0 || offset == 4)) {
            return offset == 0 ? s->search2_position & 0xffff :
                                s->search2_position >> 16;
        }
        if (s->search2_virtual &&
            msm5xxx_search2_read(&s->search2, offset, size, &value)) {
            if (offset == 12) {
                s->search2_result_reads++;
                msm5xxx_poc_search2_start(s);
            }
            return value;
        }
    }
    return msm5xxx_poc_backing_read(backing, 0x800 + offset, size);
}
/* split-source-end: 6e27d90b130c84bb */
/* split-source: cb3a70493543308e */


static void msm5xxx_poc_search2_write(void *opaque, hwaddr offset,
                                      uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t *backing = memory_region_get_ram_ptr(&s->msm);

    msm5xxx_poc_searcher_record_access(s, 1, offset, size, true);
    msm5xxx_poc_backing_write(backing, 0x800 + offset, value, size);
    if (!s->searcher_register_model || !s->search2_virtual) {
        return;
    }
    if (offset == 4 && size == 2) {
        if (msm5xxx_search2_write(&s->search2, offset, size, value) &&
            !s->search2.queue_sub) {
            s->search2_submits++;
            s->search2.dump_enable = backing[0x814] & 3;
            msm5xxx_poc_search2_start(s);
        }
    } else if (offset == 0 && size == 1 && !s->search2.active &&
               (value & 1)) {
        msm5xxx_poc_fingers_latch(s);
    } else {
        msm5xxx_search2_write(&s->search2, offset, size, value);
    }
}
/* split-source-end: cb3a70493543308e */
/* split-source: 7334759e6c0347be */


const MemoryRegionOps msm5xxx_poc_search2_ops = {
    .read = msm5xxx_poc_search2_read,
    .write = msm5xxx_poc_search2_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1, .valid.max_access_size = 4,
    .impl.min_access_size = 1, .impl.max_access_size = 4,
};
/* split-source-end: 7334759e6c0347be */
/* split-source: 0c4d59830f545a61 */

static const unsigned search1_offsets[] = {
    0x40, 0x44, 0x10, 0x3c, 4, 8, 12, 0x14, 0x18, 0x1c, 0x20, 0x24,
    0x28, 0x2c, 0x30, 0x34, 0x38,
};
/* split-source-end: 0c4d59830f545a61 */
/* split-source: 99df1d111a603ba6 */


bool msm5xxx_poc_thumb_literal(MSM5xxxPOCMachineState *s,
                                       uint32_t pc, unsigned reg, uint32_t value)
{
    uint8_t bytes[2];
    uint16_t opcode;
    uint32_t address;

    cpu_physical_memory_read(pc, bytes, 2);
    opcode = bytes[0] | (bytes[1] << 8);
    address = ((pc + 4) & ~3U) + (opcode & 255) * 4;
    return (opcode & 0xf800) == 0x4800 && ((opcode >> 8) & 7) == reg &&
           address <= s->primary_nor_size - 4 &&
           msm5xxx_poc_guest_u32(address) == value;
}
/* split-source-end: 99df1d111a603ba6 */
/* split-source: 5cbd7a53abf73288 */


static bool msm5xxx_poc_class_literal(MSM5xxxPOCMachineState *s,
    uint32_t pc, unsigned reg, uint32_t *value)
{
    uint8_t bytes[2]; uint16_t op; uint32_t pool;
    if (s->primary_nor_size < 4 || pc > s->primary_nor_size-2) return false;
    cpu_physical_memory_read(pc, bytes, 2);op=lduw_le_p(bytes);
    if ((op&0xff00)!=(0x4800u|(reg<<8))) return false;
    pool=((pc+4)&~3u)+(op&255u)*4;
    if (pool < pc || pool > s->primary_nor_size-4) return false;
    *value=msm5xxx_poc_guest_u32(pool);return true;
}
/* split-source-end: 5cbd7a53abf73288 */
/* split-source: ce8590f701efac7b */


static bool msm5xxx_poc_private_paging_shape(MSM5xxxPOCMachineState *s,
    uint32_t isr)
{
    uint8_t code[6]; uint32_t target;
    if (s->primary_nor_size < 0x1ee || isr > s->primary_nor_size-0x1ee) return false;
    cpu_physical_memory_read(isr,code,2);
    if(lduw_le_p(code)!=0xb5fc) return false;
    cpu_physical_memory_read(isr+0x15a,code,6);
    if(memcmp(code,"\xf8\x1d\x01\x30\x06\x1c",6)) return false;
    cpu_physical_memory_read(isr+0x1ba,code,4);
    if(memcmp(code,"\x02\x20\xb8\x80",4)) return false;
    cpu_physical_memory_read(isr+0x140,code,2);
    if(lduw_le_p(code)!=0xbdfc) return false;
    cpu_physical_memory_read(isr+0x1ec,code,2);
    if(lduw_le_p(code)!=0xe7a8 ||
       !msm5xxx_poc_decoder_bl(s,isr+0xd8,&target) || target!=s->decoder_paging_status ||
       !msm5xxx_poc_decoder_bl(s,isr+0x160,&target) || target!=s->decoder_paging_reader ||
       !msm5xxx_poc_decoder_bl(s,isr+0x1e0,&target) || target!=s->decoder_paging_initializer ||
       !msm5xxx_poc_decoder_bl(s,isr+0x1e8,&target) ||
       s->primary_nor_size<2 || target>s->primary_nor_size-2) return false;
    cpu_physical_memory_read(target,code,2);
    return lduw_le_p(code)==0x46f7;
}
/* split-source-end: ce8590f701efac7b */
/* split-source: 4035f892361365fd */


void msm5xxx_poc_search1_complete(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (!s->search1_active) {
        return;
    }
    s->search1_position = s->search1_pending_position;
    s->search1_active = false;
    memcpy(s->search1_results, s->search1_pending_results, sizeof(s->search1_results));
    s->search1_have_results = true;
    s->search1_completions++;
    if (s->legacy_cdma) {
        msm5xxx_poc_legacy_finger_latch(s);
    } else {
        msm5xxx_poc_fingers_latch(s);
    }
    s->search2.status |= 1;
    if (s->search2.dump_enable & 1) {
        s->rex_irq_pending[0] |= s->searcher_irq_mask;
        msm5xxx_poc_rex_irq_update(s);
    }
}
/* split-source-end: 4035f892361365fd */
/* split-source: fbdc3d886d84185d */



static void msm5xxx_poc_search1_register_write(MSM5xxxPOCMachineState *s,
                                                hwaddr offset, uint64_t value,
                                                unsigned size)
{
    MSM5xxxSearch2Parameters parameters;
    uint8_t *backing = memory_region_get_ram_ptr(&s->msm);

    if (!s->search1_enabled || (s->legacy_cdma ?
        !msm5xxx_poc_legacy_gate(s) : !s->search2_virtual)) {
        return;
    }
    if (size != 1) {
        return;
    }
    if (s->search1_cancel_pending) {
        s->search1_cancel_pending = false;
        if (s->search1_active && offset == 0x44 && value == 0) {
            timer_del(s->search1_timer);
            s->search1_active = s->search1_have_results = false;
            s->search1_sub = s->search1_selector = 0;
            s->search2.status &= ~1u;
            s->search1_aborts++;
            return;
        }
    }
    /* shortcut: zero-pair cancellation covers active requests only; trace
     * idle-result teardown before extending the register-only rule. */
    if (s->search1_active && offset == 0x40 && value == 0) {
        s->search1_cancel_pending = true;
        return;
    }
    if (offset == 0x48) {
        if (value < 4) {
            s->search1_selector = value;
        }
        return;
    }
    /* The C80 byte writer goes straight from control (+04) to PN (+18).
     * The skipped three bytes do not participate in search1_decode. */
    if (s->legacy_cdma && s->search1_sub == 5 && offset == search1_offsets[8]) {
        s->search1_sub = 8;
    }
    if (!s->legacy_cdma && s->search1_sub == 4 && s->search1_config_known &&
        offset == search1_offsets[8]) {
        static const unsigned config_offsets[] = {4, 8, 12, 20};
        bool same = true;

        for (unsigned i = 0; i < G_N_ELEMENTS(config_offsets); i++) {
            same &= backing[config_offsets[i]] == s->search1_verified_config[i];
        }
        if (same) {
            memcpy(s->search1_packet + 4, s->search1_verified_config,
                   sizeof(s->search1_verified_config));
            s->search1_sub = 8;
        }
    }
    if (s->search1_active || s->search1_sub >= MSM5XXX_SEARCH1_PARAMETERS ||
        offset != search1_offsets[s->search1_sub]) {
        s->search1_sub = 0;
        return;
    }
    s->search1_packet[s->search1_sub++] = value;
    if (s->search1_sub != MSM5XXX_SEARCH1_PARAMETERS) {
        return;
    }
    s->search1_sub = 0;
    s->search1_submits++;
    if (!msm5xxx_search1_decode(s->search1_packet, &parameters) ||
        !msm5xxx_search2_virtual_result(&parameters, s->search1_position,
                                        s->search2_pilot_phase,
                                        s->search2_peak_energy,
                                        s->search1_pending_results,
                                        &s->search1_pending_position)) {
        return;
    }
    memcpy(s->search1_verified_config, s->search1_packet + 4,
           sizeof(s->search1_verified_config));
    s->search1_config_known = s->search1_config_valid = true;
    s->search1_active = true;
    timer_mod(s->search1_timer, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) +
                               s->search2_delay_ns);
}
/* split-source-end: fbdc3d886d84185d */
/* split-source: 90bcd5b09a74a288 */


static uint64_t msm5xxx_poc_search1_read(void *opaque, hwaddr offset,
                                         unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t *backing = memory_region_get_ram_ptr(&s->msm);

    msm5xxx_poc_searcher_record_access(s, 0, offset, size, false);
    if (s->search1_enabled && (s->legacy_cdma ?
        msm5xxx_poc_legacy_gate(s) : s->searcher_register_model)) {
        if (offset == 0x30 && size == 2) {
            return s->search1_position & 0xffff;
        }
        if (offset == 0x38 && size == 1) {
            return s->search1_position >> 16;
        }
        if (s->search1_have_results && size == 2 &&
            (offset == 0x44 || offset == 0x4c)) {
            s->search1_result_reads++;
            return s->search1_results[s->search1_selector * 2 +
                                      (offset == 0x4c)];
        }
    }
    return msm5xxx_poc_backing_read(backing, offset, size);
}
/* split-source-end: 90bcd5b09a74a288 */
/* split-source: 29e3fdfa24eb6a5b */


static void msm5xxx_poc_search1_write(void *opaque, hwaddr offset,
                                      uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t *backing = memory_region_get_ram_ptr(&s->msm);
    static const unsigned config_offsets[] = {4, 8, 12, 20};

    for (unsigned i = 0; i < G_N_ELEMENTS(config_offsets); i++) {
        if (offset <= config_offsets[i] && config_offsets[i] - offset < size) {
            s->search1_config_valid = false;
        }
    }
    msm5xxx_poc_searcher_record_access(s, 0, offset, size, true);
    msm5xxx_poc_backing_write(backing, offset, value, size);
    if (offset == 4 && size == 1 && (value & 8) && !s->search1_active) {
        msm5xxx_poc_fingers_latch(s);
    }
    if (s->searcher_register_model || s->legacy_cdma) {
        msm5xxx_poc_search1_register_write(s, offset, value, size);
    }
}
/* split-source-end: 29e3fdfa24eb6a5b */
/* split-source: d24286cb780a7e56 */


const MemoryRegionOps msm5xxx_poc_search1_ops = {
    .read = msm5xxx_poc_search1_read, .write = msm5xxx_poc_search1_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1, .valid.max_access_size = 4,
    .impl.min_access_size = 1, .impl.max_access_size = 4,
};
/* split-source-end: d24286cb780a7e56 */
/* split-source: b1bd8e7964312487 */


static bool msm5xxx_poc_fingers_gate(MSM5xxxPOCMachineState *s)
{
    return s->searcher_register_model && s->finger_enabled &&
           s->search2_virtual;
}
/* split-source-end: b1bd8e7964312487 */
/* split-source: dc3a70c28c0b9ac3 */


static void msm5xxx_poc_fingers_latch(MSM5xxxPOCMachineState *s)
{
    uint8_t raw[1024];
    uint16_t masks_i[512], masks_q[512];
    unsigned i;

    if (!msm5xxx_poc_fingers_gate(s)) {
        return;
    }
    cpu_physical_memory_read(s->finger_masks_i, raw, sizeof(raw));
    for (i = 0; i < 512; i++) {
        masks_i[i] = lduw_le_p(raw + i * 2);
    }
    cpu_physical_memory_read(s->finger_masks_q, raw, sizeof(raw));
    for (i = 0; i < 512; i++) {
        masks_q[i] = lduw_le_p(raw + i * 2);
    }
    msm5xxx_fingers_latch(&s->fingers, s->search2_pilot_phase,
                          s->search2_peak_energy, masks_i, masks_q);
    s->finger_latches++;
}
/* split-source-end: dc3a70c28c0b9ac3 */
/* split-source: 4c4848c9cf1be180 */


static uint64_t msm5xxx_poc_fingers_read(void *opaque, hwaddr offset, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t *backing = memory_region_get_ram_ptr(&s->msm);
    uint16_t value;

    msm5xxx_poc_searcher_record_access(s, 2, offset, size, false);
    if (msm5xxx_poc_fingers_gate(s) &&
        msm5xxx_fingers_read(&s->fingers, offset + 0x60, size, &value)) {
        s->finger_reads++;
        return value;
    }
    return msm5xxx_poc_backing_read(backing, offset + 0x60, size);
}
/* split-source-end: 4c4848c9cf1be180 */
/* split-source: 850f0d932433231a */


static void msm5xxx_poc_fingers_write(void *opaque, hwaddr offset,
                                      uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t *backing = memory_region_get_ram_ptr(&s->msm);

    msm5xxx_poc_searcher_record_access(s, 2, offset, size, true);
    msm5xxx_poc_backing_write(backing, offset + 0x60, value, size);
    if (msm5xxx_poc_fingers_gate(s) &&
        (size != 1 || !msm5xxx_fingers_write(&s->fingers, offset + 0x60, size, value))) {
        s->finger_fallback_writes++;
    }
}
/* split-source-end: 850f0d932433231a */
/* split-source: 5c1e2491138c9639 */


const MemoryRegionOps msm5xxx_poc_fingers_ops = {
    .read = msm5xxx_poc_fingers_read, .write = msm5xxx_poc_fingers_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1, .valid.max_access_size = 4,
    .impl.min_access_size = 1, .impl.max_access_size = 4,
};
/* split-source-end: 5c1e2491138c9639 */
/* split-source: 4390f74782b7142c */


static uint64_t msm5xxx_poc_finger_status_read(void *opaque,
                                                hwaddr offset,
                                                unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t *backing = memory_region_get_ram_ptr(&s->msm);
    unsigned status = 0;

    msm5xxx_poc_searcher_record_access(s, 2, 0x84 + offset, size, false);
    if (s->searcher_register_model && !offset && size == 1) {
        for (unsigned i = 0; i < MSM5XXX_FINGER_COUNT; i++) {
            if (s->fingers.bank[i].latched && s->fingers.bank[i].rssi) {
                status |= 8 << i;
            }
        }
        return status;
    }
    return msm5xxx_poc_backing_read(backing, 0xe4 + offset, size);
}
/* split-source-end: 4390f74782b7142c */
/* split-source: 7c998034496e93aa */


static void msm5xxx_poc_finger_status_write(void *opaque, hwaddr offset,
                                             uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t *backing = memory_region_get_ram_ptr(&s->msm);

    msm5xxx_poc_searcher_record_access(s, 2, 0x84 + offset, size, true);
    msm5xxx_poc_backing_write(backing, 0xe4 + offset, value, size);
}
/* split-source-end: 7c998034496e93aa */
/* split-source: 9da8b5b327243ad2 */


const MemoryRegionOps msm5xxx_poc_finger_status_ops = {
    .read = msm5xxx_poc_finger_status_read,
    .write = msm5xxx_poc_finger_status_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1, .valid.max_access_size = 4,
    .impl.min_access_size = 1, .impl.max_access_size = 4,
};
/* split-source-end: 9da8b5b327243ad2 */
/* split-source: 422685ce6e5ffbc6 */


/* Bounded initialization handshake only; no decoded samples or service state. */
bool msm5xxx_poc_decoder_bl(MSM5xxxPOCMachineState *s,
                                   uint32_t pc, uint32_t *target)
{
    uint8_t code[4];
    uint16_t hi, lo;
    uint32_t delta;

    if (pc & 1 || pc >= s->primary_nor_size || s->primary_nor_size - pc < 4) {
        return false;
    }
    cpu_physical_memory_read(pc, code, sizeof(code));
    hi = lduw_le_p(code);
    lo = lduw_le_p(code + 2);
    if ((hi & 0xf800) != 0xf000 || (lo & 0xf800) != 0xf800) {
        return false;
    }
    delta = ((hi & 0x7ff) << 12) | ((lo & 0x7ff) << 1);
    if (delta & 0x400000) {
        delta |= 0xff800000;
    }
    *target = pc + 4 + delta;
    return *target < s->primary_nor_size;
}
/* split-source-end: 422685ce6e5ffbc6 */
/* split-source: 6c173c572e9fe95e */


static bool msm5xxx_poc_decoder_init_gate(MSM5xxxPOCMachineState *s,
                                         uint32_t *mask)
{
    static const uint8_t copy_code[] = {
        0x90,0xb5,0x00,0x23,0x04,0xe0,0x04,0x88,0x1f,0x1c,
        0x7f,0x00,0xcc,0x53,0x01,0x33,0x93,0x42,0xf8,0xdb,0x90,0xbd,
    };
    uint8_t code[sizeof(copy_code)];
    uint32_t reader = s->decoder_init_reader, write = s->decoder_init_write_pc;
    uint32_t helper, target, slot;

    if (!s->decoder_init_enabled || !s->search2_virtual ||
        !msm5xxx_poc_radio_irq_gate(s) || s->searcher_irq_callback_slot < s->ram_base + 48) {
        return false;
    }
    slot = s->searcher_irq_callback_slot - 28;
    if (msm5xxx_poc_guest_u32(slot) != (s->decoder_init_isr | 1) ||
        msm5xxx_poc_guest_u32(slot - 20) != s->rex_irq_status_address ||
        msm5xxx_poc_guest_u32(slot - 16) != s->rex_irq_enable_address) {
        return false;
    }
    *mask = msm5xxx_poc_guest_u32(slot - 12);
    if (!*mask || *mask > UINT16_MAX || (*mask & (*mask - 1)) ||
        *mask == s->searcher_irq_mask || *mask == s->rex_irq_mask) {
        return false;
    }
    cpu_physical_memory_read(reader, code, 20);
    if (lduw_le_p(code) != 0xb500 || lduw_le_p(code + 4) != 0x2100 ||
        lduw_le_p(code + 6) != 0x8311 || lduw_le_p(code + 8) != 0x2206 ||
        lduw_le_p(code + 10) != 0x1c01 || lduw_le_p(code + 18) != 0xbd00 ||
        !msm5xxx_poc_thumb_literal(s, reader + 2, 2, 0x03000a40) ||
        !msm5xxx_poc_thumb_literal(s, reader + 12, 0, 0x03000a70) ||
        !msm5xxx_poc_decoder_bl(s, reader + 14, &helper) ||
        s->primary_nor_size - helper < sizeof(copy_code) ||
        !msm5xxx_poc_decoder_bl(s, s->decoder_init_isr + 0x56, &target) ||
        target != reader) {
        return false;
    }
    cpu_physical_memory_read(helper, code, sizeof(code));
    if (memcmp(code, copy_code, sizeof(code))) {
        return false;
    }
    cpu_physical_memory_read(write - 0x22, code, 12);
    if (memcmp(code, "\x19\x40\x40\x23\x19\x43\xb9\x80\xb9\x88\x21\x81", 12)) {
        return false;
    }
    cpu_physical_memory_read(write - 10, code, 12);
    return lduw_le_p(code) == 0x88b9 &&
           lduw_le_p(code + 4) == 0x4019 &&
           lduw_le_p(code + 6) == 0x80b9 &&
           lduw_le_p(code + 8) == 0x88b9 &&
           lduw_le_p(code + 10) == 0x8121 &&
           msm5xxx_poc_thumb_literal(s, write - 8, 3, 0xfff8) &&
           msm5xxx_poc_thumb_literal(s, write - 0x24, 4, 0x03000a00);
}
/* split-source-end: 6c173c572e9fe95e */
/* split-source: cd42ca67a976560c */


bool msm5xxx_poc_decoder_sync_gate(MSM5xxxPOCMachineState *s,
                                         uint32_t *roll_mask)
{
    uint8_t code[40];
    uint32_t target, slot = s->searcher_irq_callback_slot - 5 * 28;
    uint32_t reader = s->combiner_position_reader;

    if (!s->decoder_sync_enabled || !msm5xxx_poc_radio_irq_gate(s) ||
        s->searcher_irq_callback_slot < s->ram_base + 5 * 28 + 20 ||
        msm5xxx_poc_guest_u32(slot) != (s->combiner_roll_isr | 1) ||
        msm5xxx_poc_guest_u32(slot - 20) != s->rex_irq_status_address ||
        msm5xxx_poc_guest_u32(slot - 16) != s->rex_irq_enable_address) {
        return false;
    }
    *roll_mask = msm5xxx_poc_guest_u32(slot - 12);
    if (!*roll_mask || *roll_mask > UINT16_MAX || (*roll_mask & (*roll_mask - 1)) ||
        *roll_mask == s->decoder_init_mask || *roll_mask == s->rex_irq_mask ||
        *roll_mask == s->searcher_irq_mask ||
        !msm5xxx_poc_decoder_bl(s, s->combiner_roll_isr + 0x1aa, &target) ||
        target != reader ||
        !msm5xxx_poc_decoder_bl(s, s->combiner_roll_isr + 0x2a4, &target) ||
        target != reader) {
        return false;
    }
    uint32_t first, second;
    cpu_physical_memory_read(s->decoder_sync_consumer + 0x16, code, 16);
    if (memcmp(code, "\x48\x22\x00\x92\xf8\x1d\x01\x30\x2a\x1c\x18\x23\x00\x21\x06\x1c", 16)) {
        return false;
    }
    cpu_physical_memory_read(s->decoder_sync_consumer + 0x42, code, 12);
    if (memcmp(code, "\x18\x22\x00\x92\x00\x23\x48\x21\x30\x1c\x2a\x1c", 12) ||
        !msm5xxx_poc_decoder_bl(s, s->decoder_sync_consumer + 0x26, &first) ||
        !msm5xxx_poc_decoder_bl(s, s->decoder_sync_consumer + 0x4e, &second) || first != second ||
        !msm5xxx_poc_decoder_bl(s, s->decoder_sync_consumer + 0x66, &first) ||
        !msm5xxx_poc_decoder_bl(s, s->decoder_init_isr + 0xc, &second) || first != second) {
        return false;
    }
    cpu_physical_memory_read(reader, code, sizeof(code));
    return lduw_le_p(code) == 0xb508 &&
        !memcmp(code + 6, "\x01\x04\x09\x0c", 4) &&
        !memcmp(code + 12, "\x00\x22\x02\x71\x02\x7a\x00\xab\x1a\x70\x00\x7b\x58\x70\x00\x29\x01\xd1", 18) &&
        !memcmp(code + 34, "\x00\xa8\x00\x88\x08\xbd", 6) &&
        msm5xxx_poc_thumb_literal(s, reader + 10, 0, 0x030000f0);
}
/* split-source-end: cd42ca67a976560c */
/* split-source: c630a58b9a4da5c7 */


static bool msm5xxx_poc_decoder_paging_gate(MSM5xxxPOCMachineState *s,
                                           uint32_t *mask)
{
    uint8_t code[32];
    uint32_t slot, helper, target, setter, queue, pool;
    unsigned shift;
    uint32_t reader = s->decoder_paging_reader;
    uint32_t status = s->decoder_paging_status;
    uint32_t init = s->decoder_paging_initializer;
    uint32_t isr = s->decoder_paging_isr;
    uint32_t consumer = s->decoder_paging_consumer;
    uint32_t cache = s->decoder_paging_cache, layout = s->decoder_paging_layout;

    if (!s->decoder_paging_enabled || !msm5xxx_poc_radio_irq_gate(s) ||
        s->searcher_irq_callback_slot < s->ram_base + 48) {
        return false;
    }
    slot = s->searcher_irq_callback_slot - 28;
    if (msm5xxx_poc_guest_u32(slot) != (isr | 1) ||
        msm5xxx_poc_guest_u32(slot - 20) != s->rex_irq_status_address ||
        msm5xxx_poc_guest_u32(slot - 16) != s->rex_irq_enable_address) {
        return false;
    }
    *mask = msm5xxx_poc_guest_u32(slot - 12);
    if (*mask != s->decoder_init_mask || !*mask) {
        return false;
    }
    cpu_physical_memory_read(reader, code, 22);
    if (lduw_le_p(code) != 0xb500 ||
        memcmp(code + 4, "\x00\x21\x11\x83", 4) ||
        memcmp(code + 10, "\x0a\x88\x01\x1c", 4) ||
        lduw_le_p(code + 20) != 0xbd00 ||
        !msm5xxx_poc_thumb_literal(s, reader + 2, 2, 0x03000a40) ||
        !msm5xxx_poc_thumb_literal(s, reader + 8, 1, s->decoder_paging_count) ||
        !msm5xxx_poc_thumb_literal(s, reader + 14, 0, 0x03000a70) ||
        !msm5xxx_poc_decoder_bl(s, reader + 16, &helper) ||
        !msm5xxx_poc_decoder_bl(s, s->decoder_init_reader + 14, &target) || helper != target) {
        return false;
    }
    shift = msm5xxx_poc_private_paging_shape(s, isr) ? 2 : 0;
    cpu_physical_memory_read(status, code, 24);
    if (memcmp(code + 4, "\x09\x88\x11\x83", 4) ||
        memcmp(code + 10, "\x11\x8a\x41\x70\x09\x12\x01\x70\x11\x8a\x41\x80\xf7\x46", 14) ||
        !msm5xxx_poc_thumb_literal(s, status, 1, s->decoder_paging_count) ||
        !msm5xxx_poc_thumb_literal(s, status + 2, 2, 0x03000a40) ||
        !msm5xxx_poc_thumb_literal(s, status + 8, 2, 0x03000a60) ||
        !((msm5xxx_poc_decoder_bl(s, isr + 0xda - shift, &target) && target == status) ||
          (!shift && msm5xxx_poc_decoder_bl(s, isr + 0xd8, &target) &&
           target == status && msm5xxx_poc_guest_u32(isr + 0xd4) >> 16 == 0x1c38)) ||
        !msm5xxx_poc_decoder_bl(s, isr + 0x162 - shift, &target) || target != reader ||
        !msm5xxx_poc_decoder_bl(s, isr + 0x1e2 - shift, &target) || target != init) {
        return false;
    }
    cpu_physical_memory_read(init + 0x10, code, 16);
    if (lduw_le_p(code) != 0x88a1 ||
        memcmp(code + 4, "\x19\x40\x20\x23\x19\x43\xa1\x80\xa1\x88\x29\x81", 12) ||
        !msm5xxx_poc_thumb_literal(s, init + 0x0e, 3, 0xff9f) ||
        !msm5xxx_poc_thumb_literal(s, init + 0x12, 5, 0x03000a00) ||
        !msm5xxx_poc_thumb_literal(s, init + 0x2e, 3, 0xfff8) ||
        !msm5xxx_poc_decoder_bl(s, init + 4, &setter) ||
        s->primary_nor_size - setter < 20) {
        return false;
    }
    cpu_physical_memory_read(init + 0x2c, code, 12);
    if (lduw_le_p(code) != 0x88a1 ||
        memcmp(code + 4, "\x19\x40\xa1\x80\xa1\x88\x29\x81", 8) ||
        !msm5xxx_poc_thumb_literal(s, setter + 2, 1, s->decoder_paging_count)) {
        return false;
    }
    cpu_physical_memory_read(setter + 4, code, 16);
    if (memcmp(code, "\x00\x28\x03\xd0\x01\x28\x04\xd1\x06\x20\x00\xe0\x0c\x20\x08\x80", 16)) {
        return false;
    }
    cpu_physical_memory_read(consumer + 0x46, code, 12);
    if (memcmp(code, "\xa2\x88\x00\x21\x28\x1c\x00\x92\x63\x88\x32\x1c", 12) ||
        !msm5xxx_poc_decoder_bl(s, consumer + 0x54, &helper) ||
        !msm5xxx_poc_decoder_bl(s, consumer + 0x86, &target) || helper != target ||
        !msm5xxx_poc_decoder_bl(s, s->decoder_sync_consumer + 0x26, &target) || helper != target) {
        return false;
    }
    cpu_physical_memory_read(consumer + 0xe, code, 8);
    if (memcmp(code, "\xf5\x1f\x11\x3d\xec\x1d\x2f\x34", 8) ||
        !msm5xxx_poc_thumb_literal(s, consumer + 0xc, 6, cache + 0x22) ||
        !msm5xxx_poc_thumb_literal(s, consumer + 0x1a, 0, cache) ||
        !msm5xxx_poc_thumb_literal(s, consumer + 0x28, 1, cache) ||
        !msm5xxx_poc_thumb_literal(s, consumer + 0x30, 0, cache) ||
        !msm5xxx_poc_thumb_literal(s, consumer + 0x3e, 0, cache) ||
        !msm5xxx_poc_thumb_literal(s, consumer + 0x52, 7, cache) ||
        !msm5xxx_poc_thumb_literal(s, consumer + 0x96, 7, cache)) {
        return false;
    }
    cpu_physical_memory_read(consumer + 0x7a, code, 12);
    if (memcmp(code, "\x62\x88\x00\x23\x28\x1c\x00\x92\xa1\x88\x32\x1c", 12) ||
        !msm5xxx_poc_decoder_bl(s, consumer + 0xc6, &helper) ||
        !msm5xxx_poc_decoder_bl(s, s->decoder_init_isr + 0xc, &target) || helper != target) {
        return false;
    }
    cpu_physical_memory_read(isr + 0x1c0 - shift, code, 2);
    pool = ((isr + 0x1c4 - shift) & ~3U) + (lduw_le_p(code) & 255) * 4;
    if (pool > s->primary_nor_size - 4) {
        return false;
    }
    queue = msm5xxx_poc_guest_u32(pool);
    if (queue < s->ram_base || queue - s->ram_base > MACHINE(s)->ram_size ||
        MACHINE(s)->ram_size - (queue - s->ram_base) < 12 ||
        !msm5xxx_poc_thumb_literal(s, isr + 0x1c0 - shift, 0, queue) ||
        !msm5xxx_poc_thumb_literal(s, consumer + 0xc4, 0, queue)) {
        return false;
    }
    cpu_physical_memory_read(consumer + 0x18, code, 10);
    if (lduw_le_p(code) != 0x1df9 ||
        memcmp(code + 4, "\x01\x31\x18\x22\x28\x1c", 6)) {
        return false;
    }
    cpu_physical_memory_read(layout, code, 32);
    if (memcmp(code, "\xc0\x20\x00\xe0\x60\x20\x48\x87", 8) ||
        lduw_le_p(code + 10) != 0x2048 ||
        memcmp(code + 14, "\xa8\x80\x48\x8f\x48\x38\x68\x80\x4e\x8f\x70\x08\x00\x04\x00\x0c\x88\x87", 18) ||
        !msm5xxx_poc_thumb_literal(s, layout - 6, 1, cache) ||
        !msm5xxx_poc_thumb_literal(s, layout + 8, 5, cache + 0x40) ||
        !msm5xxx_poc_thumb_literal(s, layout + 12, 1, cache)) {
        return false;
    }
    return true;
}
/* split-source-end: c630a58b9a4da5c7 */
/* split-source: 64722f337af16a25 */


static bool msm5xxx_poc_traffic_shape(MSM5xxxPOCMachineState *s,
                                      uint32_t pc, const uint16_t *shape,
                                      unsigned count)
{
    uint8_t code[256];
    unsigned i;
    if (count > sizeof(code) / 2 || pc > s->primary_nor_size ||
        count * 2 > s->primary_nor_size - pc) {
        return false;
    }
    cpu_physical_memory_read(pc, code, count * 2);
    for (i = 0; i < count; i++) {
        if (shape[i] && lduw_le_p(code + 2 * i) != shape[i]) {
            return false;
        }
    }
    return true;
}
/* split-source-end: 64722f337af16a25 */
/* split-source: 8ba51251b3c24aaf */


static bool msm5xxx_poc_decoder_traffic_gate(MSM5xxxPOCMachineState *s,
                                            uint32_t *mask)
{
    static const uint16_t reader_shape[] = {
        0xb5f0,0x1c04,0x1c17,0x0000,0x00c9,0x1808,0x1fc5,0x3d09,0x2a00,0x0000,
        0xd001,0x2f01,0xd10c,0x7a28,0x0840,0x8330,0x7b28,0x0840,0x0402,0x0c12,
        0x1c21,0x0000,0x0000,0x0000,0x2f00,0xd001,0x2f02,0xd10d,0x7a68,0x0840,
        0x8330,0x7b68,0x0840,0x0402,0x0c12,0x1de1,0x311d,0x0000,0x0000,0x0000,
        0x2f00,0xd001,0x2f03,0xd10d,0x7aa8,0x0840,0x8330,0x7ba8,0x0840,0x0402,
        0x0c12,0x1de1,0x312f,0x0000,0x0000,0x0000,0x2f00,0xd001,0x2f04,0xd10b,
        0x7ae8,0x0840,0x8330,0x7be8,0x0840,0x0402,0x0c12,0x1de1,0x3139,0x0000,
        0x0000,0x0000,0xbdf0
    };
    static const uint16_t metrics_shape[] = {
        0xb5b0,0x0000,0x00c0,0x1880,0x1fc2,0x3a09,0x7a50,0x0000,0x0840,0x3802,
        0x8318,0x0000,0x8a07,0x710f,0x123f,0x700f,0x8a07,0x810f,0x7a97,0x087f,
        0x3f02,0x831f,0x8a07,0x714f,0x123f,0x704f,0x8a07,0x814f,0x7ad7,0x087f,
        0x3f02,0x831f,0x8a07,0x718f,0x123f,0x708f,0x8a07,0x818f,0x7ad7,0x7bd2,
        0x087f,0x0852,0x18ba,0x831a,0x8a02,0x71ca,0x1212,0x70ca,0x8a00,0x81c8,
        0x7948,0x0040,0x7148,0x7988,0x0080,0x7188,0x79c8,0x00c0,0x71c8,0xbdb0
    };
    static const uint16_t init_shape[] = {
        0xb5b0,0x1c07,0x0000,0x0000,0x0000,0x0000,0x0000,0x0000,0x88a1,0x0000,
        0x4019,0x2320,0x4319,0x80a1,0x88a1,0x8129,0x2800,0xd101,0x0000,0x0000,
        0x0000,0x0000,0x88a1,0x0000,0x4019,0x80a1,0x88a1,0x8129,0x2800,0xd101,
        0x0000,0x0000,0x0000,0x0000,0x2f03,0xdb0c,0x0000,0x0000,0x8a21,0x0000,
        0x4019,0x2302,0x4319,0x8221,0x8a21,0x8029,0x2800,0xd10c,0xe009,0x0000,
        0x0000,0x8a21,0x0000,0x4019,0x8221,0x8a21,0x8029,0x2800,0xd101,0x0000,
        0x0000,0x0000,0x0000,0x0000,0x2800,0xd107,0x1c38,0x0000,0x0000,0x2101,
        0x1c38,0x0000,0x0000,0xbdb0,0x2100,0x7201,0x0000,0x7307,0x1c01,0x1c10,
        0x0000,0x0000,0xbdb0
    };
    static const uint16_t callback_shape[] = {
        0xb5f0, 0xb086, 0, 0x8800, 0x0684, 0x0ea4, 0x2c03,
    };
    static const uint16_t copy_shape[] = {
        0xb590, 0x2300, 0xe004, 0x8804, 0x1c1f, 0x007f,
        0x53cc, 0x3301, 0x4293, 0xdbf8, 0xbd90,
    };
    uint32_t *r = s->decoder_traffic_route, slot, helper, target, source, dest, size;
    uint8_t mode, descriptor[8], original[8];
    unsigned i;
    if (!s->decoder_traffic_enabled || !s->decoder_paging_enabled || !s->search2_virtual ||
        !msm5xxx_poc_radio_irq_gate(s) || s->searcher_irq_callback_slot < s->ram_base + 48) {
        return false;
    }
    slot = s->searcher_irq_callback_slot - 28;
    if (msm5xxx_poc_guest_u32(slot) != (r[0] | 1)) {
        return false;
    }
    s->decoder_traffic_reject_reason = 1;
    *mask = msm5xxx_poc_guest_u32(slot - 12);
    if (*mask != s->decoder_init_mask || !*mask ||
        msm5xxx_poc_guest_u32(slot - 20) != s->rex_irq_status_address ||
        msm5xxx_poc_guest_u32(slot - 16) != s->rex_irq_enable_address) {
        return false;
    }
    s->decoder_traffic_reject_reason = 2;
    cpu_physical_memory_read(r[4] + 1, &mode, 1);
    source = msm5xxx_poc_guest_u32(r[7]);
    dest = msm5xxx_poc_guest_u32(r[7] + 4);
    size = msm5xxx_poc_guest_u32(r[7] + 8);
    if (mode != 1 || size < 48 || source > s->primary_nor_size ||
        size > s->primary_nor_size - source || r[5] < dest ||
        r[5] - dest > size - 48 || r[6] != source + (r[5] - dest) ||
        msm5xxx_poc_backing_read(memory_region_get_ram_ptr(&s->msm), 0xa08, 2) != 0x20) {
        return false;
    }
    cpu_physical_memory_read(r[5] + 8, descriptor, 8);
    cpu_physical_memory_read(r[6] + 8, original, 8);
    if (memcmp(descriptor, original, 8)) {
        return false;
    }
    s->decoder_traffic_reject_reason = 3;
    if (!msm5xxx_poc_traffic_shape(s, r[0], callback_shape, G_N_ELEMENTS(callback_shape)) ||
        !msm5xxx_poc_traffic_shape(s, r[1], reader_shape, G_N_ELEMENTS(reader_shape)) ||
        !msm5xxx_poc_traffic_shape(s, r[2], metrics_shape, G_N_ELEMENTS(metrics_shape)) ||
        !msm5xxx_poc_traffic_shape(s, r[3], init_shape, G_N_ELEMENTS(init_shape)) ||
        !msm5xxx_poc_thumb_literal(s, r[1] + 6, 0, r[5] + 8) ||
        !msm5xxx_poc_thumb_literal(s, r[1] + 0x12, 6, 0x03000a40) ||
        !msm5xxx_poc_thumb_literal(s, r[2] + 2, 2, r[5] + 8) ||
        !msm5xxx_poc_thumb_literal(s, r[2] + 0xe, 3, 0x03000a40) ||
        !msm5xxx_poc_thumb_literal(s, r[2] + 0x16, 0, 0x03000a60) ||
        !msm5xxx_poc_thumb_literal(s, r[3] + 0xe, 3, 0xffdf) ||
        !msm5xxx_poc_thumb_literal(s, r[3] + 0x12, 5, 0x03000a00) ||
        !msm5xxx_poc_thumb_literal(s, r[3] + 0x2e, 3, 0xfff8) ||
        !msm5xxx_poc_thumb_literal(s, r[3] + 0x40, 5, 0x03000a60) ||
        !msm5xxx_poc_thumb_literal(s, r[0] + 4, 0, 0x03000a60) ||
        !msm5xxx_poc_thumb_literal(s, r[0] + 0x18, 0, r[4]) ||
        !msm5xxx_poc_decoder_bl(s, r[0] + 0x1e, &target) || target != r[2] ||
        !msm5xxx_poc_decoder_bl(s, r[0] + 0x18c, &target) || target != r[1] ||
        !msm5xxx_poc_decoder_bl(s, s->decoder_init_reader + 14, &helper) ||
        !msm5xxx_poc_traffic_shape(s, helper, copy_shape, G_N_ELEMENTS(copy_shape))) {
        return false;
    }
    for (i = 0; i < 4; i++) {
        if (!msm5xxx_poc_thumb_literal(s, r[1] + 0x2a + i * 0x20, 0, 0x03000a70) ||
            !msm5xxx_poc_decoder_bl(s, r[1] + 0x2c + i * 0x20, &target) || target != helper) {
            return false;
        }
    }
    s->decoder_traffic_reject_reason = 0;
    return true;
}
/* split-source-end: 8ba51251b3c24aaf */
/* split-source: 51d4118a9fc61701 */


static unsigned msm5xxx_poc_decoder_paging_words(MSM5xxxPOCMachineState *s)
{
    uint8_t bytes[2];
    cpu_physical_memory_read(s->decoder_paging_count, bytes, 2);
    return lduw_le_p(bytes);
}
/* split-source-end: 51d4118a9fc61701 */
/* split-source: 5967aa304100fc01 */


void msm5xxx_poc_traffic_service_clear(MSM5xxxPOCMachineState *s)
{
    if (!s->traffic_service_enabled) {
        return;
    }
    s->traffic_service_request_valid = false;
    s->traffic_service_tx_seen = false;
    s->decoder_traffic_frame_enabled = false;
    s->decoder_traffic_response_seen = false;
    memset(s->decoder_traffic_frame, 0, sizeof(s->decoder_traffic_frame));
    memset(&s->decoder_traffic_response, 0, sizeof(s->decoder_traffic_response));
    memset(s->tx_traffic_bytes, 0, sizeof(s->tx_traffic_bytes));
    s->tx_traffic_open = false;
    s->tx_traffic_length = 0;
    s->traffic_service_option = 0xffff;
}
/* split-source-end: 5967aa304100fc01 */
/* split-source: d6c1ee8f43aeac5e */


bool msm5xxx_poc_traffic_service_addresses(MSM5xxxPOCMachineState *s)
{
    uint32_t *r = s->traffic_service_route;
    return r[0] <= s->primary_nor_size && s->primary_nor_size - r[0] >= 1648 &&
           r[1] <= s->primary_nor_size && s->primary_nor_size - r[1] >= 12 &&
           r[2] <= s->primary_nor_size && s->primary_nor_size - r[2] >= 92 &&
           r[3] >= s->ram_base && (uint64_t)(r[3] - s->ram_base) < MACHINE(s)->ram_size;
}
/* split-source-end: d6c1ee8f43aeac5e */
/* split-source: 21c437a01c4f0727 */


static bool msm5xxx_poc_traffic_service_layout(MSM5xxxPOCMachineState *s)
{
    static const uint8_t packer_prefix[] = {0xf7,0xb5,0x83,0xb0,0xd5,0x1d,0x29,0x35,0xe8,0x7b,0x14,0x1c,0x0f,0x1c,0x20,0x28,0x01,0xdd,0x01,0x20,0x7b,0xe0,0x68,0x46,0x39,0x1c,0x22,0x1c};
    static const uint8_t dispatch_prefix[] = {0x80,0xb5,0x17,0x78,0x0b,0x2f,0x27,0xd2,0x01,0xa3,0xdb,0x5d,0x5b,0x00,0x9f,0x44,0x23,0x05,0x08,0x0b,0x0e,0x11,0x14,0x17,0x1a,0x1d,0x20};
    uint32_t *r = s->traffic_service_route, revision, header_revision, target;
    uint8_t code[sizeof(packer_prefix)];
    if (!msm5xxx_poc_traffic_service_addresses(s) ||
        !msm5xxx_poc_class_literal(s, r[0] + 0x92, 6, &revision) || revision != r[3] ||
        !msm5xxx_poc_class_literal(s, r[1] + 4, 6, &header_revision) || header_revision != revision ||
        !msm5xxx_poc_decoder_bl(s, r[0] + 0x1c, &target) || target != r[1] ||
        !msm5xxx_poc_decoder_bl(s, r[2] + 0x2e, &target) || target != r[0]) {
        return false;
    }
    cpu_physical_memory_read(r[0], code, sizeof(code));
    if (memcmp(code, packer_prefix, sizeof(code))) {
        return false;
    }
    cpu_physical_memory_read(r[2], code, sizeof(dispatch_prefix));
    return !memcmp(code, dispatch_prefix, sizeof(dispatch_prefix));
}
/* split-source-end: 21c437a01c4f0727 */
/* split-source: bf85ad46b59e004f */


static void msm5xxx_poc_traffic_service_request(MSM5xxxPOCMachineState *s)
{
    MSM5xxxServiceRequest request;
    MSM5xxxTrafficResponse response;
    uint8_t frame[24], revision;
    uint32_t traffic_callback;
    if (!s->traffic_service_enabled) {
        return;
    }
    /* This consumer is entered only from the access-channel FIFO callback. */
    if (s->traffic_service_request_valid && s->traffic_service_tx_seen) {
        msm5xxx_poc_traffic_service_clear(s);
    }
    /* Generic loader ROM contents become available after board initialization. */
    if (!msm5xxx_poc_traffic_service_layout(s)) {
        s->traffic_service_reject_reason = 5;
        s->traffic_service_rejections++;
        return;
    }
    if (!msm5xxx_poc_class_literal(s, s->tx_init_route[0] + 0x5a, 1, &traffic_callback) ||
        !msm5xxx_poc_tx_traffic_callback(s, traffic_callback)) {
        s->traffic_service_reject_reason = 6;
        s->traffic_service_rejections++;
        return;
    }
    cpu_physical_memory_read(s->traffic_service_route[3], &revision, 1);
    s->traffic_service_revision = revision;
    if (!msm5xxx_access_last_service_request(&s->tx_access, revision, &request)) {
        s->traffic_service_reject_reason = 1;
    } else if (request.service_option != 3) {
        /* An unsupported replacement must not inherit the previous response. */
        msm5xxx_poc_traffic_service_clear(s);
        s->traffic_service_reject_reason = 2;
    } else if (s->traffic_service_request_valid) {
        if (s->tx_access.last.sequence == s->traffic_service_request_sequence &&
            request.service_option == s->traffic_service_option) {
            s->traffic_service_duplicates++;
            return;
        }
        s->traffic_service_reject_reason = 3;
    } else if (!msm5xxx_traffic_service_response(request.service_option, 0,
                    s->traffic_service_next_sequence, frame) ||
               !msm5xxx_traffic_response_init(&response, frame, sizeof(frame))) {
        s->traffic_service_reject_reason = 4;
    } else {
        memcpy(s->decoder_traffic_frame, frame, sizeof(frame));
        s->decoder_traffic_frame_enabled = true;
        s->decoder_traffic_response = response;
        s->traffic_service_request_valid = true;
        s->traffic_service_tx_seen = false;
        s->decoder_traffic_response_seen = false;
        s->traffic_service_request_sequence = s->tx_access.last.sequence;
        s->traffic_service_next_sequence = (s->traffic_service_next_sequence + 1) & 7;
        s->traffic_service_option = request.service_option;
        s->traffic_service_reject_reason = 0;
        s->traffic_service_requests++;
        return;
    }
    s->traffic_service_rejections++;
}
/* split-source-end: bf85ad46b59e004f */
/* split-source: 97d9a6f8d8f0e9ec */


static void msm5xxx_poc_access_response_reset(MSM5xxxPOCMachineState *s)
{
    msm5xxx_paging_stream_init(&s->access_paging);
    s->access_response_blocked = false;
    if (s->access_response_probe) {
        s->access_ack_resets++;
    }
}
/* split-source-end: 97d9a6f8d8f0e9ec */
/* split-source: 8866d6c03caadb2c */


bool msm5xxx_poc_access_response_layout(MSM5xxxPOCMachineState *s)
{
    static const uint8_t lengths[MSM5XXX_PAGING_MESSAGES] = {33, 19, 9, 9};
    unsigned i;

    if (s->legacy_cdma) {
        /* The legacy packet parser already validated Sync, types and CRCs. */
        return s->legacy_decoder_enabled && s->legacy_sync[2] < 6 &&
               !memcmp(s->legacy_paging_lengths, lengths, sizeof(lengths));
    }
    if (!s->decoder_sync_enabled || !s->decoder_paging_enabled ||
        s->decoder_sync_message_length != 26 || s->decoder_sync_message[1] != 1 ||
        s->decoder_sync_message[2] >= 6 ||
        memcmp(s->decoder_paging_lengths, lengths, sizeof(lengths))) {
        return false;
    }
    for (i = 0; i < MSM5XXX_PAGING_MESSAGES; i++) {
        if (s->decoder_paging_messages[i][1] != i + 1) {
            return false;
        }
    }
    return true;
}
/* split-source-end: 8866d6c03caadb2c */
/* split-source: 9efa5ba7e35fea6a */


static void msm5xxx_poc_access_response_queue(MSM5xxxPOCMachineState *s)
{
    uint8_t reply[MSM5XXX_ACCESS_ASSIGNMENT_BYTES];
    unsigned length = s->access_assignment_code ? MSM5XXX_ACCESS_ASSIGNMENT_BYTES :
                                                 MSM5XXX_ACCESS_ACK_BYTES;
    uint32_t reason = 0;

    if (!s->access_response_probe) {
        return;
    }
    if (s->access_response_blocked) {
        reason = 3;
    } else if (!(s->access_assignment_code ?
                 msm5xxx_access_assignment(&s->tx_access.last,
                    s->access_station_sequence, s->access_assignment_code, reply) :
                 msm5xxx_access_ack(&s->tx_access.last,
                    s->access_station_sequence, reply))) {
        reason = 1;
    } else if (!msm5xxx_paging_stream_queue_message(&s->access_paging, reply, length)) {
        reason = 2;
    } else {
        s->access_ack_queued++;
        s->access_station_sequence = (s->access_station_sequence + 1) & 7;
    }
    if (reason) {
        s->access_ack_rejections++;
        s->access_ack_reject_reason = reason;
    }
}
/* split-source-end: 9efa5ba7e35fea6a */
/* split-source: 8dec9f29dfd7bb93 */


static void msm5xxx_poc_tx_fifo_cancel(MSM5xxxPOCMachineState *s)
{
    if (s->tx_fifo_enabled && (s->tx_fifo_open || s->tx_access.window_length)) {
        msm5xxx_access_gap(&s->tx_access);
    }
    memset(s->tx_fifo_bytes, 0, sizeof(s->tx_fifo_bytes));
    s->tx_fifo_length = 0;
    s->tx_fifo_open = s->tx_fifo_rejected = false;
    memset(s->tx_traffic_bytes, 0, sizeof(s->tx_traffic_bytes));
    s->tx_traffic_length = 0;
    s->tx_traffic_open = false;
}
/* split-source-end: 8dec9f29dfd7bb93 */
/* split-source: 13e45507a0077cba */


static void msm5xxx_poc_tx_fifo_begin(MSM5xxxPOCMachineState *s)
{
    if (!s->tx_fifo_enabled) {
        return;
    }
    if (s->tx_traffic_open) {
        msm5xxx_poc_tx_fifo_cancel(s);
    }
    if (s->tx_fifo_open && !s->tx_fifo_rejected) {
        if (s->tx_fifo_length == sizeof(s->tx_fifo_bytes)) {
            /* The driver writes 12 bytes; only the first 88 bits form a piece. */
            if (msm5xxx_access_push(&s->tx_access, s->tx_fifo_bytes,
                                   MSM5XXX_ACCESS_PIECE_BYTES)) {
                msm5xxx_poc_traffic_service_request(s);
                msm5xxx_poc_access_response_queue(s);
            }
        } else {
            msm5xxx_access_gap(&s->tx_access);
        }
    }
    memset(s->tx_fifo_bytes, 0, sizeof(s->tx_fifo_bytes));
    s->tx_fifo_length = 0;
    s->tx_fifo_open = true;
    s->tx_fifo_rejected = false;
}
/* split-source-end: 13e45507a0077cba */
/* split-source: 16be6a9fefca1c75 */


/* shortcut: explicit one-shot timing; replace after encoder clock/readback calibration. */
void msm5xxx_poc_tx_init_cancel(MSM5xxxPOCMachineState *s)
{
    if (s->tx_init_timer) {
        timer_del(s->tx_init_timer);
    }
    if (s->tx_init_active) {
        s->tx_init_cancels++;
    }
    s->tx_init_active = s->tx_init_seen = s->tx_frame_running = false;
    s->tx_init_last_mode = UINT8_MAX;
    msm5xxx_poc_tx_fifo_cancel(s);
    if (s->tx_init_owned_pending) {
        s->rex_irq_pending[0] &= ~8U;
        s->tx_init_owned_pending = false;
        msm5xxx_poc_rex_irq_update(s);
    }
}
/* split-source-end: 16be6a9fefca1c75 */
/* split-source: 7fcd798334f9c3c6 */


/* Known encoder handoff; auxiliary firmware code still executes in the guest. */
static bool msm5xxx_poc_tx_traffic_callback(MSM5xxxPOCMachineState *s,
                                           uint32_t registered)
{
    static const uint8_t shape[] = {0xf0,0xb5,0x86,0xb0,0x00,0x24,0x04,0xa8,0x00,0x00,0x00,0x00,0x00,0x4d,0x28,0x1c,0x00,0x00,0x00,0x00,0x07,0x1c,0x68,0x46,0x01,0x22,0x00,0x21,0x00,0x00,0x00,0x00,0x00,0x4e,0x24,0xe0,0x6a,0x46,0x39,0x1d,0x02,0xa8,0x00,0x00,0x00,0x00,0x04,0xa8,0x02,0xa9,0x00,0x00,0x00,0x00,0x00,0x28,0x1b,0xdb,0x28,0x1c,0x00,0x00,0x00,0x00,0x07,0x1c,0x20,0x30,0x00,0x78,0x16,0x28,0x03,0xd1,0xf8,0x1d,0x09,0x30,0x00,0x00,0x00,0x00,0x38,0x1c,0x39,0x1c,0x00,0x00,0x00,0x00,0x30,0x1c,0x39,0x1c,0x00,0x00,0x00,0x00,0x28,0x1c,0x00,0x00,0x00,0x00,0x07,0x1c,0x00,0x2c,0x01,0xd1,0x00,0x2f,0xd8,0xd1,0x00,0x00,0x00,0x00,0x00,0x48,0x00,0x4f,0x01,0x88,0x01,0x31,0x01,0x80,0x00,0x49,0x08,0x78,0x00,0x28,0x1a,0xdd,0x01,0x38,0x08,0x70,0x38,0x1c,0x00,0x00,0x00,0x00,0x10,0x22,0x38,0x1c,0x39,0x1c,0x00,0x00,0x00,0x00,0x00,0x48,0x00,0x4c,0x00,0x21,0x02,0x78,0x20,0x1c,0x00,0x00,0x00,0x00,0x38,0x1c,0x39,0x1c,0x22,0x1c,0x00,0x00,0x00,0x00,0x04,0x22,0x38,0x1c,0x39,0x1c,0x00,0x00,0x00,0x00,0x01,0x21,0x38,0x1c,0x00,0x00,0x00,0x00,0x00,0x48,0x04,0x21,0x00,0x00,0x00,0x00,0x00,0x48,0x00,0x78,0x03,0x28,0x10,0xdb,0x00,0x48,0x01,0x78,0x00,0x29,0x0c,0xd0,0x41,0x88,0x00,0x29,0x09,0xd1,0x01,0x70,0x01,0x20,0x00,0x00,0x00,0x00,0x00,0x20,0x00,0x00,0x00,0x00,0x00,0x48,0x00,0x00,0x00,0x00,0x06,0xb0,0xf0,0xbd};
    static const unsigned calls[] = {0x8,0x10,0x1c,0x2a,0x32,0x3c,0x4e,0x56,0x5e,0x64,0x72,0x8e,0x98,0xa6,0xb0,0xba,0xc2,0xca,0xe8,0xee,0xf4};
    static const unsigned literals[] = {0xc,0x20,0x76,0x78,0x80,0x9c,0x9e,0xc6,0xce,0xd6,0xf2};
    static const unsigned registers[] = {5,6,0,7,1,0,4,0,0,0,0};
    uint32_t *r = s->tx_init_route, entry, registrar, target, setter, countdown;
    uint32_t values[G_N_ELEMENTS(literals)];
    uint8_t code[sizeof(shape)];
    unsigned i;

    if (!s->tx_frame_period_ns || !(registered & 1) ||
        !msm5xxx_poc_class_literal(s, r[0] + 0x5a, 1, &entry) ||
        entry != registered ||
        !msm5xxx_poc_decoder_bl(s, r[0] + 0x5e, &registrar) ||
        !msm5xxx_poc_decoder_bl(s, r[6], &target) || target != registrar) {
        return false;
    }
    cpu_physical_memory_read(r[0] + 0x5c, code, 2);
    if (lduw_le_p(code) != 0x2004 ||
        !msm5xxx_poc_class_literal(s, r[0] + 0x54, 1, &countdown)) {
        return false;
    }
    entry &= ~1u;
    if (entry > s->primary_nor_size ||
        sizeof(code) > s->primary_nor_size - entry) {
        return false;
    }
    cpu_physical_memory_read(entry, code, sizeof(code));
    for (i = 0; i < G_N_ELEMENTS(calls); i++) {
        if (!msm5xxx_poc_decoder_bl(s, entry + calls[i], &target)) {
            return false;
        }
        memset(code + calls[i], 0, 4);
    }
    for (i = 0; i < G_N_ELEMENTS(literals); i++) {
        if (!msm5xxx_poc_class_literal(s, entry + literals[i], registers[i], &values[i])) {
            return false;
        }
        code[literals[i]] = 0;
        if (i + 1 < G_N_ELEMENTS(literals) &&
            (values[i] < s->ram_base || MACHINE(s)->ram_size < 32 ||
             (uint64_t)(values[i] - s->ram_base) > MACHINE(s)->ram_size - 32)) {
            return false;
        }
    }
    return memcmp(code, shape, sizeof(code)) == 0 &&
        values[0] == r[2] + 0x154 && values[1] == values[0] + 12 &&
        values[2] == r[2] + 12 && values[3] == r[2] + 16 &&
        values[4] == countdown && values[5] == countdown + 63 &&
        values[6] == countdown + 0x1a0 && values[7] == r[3] &&
        values[8] == r[2] + 0x148 && values[9] == r[2] + 0xfe8 &&
        values[10] == 0xffff &&
        msm5xxx_poc_decoder_bl(s, r[4], &setter) &&
        msm5xxx_poc_decoder_bl(s, entry + 0xca, &target) && target == setter;
}
/* split-source-end: 7fcd798334f9c3c6 */
/* split-source: 5e4c4ca9d98812e2 */


static bool msm5xxx_poc_tx_context_ready(MSM5xxxPOCMachineState *s)
{
    uint32_t *r = s->tx_init_route, target, registrar, signal_setter, roll_mask, traffic_mask;
    uint8_t *msm = memory_region_get_ram_ptr(&s->msm);
    uint8_t code[8];

    if (s->tx_fifo_enabled && (s->decoder_register_model || s->legacy_cdma)) {
        if (s->legacy_cdma) {
            return s->tx_init_enabled && s->legacy_decoder_mode == 0x20 &&
                   s->legacy_rf_tuned && !s->virtual_service_off &&
                   msm5xxx_poc_legacy_gate(s);
        }
        return s->tx_init_enabled && s->decoder_init_active &&
               !s->virtual_service_off &&
               (msm5xxx_poc_backing_read(msm, 0xa08, 2) & 0x60) == 0x20 &&
               !(msm5xxx_poc_backing_read(msm, 0xe8, 2) & 0x20) &&
               !(msm5xxx_poc_backing_read(msm, 0x2a8, 2) & 0x80);
    }
    if (!s->tx_init_enabled || !s->decoder_sync_enabled ||
        !s->decoder_init_active ||
        (!s->decoder_paging_started &&
         !msm5xxx_poc_decoder_traffic_gate(s, &traffic_mask)) ||
        (msm5xxx_poc_backing_read(msm, 0xe8, 2) & 0x20) ||
        (s->tx_frame_period_ns &&
         (msm5xxx_poc_backing_read(msm, 0x2a8, 2) & 0x80)) ||
        !msm5xxx_poc_decoder_sync_gate(s, &roll_mask) || s->searcher_irq_callback_slot < 56 ||
        r[1] != s->searcher_irq_callback_slot - 56 ||
        msm5xxx_poc_guest_u32(r[1] - 20) != s->rex_irq_status_address ||
        msm5xxx_poc_guest_u32(r[1] - 16) != s->rex_irq_enable_address ||
        msm5xxx_poc_guest_u32(r[1] - 12) != 8) {
        return false;
    }
    cpu_physical_memory_read(r[0], code, 2);
    if (lduw_le_p(code) != 0xb5f0 ||
        !msm5xxx_poc_thumb_literal(s, r[0] + 2, 4, r[2] + 12) ||
        !msm5xxx_poc_thumb_literal(s, r[0] + 0x14, 6, r[2]) ||
        !msm5xxx_poc_decoder_bl(s, r[0] + 0x20, &target) || target != r[5] ||
        !msm5xxx_poc_decoder_bl(s, r[6], &target) ||
        !msm5xxx_poc_decoder_bl(s, s->searcher_irq_callback + 0x22, &registrar) ||
        target != registrar ||
        !msm5xxx_poc_thumb_literal(s, r[6] - 4, 1, r[0] | 1) ||
        !msm5xxx_poc_thumb_literal(s, r[4] - 2, 0, r[3])) {
        return false;
    }
    cpu_physical_memory_read(r[6] - 2, code, 2);
    if (lduw_le_p(code) != 0x2004) {
        return false;
    }
    cpu_physical_memory_read(r[4] - 8, code, 6);
    if (memcmp(code, "\x00\x25\x35\x70\x10\x21", 6) ||
        !msm5xxx_poc_decoder_bl(s, r[4], &target) ||
        !msm5xxx_poc_decoder_bl(s, s->combiner_roll_isr + 0x3c6, &signal_setter) ||
        target != signal_setter) {
        return false;
    }
    if (s->tx_frame_period_ns) {
        static const uint8_t writer_shape[] = {
            0xb0,0xb5,0x00,0x23,0x57,0x08,0x7c,0x00,0x06,0xe0,
            0xcf,0x5c,0x5d,0x1c,0x6b,0x1c,0x4d,0x5d,0x2d,0x02,
            0x2f,0x43,0x07,0x80,0x9c,0x42,0xf6,0xdc,0x52,0x08,
            0x01,0xd3,0xc9,0x5c,0x01,0x80,0xb0,0xbd,
        };
        uint32_t delta = r[4] - r[0] == 0x74 ? 2 : 0;
        uint32_t data, writer;
        uint8_t shape[sizeof(writer_shape)];

        if ((r[4] - r[0] != 0x74 && r[4] - r[0] != 0x76) ||
            r[2] < 0x98 ||
            !msm5xxx_poc_thumb_literal(s, r[0] + 0x7c - delta, 7, r[2] - 0x98) ||
            !msm5xxx_poc_decoder_bl(s, r[0] + 0x8c - delta, &target) || target != r[5] ||
            !msm5xxx_poc_decoder_bl(s, r[0] + 0xa2 - delta, &data) ||
            !msm5xxx_poc_thumb_literal(s, data + 0x108, 0, 0x03000298) ||
            !msm5xxx_poc_decoder_bl(s, data + 0x10a, &writer) ||
            writer > s->primary_nor_size ||
            s->primary_nor_size - writer < sizeof(writer_shape)) {
            return false;
        }
        cpu_physical_memory_read(r[0] + 0x98 - delta, shape, 10);
        if (memcmp(shape, "\x01\x22\x00\x21\x78\x73\xf8\x1d\x1e\x30", 10)) {
            return false;
        }
        cpu_physical_memory_read(writer, shape, sizeof(shape));
        if (memcmp(shape, writer_shape, sizeof(shape))) {
            return false;
        }
        if (s->tx_fifo_enabled) {
            cpu_physical_memory_read(data + 6, code, 2);
            if (writer != s->tx_fifo_writer || lduw_le_p(code) != 0x7b30 ||
                !msm5xxx_poc_thumb_literal(s, data + 2, 6, s->tx_fifo_mode_base)) {
                return false;
            }
        }
    }
    if (msm5xxx_poc_guest_u32(r[1]) != (r[0] | 1) &&
        !msm5xxx_poc_tx_traffic_callback(s, msm5xxx_poc_guest_u32(r[1]))) {
        return false;
    }
    return true;
}
/* split-source-end: 5e4c4ca9d98812e2 */
/* split-source: e6c6e84a77324644 */


static bool msm5xxx_poc_tx_init_ready(MSM5xxxPOCMachineState *s)
{
    return msm5xxx_poc_tx_context_ready(s) &&
        (msm5xxx_poc_backing_read(s->rex_irq_backing,
            s->rex_irq_enable_address - s->rex_irq_status_address, 2) & 8);
}
/* split-source-end: e6c6e84a77324644 */
/* split-source: 56991fc3a0faf9e3 */


/* Unknown mode retains the original init-only behavior. */
static uint8_t msm5xxx_poc_tx_init_mode(MSM5xxxPOCMachineState *s)
{
    uint32_t callback = s->tx_init_route[0], armed = s->tx_init_route[2];
    uint64_t ram_size = MACHINE(s)->ram_size;
    uint8_t code[10], tuple[2];

    if (!s->tx_frame_period_ns || callback > UINT32_MAX - 0x2e ||
        callback > s->primary_nor_size ||
        s->primary_nor_size - callback < 0x2e || ram_size < 2 ||
        armed < s->ram_base || armed - s->ram_base > ram_size - 2) {
        return UINT8_MAX;
    }
    cpu_physical_memory_read(callback + 0x24, code, sizeof(code));
    if (memcmp(code, "\x70\x78\x00\x28\x0a\xd0\x01\x28\x1a\xd1", sizeof(code))) {
        return UINT8_MAX;
    }
    cpu_physical_memory_read(armed, tuple, sizeof(tuple));
    return tuple[1] <= 1 ? tuple[1] : UINT8_MAX;
}
/* split-source-end: 56991fc3a0faf9e3 */
/* split-source: 7490feb7b718e72c */


static uint64_t msm5xxx_poc_tx_fifo_read(void *opaque, hwaddr offset,
                                        unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t *msm = memory_region_get_ram_ptr(&s->msm);

    return msm5xxx_poc_backing_read(msm, (s->legacy_cdma ? 0x484 : 0x298) + offset, size);
}
/* split-source-end: 7490feb7b718e72c */
/* split-source: f57785563a6dd4ea */


static void msm5xxx_poc_tx_fifo_write(void *opaque, hwaddr offset,
                                     uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t *msm = memory_region_get_ram_ptr(&s->msm);
    uint32_t reason = 0;
    /* Mode 1 transmits 24, 12, 6 or 3 bytes, with an odd tail padded.
     * Both encoders program (3 - rate) in bits 3:2 before the burst. */
    unsigned mode = s->legacy_cdma ? msm[0x47c] & 0x6c : msm[0x29c] & 0x7c;
    unsigned expected = (mode & 0x70) == 0x20 ?
                        sizeof(s->tx_traffic_bytes) >> (3 - ((mode >> 2) & 3)) : 0;
    bool enabled;

    if (s->legacy_cdma) {
        enabled = !(msm[0x4ec] & 0xc) && (msm[0x4b0] & 3) == 1 &&
                  (msm[0x740] & 2) && msm[0x480] == 6 && msm[0x408] == 3 &&
                  (msm[0x4f8] & 0x40);
    } else {
        /* The GPIO bank can be overlaid by the serial EEPROM. Its output
         * latch is then separate from the MSM RAM backing. */
        uint8_t gpio;
        cpu_physical_memory_read(0x0300067c, &gpio, 1);
        enabled = (msm[0x2c0] & 0xc) == 4 && (msm[0x2ac] & 3) == 1 &&
                  (gpio & 0x10);
    }
    msm5xxx_poc_backing_write(msm, (s->legacy_cdma ? 0x484 : 0x298) + offset,
                              value, size);
    /* Half rate carries access pieces until the forward traffic channel
     * starts. Latch the programmed rate for this encoder interrupt. */
    if (s->tx_fifo_open && !s->tx_fifo_rejected && !s->tx_fifo_length &&
        expected && s->decoder_traffic_enabled && !s->decoder_paging_started) {
        msm5xxx_poc_tx_fifo_cancel(s);
        s->tx_traffic_expected = expected;
        s->tx_traffic_open = true;
    }
    if (s->tx_traffic_open) {
        if (offset || size != 2 || expected != s->tx_traffic_expected || !enabled ||
            !s->tx_frame_running || !msm5xxx_poc_tx_context_ready(s)) {
            s->decoder_traffic_ack_rejections++;
            msm5xxx_poc_tx_fifo_cancel(s);
            return;
        }
        if (!s->tx_traffic_length) {
            s->tx_power_level = msm[0x1e4];
        }
        s->tx_traffic_bytes[s->tx_traffic_length++] = value;
        if (s->tx_traffic_length < expected) {
            s->tx_traffic_bytes[s->tx_traffic_length++] = value >> 8;
        }
        if (s->tx_traffic_length < expected) {
            return;
        }
        if (expected == sizeof(s->tx_traffic_bytes)) {
            if (s->traffic_service_enabled) {
                s->traffic_service_tx_seen = true;
            }
            if (s->decoder_traffic_response.pending) {
                if (msm5xxx_traffic_response_ack(&s->decoder_traffic_response,
                        s->tx_traffic_bytes, sizeof(s->tx_traffic_bytes))) {
                    s->decoder_traffic_acks++;
                } else {
                    s->decoder_traffic_ack_rejections++;
                }
            }
        }
        msm5xxx_poc_tx_fifo_cancel(s);
        return;
    }
    if (!s->tx_fifo_enabled || !s->tx_frame_running || !s->tx_fifo_open ||
        s->tx_fifo_rejected) {
        return;
    }
    /* The encoder interrupt can be masked during a FIFO burst. */
    if (offset || size != 2) {
        reason = 1;
    } else if (mode != 0x28) {
        reason = 2;
    } else if (!enabled || !msm5xxx_poc_tx_context_ready(s)) {
        reason = 3;
    } else if (s->tx_fifo_length > sizeof(s->tx_fifo_bytes) - 2) {
        reason = 6;
    }
    if (reason) {
        s->tx_fifo_rejections++;
        s->tx_fifo_reject_reason = reason;
        msm5xxx_access_gap(&s->tx_access);
        memset(s->tx_fifo_bytes, 0, sizeof(s->tx_fifo_bytes));
        s->tx_fifo_length = 0;
        s->tx_fifo_rejected = true;
        return;
    }
    /* The driver clears E0 bit 2 to program the level byte, then restores
     * E0. Sample the programmed level once, even if it changes mid-frame.
     * shortcut: keep raw power until a calibrated RF transfer is available. */
    if (!s->tx_fifo_length) {
        s->tx_power_level = msm[0x1e4];
    }
    s->tx_fifo_bytes[s->tx_fifo_length++] = value;
    s->tx_fifo_bytes[s->tx_fifo_length++] = value >> 8;
}
/* split-source-end: f57785563a6dd4ea */
/* split-source: c038def0d429cc2a */


const MemoryRegionOps msm5xxx_poc_tx_fifo_ops = {
    .read = msm5xxx_poc_tx_fifo_read,
    .write = msm5xxx_poc_tx_fifo_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
    .impl.min_access_size = 1,
    .impl.max_access_size = 4,
};
/* split-source-end: c038def0d429cc2a */
/* split-source: 90869821e04827d0 */


static bool msm5xxx_poc_tx_frame_schedule(MSM5xxxPOCMachineState *s,
                                         int64_t base, int64_t now)
{
    uint64_t steps;

    if (base < 0 || now < base || !s->tx_frame_period_ns) {
        return false;
    }
    steps = (uint64_t)(now - base) / s->tx_frame_period_ns + 1;
    if (steps > (uint64_t)(INT64_MAX - base) / s->tx_frame_period_ns) {
        return false;
    }
    s->tx_frame_overruns += steps - 1;
    s->tx_init_deadline = base + (int64_t)(steps * s->tx_frame_period_ns);
    s->tx_init_active = true;
    timer_mod(s->tx_init_timer, s->tx_init_deadline);
    return true;
}
/* split-source-end: 90869821e04827d0 */
/* split-source: f8017f66b378f687 */


void msm5xxx_poc_tx_init_fire(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t armed;

    if (!s->tx_init_active || qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) < s->tx_init_deadline) {
        return;
    }
    if (!msm5xxx_poc_tx_init_ready(s)) {
        msm5xxx_poc_tx_init_cancel(s);
        return;
    }
    if (s->tx_fifo_enabled && (s->decoder_register_model || s->legacy_cdma)) {
        armed = !s->tx_frame_running;
    } else {
        cpu_physical_memory_read(s->tx_init_route[2], &armed, 1);
    }
    if (s->tx_frame_running) {
        if (armed != 0) {
            msm5xxx_poc_tx_init_cancel(s);
            return;
        }
        if (s->rex_irq_pending[0] & 8) {
            s->tx_frame_overruns++;
            msm5xxx_poc_tx_fifo_cancel(s);
        } else {
            if ((uint64_t)(qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) - s->tx_init_deadline) >=
                s->tx_frame_period_ns) {
                msm5xxx_poc_tx_fifo_cancel(s);
            }
            msm5xxx_poc_tx_fifo_begin(s);
            s->tx_init_owned_pending = true;
            s->tx_frame_fires++;
            s->rex_irq_pending[0] |= 8;
            msm5xxx_poc_rex_irq_update(s);
        }
        if (!msm5xxx_poc_tx_frame_schedule(s, s->tx_init_deadline,
                                          qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL))) {
            msm5xxx_poc_tx_init_cancel(s);
        }
        return;
    }
    if (s->tx_init_last_mode != UINT8_MAX &&
        s->tx_init_last_mode != msm5xxx_poc_tx_init_mode(s)) {
        msm5xxx_poc_tx_init_cancel(s);
        return;
    }
    if (armed != 1 || (s->rex_irq_pending[0] & 8)) {
        msm5xxx_poc_tx_init_cancel(s);
        return;
    }
    s->tx_init_active = false;
    s->tx_init_owned_pending = true;
    s->tx_init_fires++;
    s->rex_irq_pending[0] |= 8;
    msm5xxx_poc_rex_irq_update(s);
}
/* split-source-end: f8017f66b378f687 */
/* split-source: 72b9eaae92e077db */


static void msm5xxx_poc_tx_init_poll(MSM5xxxPOCMachineState *s)
{
    uint8_t armed;
    uint32_t traffic_mask;
    int64_t now;

    if (!s->tx_init_enabled) {
        return;
    }
    if (s->tx_init_owned_pending && !(s->rex_irq_pending[0] & 8)) {
        s->tx_init_owned_pending = false;
    }
    if (!msm5xxx_poc_tx_init_ready(s)) {
        msm5xxx_poc_tx_init_cancel(s);
        return;
    }
    if (s->tx_fifo_enabled && (s->decoder_register_model || s->legacy_cdma)) {
        if (s->tx_init_active || s->tx_init_owned_pending) {
            return;
        }
        armed = !s->tx_init_seen;
    } else {
        cpu_physical_memory_read(s->tx_init_route[2], &armed, 1);
    }
    if (s->tx_frame_period_ns && armed == 0 && s->tx_init_fires) {
        s->tx_init_seen = false;
        if (!s->tx_frame_running) {
            /* shortcut: explicit synthetic cadence; calibrate device phase before default activation. */
            s->tx_frame_running = true;
            now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
            if (!msm5xxx_poc_tx_frame_schedule(s, now, now)) {
                msm5xxx_poc_tx_init_cancel(s);
            }
        }
        return;
    }
    if (s->tx_frame_running) {
        msm5xxx_poc_tx_init_cancel(s);
    }
    if (armed != 1) {
        msm5xxx_poc_tx_init_cancel(s);
        return;
    }
    if (s->tx_init_seen && !s->tx_init_active && !s->tx_frame_running &&
        s->tx_init_last_mode == 1 && msm5xxx_poc_tx_init_mode(s) == 0 &&
        !s->tx_init_owned_pending && !(s->rex_irq_pending[0] & 8) &&
        msm5xxx_poc_decoder_traffic_gate(s, &traffic_mask)) {
        s->tx_init_seen = false;
    }
    if (s->tx_init_seen || (s->rex_irq_pending[0] & 8)) {
        return;
    }
    now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    if (now < 0 || s->tx_init_delay_ns > (uint64_t)(INT64_MAX - now)) {
        return;
    }
    s->tx_init_seen = s->tx_init_active = true;
    s->tx_init_last_mode = s->tx_fifo_enabled &&
                           (s->decoder_register_model || s->legacy_cdma) ?
                           UINT8_MAX : msm5xxx_poc_tx_init_mode(s);
    s->tx_init_deadline = now + (int64_t)s->tx_init_delay_ns;
    timer_mod(s->tx_init_timer, s->tx_init_deadline);
}
/* split-source-end: 72b9eaae92e077db */
/* split-source: 2802e195c07bd798 */


static bool msm5xxx_poc_paging_frame(MSM5xxxPOCMachineState *s, unsigned rate)
{
    if (s->access_response_probe && !s->access_response_blocked) {
        uint64_t encoded = s->access_paging.replies_encoded;

        if (msm5xxx_paging_stream_frame(&s->access_paging,
                s->decoder_paging_messages, s->decoder_paging_lengths,
                rate, s->decoder_sync_words)) {
            s->access_ack_encoded += s->access_paging.replies_encoded - encoded;
            return true;
        }
        /* An unclassified rate change retains the original paging source. */
        s->access_response_blocked = true;
        s->access_ack_rejections++;
        s->access_ack_reject_reason = 3;
    }
    return msm5xxx_paging_decoder_frame(s->decoder_paging_messages,
        s->decoder_paging_lengths, rate, s->decoder_paging_frames,
        s->decoder_sync_words);
}
/* split-source-end: 2802e195c07bd798 */
/* split-source: 7778b20450610d64 */


static void msm5xxx_poc_decoder_register_service(MSM5xxxPOCMachineState *s,
                                                 bool available)
{
    uint8_t *msm;

    if (!available || !s->decoder_register_model || !s->decoder_sync_enabled) {
        return;
    }
    msm = memory_region_get_ram_ptr(&s->msm);
    msm5xxx_poc_tx_init_cancel(s);
    msm5xxx_poc_traffic_service_clear(s);
    s->decoder_traffic_count = 0;
    msm5xxx_poc_backing_write(msm, 0xa08, 0x40, 2);
    s->decoder_init_active = true;
    s->decoder_init_done = false;
    s->decoder_init_mask = 0x10;
    s->decoder_sync_have_frame = false;
    s->decoder_sync_cursor = 8;
    s->decoder_sync_epoch = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    s->decoder_sync_roll = s->decoder_sync_frames = 0;
    s->decoder_radio_tick = 0;
    s->decoder_paging_started = false;
    s->decoder_paging_frames = 0;
    s->decoder_register_word_count = 0;
    s->decoder_register_command_cursor = 0;
    msm5xxx_poc_access_response_reset(s);
    s->rex_irq_pending[0] &= ~UINT32_C(0x110);
    timer_mod(s->decoder_init_timer, s->decoder_sync_epoch +
              (s->decoder_paging_enabled ? msm5xxx_radio_deadline(1) :
               msm5xxx_combiner_deadline(1)));
    msm5xxx_poc_rex_irq_update(s);
}
/* split-source-end: 7778b20450610d64 */
/* split-source: 56f78b13fb89d0e3 */



static void msm5xxx_poc_traffic_tick(MSM5xxxPOCMachineState *s,
                                      uint32_t decoder_mask)
{
    if (s->decoder_traffic_response_enabled && !s->decoder_traffic_response_seen) {
        if (s->decoder_traffic_frame_enabled && !s->traffic_service_enabled) {
            msm5xxx_traffic_response_init(&s->decoder_traffic_response,
                s->decoder_traffic_frame, sizeof(s->decoder_traffic_frame));
        }
        s->decoder_traffic_response_seen = true;
    }
    if (s->decoder_paging_started) {
        s->decoder_paging_started = false;
        msm5xxx_poc_access_response_reset(s);
    }
    if (!(s->decoder_radio_tick % 3)) {
        uint8_t descriptor[8];
        bool decoded = false;
        cpu_physical_memory_read(s->decoder_traffic_route[5] + 8, descriptor, 8);
        if (s->decoder_traffic_response_enabled &&
            !s->decoder_traffic_response.pending) {
            decoded = msm5xxx_traffic_no_message_frame(descriptor,
                s->decoder_traffic_words, &s->decoder_traffic_count);
            if (!decoded) {
                s->decoder_traffic_frame_rejections++;
            } else {
                s->decoder_traffic_crc_passes++;
            }
        } else if (s->decoder_traffic_frame_enabled) {
            decoded = msm5xxx_traffic_decoded_frame(
                descriptor, s->decoder_traffic_frame,
                sizeof(s->decoder_traffic_frame), s->decoder_traffic_words,
                &s->decoder_traffic_count);
            if (!decoded) {
                s->decoder_traffic_frame_rejections++;
            } else if (s->decoder_traffic_words[12] & 0x0100) {
                s->decoder_traffic_crc_passes++;
                if (s->decoder_traffic_response_enabled) {
                    s->decoder_traffic_response.delivered = true;
                    s->decoder_traffic_response_frames++;
                }
            } else {
                s->decoder_traffic_crc_failures++;
            }
        }
        if (!decoded && !msm5xxx_traffic_erasure_frame(
                descriptor, s->decoder_traffic_words,
                &s->decoder_traffic_count)) {
            s->decoder_traffic_count = 0;
            s->decoder_sync_have_frame = false;
            s->rex_irq_pending[0] &= ~decoder_mask;
            s->decoder_traffic_reject_reason = 4;
        } else {
            if (s->rex_irq_pending[0] & decoder_mask) {
                s->decoder_sync_overruns++;
            }
            s->decoder_traffic_frames++;
            s->decoder_sync_have_frame = true;
            s->decoder_init_fires++;
            s->rex_irq_pending[0] |= decoder_mask;
        }
    }
}
/* split-source-end: 56f78b13fb89d0e3 */
/* split-source: 4404d348435ba65b */


static void msm5xxx_poc_decoder_register_tick(MSM5xxxPOCMachineState *s)
{
    uint8_t *msm = memory_region_get_ram_ptr(&s->msm);
    uint16_t mode = msm5xxx_poc_backing_read(msm, 0xa08, 2);
    uint64_t deadline;

    if (!s->decoder_init_active || (mode != 0x40 && mode != 0x20)) {
        return;
    }
    msm5xxx_poc_tx_init_poll(s);
    if (mode == 0x40) {
        s->decoder_radio_tick++;
        if (!s->decoder_paging_enabled || !(s->decoder_radio_tick % 4)) {
            s->decoder_sync_roll++;
            s->rex_irq_pending[0] |= 0x100;
        }
        if (s->decoder_paging_enabled ?
            !(s->decoder_radio_tick % 12) :
            !(s->decoder_sync_roll % 3)) {
            if (s->decoder_paging_enabled && !s->decoder_paging_started &&
                !s->decoder_init_done) {
                s->decoder_sync_have_frame = false;
                s->decoder_paging_bootstraps++;
                s->decoder_init_done = true;
            } else if (s->decoder_init_done) {
                if (!msm5xxx_sync_decoder_frame(s->decoder_sync_message,
                        s->decoder_sync_message_length, s->decoder_sync_frames,
                        s->decoder_sync_words)) {
                    s->decoder_init_active = s->decoder_sync_have_frame = false;
                    s->decoder_init_rejections++;
                    s->decoder_init_reject_reason = 5;
                    msm5xxx_poc_rex_irq_update(s);
                    return;
                }
                s->decoder_sync_frames++;
                s->decoder_sync_have_frame = true;
                s->decoder_sync_overruns += !!(s->rex_irq_pending[0] & 0x10);
            }
            if (!s->decoder_paging_enabled || s->decoder_paging_started) {
                s->decoder_init_done = true;
            }
            s->decoder_init_fires++;
            s->rex_irq_pending[0] |= 0x10;
        }
        deadline = s->decoder_paging_enabled ?
                   msm5xxx_radio_deadline(s->decoder_radio_tick + 1) :
                   msm5xxx_combiner_deadline(s->decoder_sync_roll + 1);
    } else {
        uint32_t mask;

        s->decoder_radio_tick++;
        if (!(s->decoder_radio_tick % 4)) {
            s->decoder_sync_roll++;
            s->rex_irq_pending[0] |= 0x100;
        }
        if (msm5xxx_poc_decoder_traffic_gate(s, &mask)) {
            msm5xxx_poc_traffic_tick(s, mask);
        } else if (!(s->decoder_radio_tick % 3) &&
            s->decoder_paging_started &&
            msm5xxx_poc_backing_read(msm, 0xa38, 2) == 0 &&
            msm5xxx_poc_backing_read(msm, 0xa40, 2) == 96 &&
            msm5xxx_poc_backing_read(msm, 0xa44, 2) == 0 &&
            (s->decoder_register_word_count == 6 ||
             s->decoder_register_word_count == 12)) {
            if (!msm5xxx_poc_paging_frame(s,
                    s->decoder_register_word_count == 6)) {
                s->decoder_init_active = s->decoder_sync_have_frame = false;
                s->decoder_init_rejections++;
                s->decoder_init_reject_reason = 8;
                msm5xxx_poc_rex_irq_update(s);
                return;
            }
            s->decoder_paging_frames++;
            s->decoder_sync_have_frame = true;
            s->decoder_init_fires++;
            s->rex_irq_pending[0] |= 0x10;
        }
        deadline = msm5xxx_radio_deadline(s->decoder_radio_tick + 1);
    }
    msm5xxx_poc_rex_irq_update(s);
    if (deadline > INT64_MAX - s->decoder_sync_epoch) {
        s->decoder_init_active = false;
        s->decoder_init_rejections++;
        s->decoder_init_reject_reason = 7;
        return;
    }
    timer_mod(s->decoder_init_timer, s->decoder_sync_epoch + deadline);
}
/* split-source-end: 4404d348435ba65b */
/* split-source: 6a4fba5f5b006d29 */



static void msm5xxx_poc_decoder_sync_tick(MSM5xxxPOCMachineState *s)
{
    uint8_t *msm = memory_region_get_ram_ptr(&s->msm);
    uint32_t roll_mask, decoder_mask, sync_mask;
    uint64_t deadline;

    if (s->decoder_register_model) {
        msm5xxx_poc_decoder_register_tick(s);
        return;
    }
    if (!s->decoder_init_active) {
        msm5xxx_poc_traffic_service_clear(s);
        if (s->access_paging.initialized || s->access_paging.reply_pending ||
            s->access_paging.reply_active || s->access_response_blocked) {
            msm5xxx_poc_access_response_reset(s);
        }
        msm5xxx_poc_tx_init_cancel(s);
        return;
    }
    if ((msm5xxx_poc_backing_read(msm, 0xe8, 2) & 0x20) ||
        !msm5xxx_poc_decoder_sync_gate(s, &roll_mask)) {
        s->decoder_init_active = s->decoder_sync_have_frame = false;
        s->decoder_init_rejections++;
        s->decoder_init_reject_reason = 4;
        msm5xxx_poc_traffic_service_clear(s);
        msm5xxx_poc_access_response_reset(s);
        msm5xxx_poc_tx_init_cancel(s);
        return;
    }
    msm5xxx_poc_tx_init_poll(s);
    s->decoder_radio_tick++;
    if (!s->decoder_paging_enabled || !(s->decoder_radio_tick % 4)) {
        s->decoder_sync_roll++;
        s->rex_irq_pending[0] |= roll_mask;
    }
    bool sync_boundary = s->decoder_paging_enabled ?
                         !(s->decoder_radio_tick % 12) : !(s->decoder_sync_roll % 3);
    bool paging_callback = msm5xxx_poc_decoder_paging_gate(s, &decoder_mask);
    bool traffic_callback = msm5xxx_poc_decoder_traffic_gate(s, &decoder_mask);
    bool sync_callback = msm5xxx_poc_decoder_init_gate(s, &sync_mask) &&
                         sync_mask == s->decoder_init_mask;
    if (!paging_callback && !sync_callback && !traffic_callback) {
        s->rex_irq_pending[0] &= ~s->decoder_init_mask;
        s->decoder_sync_have_frame = false;
        s->decoder_paging_started = false;
        s->decoder_traffic_count = 0;
        if (s->access_paging.initialized || s->access_paging.reply_pending ||
            s->access_paging.reply_active || s->access_response_blocked) {
            msm5xxx_poc_access_response_reset(s);
        }
    }
    unsigned paging_words = paging_callback ? msm5xxx_poc_decoder_paging_words(s) : 0;
    if (!traffic_callback) {
        if (paging_callback && (s->decoder_traffic_response_seen || s->traffic_service_tx_seen)) {
            msm5xxx_poc_traffic_service_clear(s);
        }
        s->decoder_traffic_response_seen = false;
    }
    if (traffic_callback) {
        msm5xxx_poc_traffic_tick(s, decoder_mask);
    } else if (paging_callback && !s->decoder_paging_started && sync_boundary &&
        msm5xxx_poc_backing_read(msm, 0xa08, 2) == 0x40) {
        /* The first ISR must program its own rate/count; there is no valid frame yet. */
        s->decoder_sync_have_frame = false;
        s->decoder_paging_bootstraps++;
        s->decoder_init_fires++;
        s->rex_irq_pending[0] |= decoder_mask;
    } else if (paging_callback && s->decoder_paging_started &&
               !(s->decoder_radio_tick % 3) &&
               msm5xxx_poc_backing_read(msm, 0xa08, 2) == 0x20 &&
               msm5xxx_poc_backing_read(msm, 0xa38, 2) == 0 &&
               msm5xxx_poc_backing_read(msm, 0xa40, 2) == 96 &&
               msm5xxx_poc_backing_read(msm, 0xa44, 2) == 0 &&
               (paging_words == 12 || paging_words == 6)) {
        if (!msm5xxx_poc_paging_frame(s, paging_words == 6)) {
            s->decoder_init_active = s->decoder_sync_have_frame = false;
            s->decoder_init_rejections++;
            s->decoder_init_reject_reason = 8;
            msm5xxx_poc_tx_init_cancel(s);
            return;
        }
        if (s->rex_irq_pending[0] & decoder_mask) {
            s->decoder_sync_overruns++;
        }
        s->decoder_paging_frames++;
        s->decoder_sync_have_frame = true;
        s->decoder_init_fires++;
        s->rex_irq_pending[0] |= decoder_mask;
    } else if (sync_boundary &&
        msm5xxx_poc_backing_read(msm, 0xa08, 2) == 0x40 &&
        sync_callback) {
        if (s->decoder_init_done) {
            if (s->rex_irq_pending[0] & s->decoder_init_mask) {
                s->decoder_sync_overruns++;
            }
            if (!msm5xxx_sync_decoder_frame(s->decoder_sync_message,
                                    s->decoder_sync_message_length,
                                    s->decoder_sync_frames, s->decoder_sync_words)) {
                s->decoder_init_active = s->decoder_sync_have_frame = false;
                s->decoder_init_rejections++;
                s->decoder_init_reject_reason = 5;
                msm5xxx_poc_rex_irq_update(s);
                msm5xxx_poc_tx_init_cancel(s);
                return;
            }
            s->decoder_sync_frames++;
            s->decoder_sync_have_frame = true;
        }
        s->decoder_init_done = true;
        s->decoder_init_fires++;
        s->rex_irq_pending[0] |= s->decoder_init_mask;
    }
    msm5xxx_poc_rex_irq_update(s);
    deadline = s->decoder_paging_enabled ? msm5xxx_radio_deadline(s->decoder_radio_tick + 1) :
               msm5xxx_combiner_deadline(s->decoder_sync_roll + 1);
    if (deadline > INT64_MAX - s->decoder_sync_epoch) {
        s->decoder_init_active = false;
        s->decoder_init_rejections++;
        s->decoder_init_reject_reason = 7;
        msm5xxx_poc_tx_init_cancel(s);
        return;
    }
    timer_mod(s->decoder_init_timer, s->decoder_sync_epoch + deadline);
}
/* split-source-end: 6a4fba5f5b006d29 */
/* split-source: ee60663e046bfc14 */


static unsigned msm5xxx_poc_decoder_output_words(MSM5xxxPOCMachineState *s)
{
    uint32_t mask;
    uint16_t mode = msm5xxx_poc_backing_read(memory_region_get_ram_ptr(&s->msm), 0xa08, 2);

    if (mode == 0x40 && msm5xxx_poc_decoder_init_gate(s, &mask) && mask == s->decoder_init_mask) {
        return 8;
    }
    if (mode == 0x20 && s->decoder_paging_started && msm5xxx_poc_decoder_paging_gate(s, &mask)) {
        unsigned words = msm5xxx_poc_decoder_paging_words(s);
        return words == 6 || words == 12 ? words + 2 : 0;
    }
    if (mode == 0x20 && msm5xxx_poc_decoder_traffic_gate(s, &mask)) {
        return s->decoder_traffic_count;
    }
    return 0;
}
/* split-source-end: ee60663e046bfc14 */
/* split-source: 628adcb0f69ce11a */


static uint64_t msm5xxx_poc_decoder_output_read(void *opaque, hwaddr offset,
                                              unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint32_t mask;
    unsigned words = msm5xxx_poc_decoder_output_words(s);

    if (s->decoder_sync_have_frame && size == 2 &&
        msm5xxx_poc_decoder_sync_gate(s, &mask) &&
        words) {
        if (!offset) {
            return s->decoder_sync_cursor;
        }
        if (offset == 0x18 && s->decoder_sync_cursor < words) {
            if (msm5xxx_poc_decoder_traffic_gate(s, &mask)) {
                s->decoder_traffic_reads++;
                return s->decoder_traffic_words[s->decoder_sync_cursor++];
            }
            s->decoder_sync_reads++;
            return s->decoder_sync_words[s->decoder_sync_cursor++];
        }
    }
    return msm5xxx_poc_backing_read(memory_region_get_ram_ptr(&s->msm),
                                   0xa58 + offset, size);
}
/* split-source-end: 628adcb0f69ce11a */
/* split-source: c330df5deab052b6 */


static void msm5xxx_poc_decoder_output_write(void *opaque, hwaddr offset,
                                            uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint32_t mask;
    unsigned words = msm5xxx_poc_decoder_output_words(s);

    msm5xxx_poc_backing_write(memory_region_get_ram_ptr(&s->msm),
                              0xa58 + offset, value, size);
    if (!offset) {
        s->decoder_sync_cursor = words;
        if (size == 2 && value < words && msm5xxx_poc_decoder_sync_gate(s, &mask)) {
            s->decoder_sync_cursor = value;
        }
    }
}
/* split-source-end: c330df5deab052b6 */
/* split-source: 11bef9fed6ebf78b */


static const MemoryRegionOps msm5xxx_poc_decoder_output_ops = {
    .read = msm5xxx_poc_decoder_output_read,
    .write = msm5xxx_poc_decoder_output_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1, .valid.max_access_size = 4,
    .impl.min_access_size = 1, .impl.max_access_size = 4,
};
/* split-source-end: 11bef9fed6ebf78b */
/* split-source: 4b13e6de2ca821f0 */


void msm5xxx_poc_decoder_register_access_record(MSM5xxxPOCMachineState *s,
                                                hwaddr address, unsigned size,
                                                bool write)
{
    unsigned index;
    MSM5xxxPOCRegisterAccess *access;

    if (!size || size > 4) {
        return;
    }
    if (address >= 0x03000a00 && address < 0x03000a80) {
        index = address - 0x03000a00;
    } else if (address == 0x030000f4) {
        index = 0x80;
    } else if (address == 0x030000f8) {
        index = 0x81;
    } else if (address == 0x030000fc) {
        index = 0x82;
    } else {
        return;
    }
    access = &s->decoder_register_access[index];
    if (write) {
        access->writes[size - 1]++;
    } else {
        access->reads[size - 1]++;
    }
}
/* split-source-end: 4b13e6de2ca821f0 */
/* split-source: 791ebb0e5282e7ed */


static unsigned msm5xxx_poc_decoder_register_words(MSM5xxxPOCMachineState *s)
{
    uint16_t mode = msm5xxx_poc_backing_read(
        memory_region_get_ram_ptr(&s->msm), 0xa08, 2);

    if (mode == 0x40) {
        return 6;
    }
    if (mode == 0x20 && !s->decoder_paging_started) {
        return s->decoder_traffic_count;
    }
    if (mode == 0x20 && s->decoder_paging_started &&
        (s->decoder_register_word_count == 6 ||
         s->decoder_register_word_count == 12)) {
        return s->decoder_register_word_count + 2;
    }
    return 0;
}
/* split-source-end: 791ebb0e5282e7ed */
/* split-source: 36d1bdd48342901c */


static uint64_t msm5xxx_poc_decoder_register_read(void *opaque, hwaddr offset,
                                                   unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t *msm = memory_region_get_ram_ptr(&s->msm);
    unsigned words;

    if (!size || size > 4 || offset >= 0x80 || size > 0x80 - offset) {
        return 0;
    }
    msm5xxx_poc_decoder_register_access_record(s, 0x03000a00 + offset,
                                                size, false);
    if (!s->decoder_register_model) {
        if (offset >= 8 && offset < 12) {
            return msm5xxx_poc_decoder_init_read(s, offset - 8, size);
        }
        if (offset >= 0x58 && offset < 0x74) {
            return msm5xxx_poc_decoder_output_read(s, offset - 0x58, size);
        }
        return msm5xxx_poc_backing_read(msm, 0xa00 + offset, size);
    }
    if (size == 2 && offset == 0x58) {
        return s->decoder_sync_cursor;
    }
    words = msm5xxx_poc_decoder_register_words(s);
    if (size == 2 && offset == 0x70 && s->decoder_sync_have_frame &&
        s->decoder_sync_cursor < words) {
        if (!s->decoder_paging_started && s->decoder_traffic_count) {
            s->decoder_traffic_reads++;
            return s->decoder_traffic_words[s->decoder_sync_cursor++];
        }
        s->decoder_sync_reads++;
        return s->decoder_sync_words[s->decoder_sync_cursor++];
    }
    return msm5xxx_poc_backing_read(msm, 0xa00 + offset, size);
}
/* split-source-end: 36d1bdd48342901c */
/* split-source: 73f4acc71719271a */


static void msm5xxx_poc_decoder_register_write(void *opaque, hwaddr offset,
                                                uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t *msm = memory_region_get_ram_ptr(&s->msm);
    bool clock_was_active = s->decoder_sync_enabled && s->decoder_init_active;
    unsigned words;

    if (!size || size > 4 || offset >= 0x80 || size > 0x80 - offset) {
        return;
    }
    msm5xxx_poc_decoder_register_access_record(s, 0x03000a00 + offset,
                                                size, true);
    if (!s->decoder_register_model) {
        if (offset >= 8 && offset < 12) {
            msm5xxx_poc_decoder_init_write(s, offset - 8, value, size);
        } else if (offset >= 0x58 && offset < 0x74) {
            msm5xxx_poc_decoder_output_write(s, offset - 0x58, value, size);
        } else {
            msm5xxx_poc_backing_write(msm, 0xa00 + offset, value, size);
        }
        return;
    }
    msm5xxx_poc_backing_write(msm, 0xa00 + offset, value, size);
    if (offset == 8 && size == 2) {
        uint16_t mode = value & 0x60;

        s->decoder_traffic_count = 0;
        if (mode == 0x40 && !s->virtual_service_off) {
            msm5xxx_poc_tx_init_cancel(s);
            msm5xxx_poc_traffic_service_clear(s);
            if (!clock_was_active) {
                timer_del(s->decoder_init_timer);
                s->decoder_sync_epoch = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
                s->decoder_sync_roll = 0;
                s->decoder_radio_tick = 0;
            }
            s->decoder_init_active = true;
            s->decoder_init_done = false;
            s->decoder_init_mask = 0x10;
            s->decoder_sync_have_frame = false;
            s->decoder_sync_cursor = 8;
            s->decoder_sync_frames = 0;
            s->decoder_paging_started = false;
            s->decoder_paging_frames = 0;
            s->decoder_register_word_count = 0;
            s->decoder_register_command_cursor = 0;
            memset(s->decoder_sync_words, 0, sizeof(s->decoder_sync_words));
            s->rex_irq_pending[0] &= ~UINT32_C(0x110);
            timer_mod(s->decoder_init_timer, s->decoder_sync_epoch +
                      (s->decoder_paging_enabled ? msm5xxx_radio_deadline(1) :
                       msm5xxx_combiner_deadline(1)));
        } else if (mode == 0x20 && s->decoder_init_active) {
            if (!s->decoder_paging_started) {
                if (s->decoder_traffic_response_seen || s->traffic_service_tx_seen) {
                    msm5xxx_poc_traffic_service_clear(s);
                }
                s->decoder_paging_frames = 0;
                msm5xxx_poc_access_response_reset(s);
            }
            s->decoder_paging_started = true;
            s->decoder_sync_have_frame = false;
            s->decoder_sync_cursor = 14;
            s->rex_irq_pending[0] &= ~UINT32_C(0x10);
        } else {
            msm5xxx_poc_tx_init_cancel(s);
            timer_del(s->decoder_init_timer);
            s->decoder_init_active = false;
            s->decoder_sync_have_frame = false;
            s->rex_irq_pending[0] &= ~UINT32_C(0x110);
        }
        msm5xxx_poc_rex_irq_update(s);
    } else if (offset == 0x38 && size == 2 && value == 0) {
        s->decoder_register_command_cursor = 0;
        s->decoder_register_word_count = 0;
    } else if (offset == 0x3c && size == 2) {
        if (!s->decoder_register_command_cursor) {
            /* shortcut: two paging rates are verified, extend for a new command header. */
            s->decoder_register_word_count = value == 0x61ff ? 12 :
                                             value == 0x61b5 ? 6 : 0;
        }
        s->decoder_register_command_cursor++;
    } else if (offset == 0x58 && size == 2) {
        words = msm5xxx_poc_decoder_register_words(s);
        s->decoder_sync_cursor = value < words ? value : words;
    }
}
/* split-source-end: 73f4acc71719271a */
/* split-source: eb3b328be054f8a4 */


const MemoryRegionOps msm5xxx_poc_decoder_register_ops = {
    .read = msm5xxx_poc_decoder_register_read,
    .write = msm5xxx_poc_decoder_register_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
};
/* split-source-end: eb3b328be054f8a4 */
/* split-source: abd425788cbfcea6 */



void msm5xxx_poc_decoder_init_complete(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t *msm = memory_region_get_ram_ptr(&s->msm);
    uint32_t mask;

    if (s->decoder_sync_enabled) {
        msm5xxx_poc_decoder_sync_tick(s);
        return;
    }
    if (!s->decoder_init_active) {
        return;
    }
    s->decoder_init_active = false;
    if (msm5xxx_poc_backing_read(msm, 0xa08, 2) != 0x40 ||
        !msm5xxx_poc_decoder_init_gate(s, &mask) || mask != s->decoder_init_mask) {
        s->decoder_init_rejections++;
        s->decoder_init_reject_reason = 3;
        return;
    }
    s->decoder_init_done = true;
    s->decoder_init_fires++;
    s->rex_irq_pending[0] |= mask;
    msm5xxx_poc_rex_irq_update(s);
}
/* split-source-end: abd425788cbfcea6 */
/* split-source: e22804fc96ca5376 */


static uint64_t msm5xxx_poc_decoder_init_read(void *opaque, hwaddr offset,
                                            unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    return msm5xxx_poc_backing_read(memory_region_get_ram_ptr(&s->msm),
                                   0xa08 + offset, size);
}
/* split-source-end: e22804fc96ca5376 */
/* split-source: 3758814f501de894 */


static void msm5xxx_poc_decoder_init_write(void *opaque, hwaddr offset,
                                          uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint32_t pc, mask;
    bool clock_was_active = s->decoder_sync_enabled && s->decoder_init_active;

    msm5xxx_poc_backing_write(memory_region_get_ram_ptr(&s->msm),
                              0xa08 + offset, value, size);
    if (clock_was_active && !offset && size == 2 && value == 0x20 &&
        msm5xxx_poc_mmio_access_pc(s, &pc) && pc == s->decoder_paging_initializer + 0x36 &&
        msm5xxx_poc_decoder_paging_gate(s, &mask)) {
        /* Receiver reconfiguration must preserve the transmitted frame carry. */
        if (!s->decoder_paging_started) {
            s->decoder_paging_frames = 0;
            msm5xxx_poc_access_response_reset(s);
        }
        s->decoder_paging_started = true;
        s->decoder_sync_have_frame = false;
        s->decoder_sync_cursor = 14;
        s->rex_irq_pending[0] &= ~mask;
        msm5xxx_poc_rex_irq_update(s);
        return;
    }
    if (s->decoder_sync_enabled && s->decoder_init_active &&
        (offset || size != 2 || value != 0x40 ||
         !msm5xxx_poc_mmio_access_pc(s, &pc) || pc != s->decoder_init_write_pc)) {
        if (msm5xxx_poc_backing_read(memory_region_get_ram_ptr(&s->msm), 0xa08, 2) != 0x40) {
            s->decoder_sync_have_frame = false;
        }
        return;
    }
    if (s->decoder_init_active) {
        timer_del(s->decoder_init_timer);
        s->decoder_init_active = false;
        if (!clock_was_active) {
            s->decoder_init_rejections++;
            s->decoder_init_reject_reason = 2;
        }
    }
    if ((s->decoder_init_done && !s->decoder_sync_enabled) || offset || size != 2 || value != 0x40 ||
        !msm5xxx_poc_mmio_access_pc(s, &pc) || pc != s->decoder_init_write_pc) {
        return;
    }
    if (!msm5xxx_poc_decoder_init_gate(s, &mask)) {
        s->decoder_init_rejections++;
        s->decoder_init_reject_reason = 1;
        return;
    }
    s->decoder_init_mask = mask;
    s->decoder_init_active = true;
    if (s->decoder_sync_enabled) {
        s->decoder_init_done = s->decoder_sync_have_frame = false;
        if (!clock_was_active) {
            s->combiner_position_latched = false;
            s->decoder_sync_epoch = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
            s->decoder_sync_roll = 0;
            s->decoder_radio_tick = 0;
        }
        s->decoder_sync_frames = 0;
        s->decoder_paging_started = false;
        s->decoder_paging_frames = 0;
        msm5xxx_poc_access_response_reset(s);
        s->decoder_sync_cursor = 8;
        s->rex_irq_pending[0] &= ~s->decoder_init_mask;
        msm5xxx_poc_rex_irq_update(s);
        timer_mod(s->decoder_init_timer,
                  s->decoder_sync_epoch + (s->decoder_paging_enabled ?
                  msm5xxx_radio_deadline(s->decoder_radio_tick + 1) :
                  msm5xxx_combiner_deadline(s->decoder_sync_roll + 1)));
    } else {
        /* Explicit one-shot diagnostic, separate from the repeated stream. */
        timer_mod(s->decoder_init_timer,
                  qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + s->decoder_init_delay_ns);
    }
}
/* split-source-end: 3758814f501de894 */
/* split-source: 253ff57fb7662a76 */


const MemoryRegionOps msm5xxx_poc_decoder_init_ops = {
    .read = msm5xxx_poc_decoder_init_read,
    .write = msm5xxx_poc_decoder_init_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1, .valid.max_access_size = 4,
    .impl.min_access_size = 1, .impl.max_access_size = 4,
};
/* split-source-end: 253ff57fb7662a76 */
/* split-source: f3309b5df1ef607f */


bool msm5xxx_poc_legacy_low24_gate(MSM5xxxPOCMachineState *s,
                                          uint32_t entry, uint32_t *descriptor)
{
    static const uint16_t signature[][2] = {
        {0x0,0xb5ff}, {0x2,0x1c07}, {0x4,0x2001}, {0x6,0x1c16},
        {0x8,0x1c1d}, {0x1e,0x23ff}, {0x22,0x3301}, {0x2c,0x8011},
        {0x3c,0x2380}, {0x48,0x8011}, {0x62,0x2340}, {0x6e,0x8011},
        {0x7c,0x2340}, {0x88,0x8011}, {0x98,0x2380}, {0xa4,0x8011},
        {0xb4,0x2380}, {0xc0,0x8011}, {0xce,0x7f}, {0xd2,0x87f},
        {0xe6,0x22ff}, {0xea,0x3201}, {0xf4,0x8011},
    };
    static const uint16_t literals[][2] = {
        {0x1c,4}, {0x3a,4}, {0x60,2}, {0x7a,2},
        {0x96,2}, {0xb2,2}, {0xe4,7},
    };
    uint8_t code[32];
    uint32_t target, other, pool, address;
    unsigned i;

    if ((uint64_t)entry + 0x204 > s->primary_nor_size ||
        !msm5xxx_poc_thumb_literal(s, entry + 6, 5, 19680) ||
        !msm5xxx_poc_thumb_literal(s, entry + 0x1ba, 2, 0x3fffff) ||
        !msm5xxx_poc_decoder_bl(s, entry + 0x1ca, &target) ||
        !msm5xxx_poc_decoder_bl(s, entry + 0x1da, &other) || target != other ||
        (uint64_t)target + 0xf6 > s->primary_nor_size) {
        return false;
    }
    cpu_physical_memory_read(entry, code, 4);
    if (lduw_le_p(code) != 0xb5f0 || lduw_le_p(code + 2) != 0xb088) {
        return false;
    }
    cpu_physical_memory_read(entry + 0x1ac, code, 30);
    if (memcmp(code, "\x07\x23\x70\x68\x5b\x02\x98\x43\x03\x21\x49\x02\x08\x43", 14) ||
        memcmp(code + 16, "\x70\x60\x01\x32\x10\x43\x00\x27\x3b\x1c\x00\x22\x18\x21", 14)) {
        return false;
    }
    cpu_physical_memory_read(entry + 0x1d2, code, 8);
    if (memcmp(code, "\x3b\x1c\x00\x22\x18\x21\x30\x68", 8)) {
        return false;
    }
    for (i = 0; i < G_N_ELEMENTS(signature); i++) {
        cpu_physical_memory_read(target + signature[i][0], code, 2);
        if (lduw_le_p(code) != signature[i][1]) {
            return false;
        }
    }
    cpu_physical_memory_read(target + 0x1c, code, 2);
    if ((lduw_le_p(code) & 0xff00) != 0x4c00) {
        return false;
    }
    pool = ((target + 0x20) & ~3U) + (lduw_le_p(code) & 0xff) * 4;
    if ((uint64_t)pool + 4 > s->primary_nor_size) {
        return false;
    }
    address = msm5xxx_poc_guest_u32(pool);
    if ((address & 3) || address < 0x01000000 || address > 0x01fffff0) {
        return false;
    }
    for (i = 0; i < G_N_ELEMENTS(literals); i++) {
        if (!msm5xxx_poc_thumb_literal(s, target + literals[i][0], literals[i][1], address)) {
            return false;
        }
    }
    *descriptor = address;
    return true;
}
/* split-source-end: f3309b5df1ef607f */
/* split-source: e2798b34eda2d406 */


bool msm5xxx_poc_legacy_fifo_copy_gate(MSM5xxxPOCMachineState *s,
                                            uint32_t entry)
{
    static const uint32_t words[] = {
        0xe52de004, 0xe3a03000, 0xea000004, 0xe1d0e0b0,
        0xe1a0c003, 0xe1a0c08c, 0xe181e0bc, 0xe2833001,
        0xe1530002, 0xbafffff8, 0xe49de004, 0xe12fff1e,
    };
    uint8_t code[16];
    uint32_t target;
    unsigned i;

    if ((uint64_t)entry + sizeof(code) > s->primary_nor_size) {
        return false;
    }
    cpu_physical_memory_read(entry, code, sizeof(code));
    if (lduw_le_p(code + 6) == 0x8804 && lduw_le_p(code + 14) == 0x53cc) {
        return true;
    }
    if (lduw_le_p(code) != 0x4778 || lduw_le_p(code + 2) != 0x46c0 ||
        msm5xxx_poc_guest_u32(entry + 4) != 0xe51ff004) {
        return false;
    }
    target = msm5xxx_poc_guest_u32(entry + 8);
    if ((target & 3) || target < MSM5XXX_POC_IRAM_BASE ||
        (uint64_t)target + sizeof(words) >
        MSM5XXX_POC_IRAM_BASE + MSM5XXX_POC_IRAM_SIZE) {
        return false;
    }
    /* The copied loop reads a fixed halfword port into r1[0..r2).
     * Recheck mutable IRAM at every access, including after reset. */
    for (i = 0; i < G_N_ELEMENTS(words); i++) {
        if (msm5xxx_poc_guest_u32(target + i * 4) != words[i]) {
            return false;
        }
    }
    return true;
}
/* split-source-end: e2798b34eda2d406 */
/* split-source: dbb2bfee3e97ce59 */


static uint64_t msm5xxx_poc_legacy_rf_read(void *opaque, hwaddr offset,
                                            unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    return msm5xxx_poc_backing_read(memory_region_get_ram_ptr(&s->msm),
                                    0x724 + offset, size);
}
/* split-source-end: dbb2bfee3e97ce59 */
/* split-source: 071000c00ae1cc0c */


static void msm5xxx_poc_legacy_rf_write(void *opaque, hwaddr offset,
                                         uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t *backing = memory_region_get_ram_ptr(&s->msm);
    uint16_t old = msm5xxx_poc_backing_read(backing, 0x724, 2);

    msm5xxx_poc_backing_write(backing, 0x724 + offset, value, size);
    if (!msm5xxx_poc_legacy_gate(s) || s->legacy_profile[7] == 0x118 ||
        offset || size != 2) {
        return;
    }
    if ((old ^ value) & 0x200) {
        s->legacy_rf_tuned = false;
        s->legacy_rf_integer_valid = false;
    }
    if (!(value & 0x1000) && !(old & 0x800) && (value & 0x800)) {
        s->legacy_rf_shift = (s->legacy_rf_shift << 1) | !!(value & 0x400);
        if (s->legacy_rf_bits < 25) {
            s->legacy_rf_bits++;
        }
    }
    if (!(old & 0x1000) && (value & 0x1000)) {
        uint32_t word = s->legacy_rf_shift;

        if (s->legacy_rf_bits == 22 && (word & 3) == 2) {
            s->legacy_rf_integer = (word >> 2) & 0x7ff;
            s->legacy_rf_integer_valid = true;
            s->legacy_rf_tuned = false;
        } else if (s->legacy_rf_bits == 22 && (word & 3) == 3 &&
                   s->legacy_rf_integer_valid) {
            uint32_t frequency = 0x204040 + 50 * s->legacy_cell_channel;
            uint32_t integer = frequency / 9600;
            int32_t fraction = (62976 * (frequency % 9600) + 4800) / 9600;
            if (fraction > 31488) {
                fraction -= 62976;
                integer++;
            }
            s->legacy_rf_tuned = (value & 0x200) &&
                integer == s->legacy_rf_integer &&
                ((word >> 2) & 0x1ffff) == ((uint32_t)fraction & 0x1ffff);
            s->legacy_rf_integer_valid = false;
        } else if (s->legacy_rf_bits == 24 && (word & 3) == 3 &&
                   word >= 0x229483 && word <= 0x229483 + 4 * 1199) {
            s->legacy_rf_tuned = (value & 0x200) &&
                word == 0x229483U + 4U * s->legacy_cell_channel;
        }
        s->legacy_rf_shift = 0;
        s->legacy_rf_bits = 0;
    }
}
/* split-source-end: 071000c00ae1cc0c */
/* split-source: 7a1fe7a9c32136e7 */


const MemoryRegionOps msm5xxx_poc_legacy_rf_ops = {
    .read = msm5xxx_poc_legacy_rf_read,
    .write = msm5xxx_poc_legacy_rf_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1, .valid.max_access_size = 2,
    .impl.min_access_size = 1, .impl.max_access_size = 2,
};
/* split-source-end: 7a1fe7a9c32136e7 */
/* split-source: 9bafff77eec5f289 */


/* GPIO 0x720 serializer: data 6, clock 7, latch 8; LSB first. */
void msm5xxx_poc_legacy_rf_low_edge(MSM5xxxPOCMachineState *s,
                                         uint16_t old, uint16_t value)
{
    if (!(value & 0x100) && !(old & 0x80) && (value & 0x80)) {
        if (s->legacy_rf_bits < 24) {
            s->legacy_rf_shift |= !!(value & 0x40) << s->legacy_rf_bits;
        }
        if (s->legacy_rf_bits < 25) {
            s->legacy_rf_bits++;
        }
    }
    if (!(old & 0x100) && (value & 0x100)) {
        uint32_t word = s->legacy_rf_shift;
        if (s->legacy_rf_bits == 24 && (word & 0xc00000) == 0x800000) {
            uint32_t counter = word & ~0x80U;
            uint8_t reference = counter == 0x858f10 ? 1 :
                                counter == 0xa91710 ? 2 :
                                counter == 0x856a10 ? 3 : 0;
            /* The source also toggles bit 7 without changing the counter.
             * shortcut: power/lock timing is ideal; model it when a consumer
             * needs a physical PLL settling or power transition. */
            if (!reference || reference != s->legacy_rf_reference) {
                s->legacy_rf_integer_valid = s->legacy_rf_tuned = false;
            }
            s->legacy_rf_reference = reference;
        } else if (s->legacy_rf_bits == 24 && (word & 0xc00000) == 0x400000) {
            uint32_t control = s->legacy_rf_reference == 2 ? 0x5ec600 : 0x4a4600;
            s->legacy_rf_integer = word & 0x1ff;
            s->legacy_rf_integer_valid = s->legacy_rf_reference &&
                                        (word & 0xfffe00) == control;
            s->legacy_rf_tuned = false;
        } else if (s->legacy_rf_bits == 24 && !(word & 0xc00000) &&
                   s->legacy_rf_integer_valid) {
            uint32_t frequency = 1719620 + 50 * s->legacy_cell_channel -
                                 (s->legacy_rf_reference == 3 ? 2220 : 0);
            uint32_t fraction = (uint64_t)(frequency % 19680) * 0x400000 / 19680;
            s->legacy_rf_tuned = s->legacy_rf_integer == frequency / 19680 &&
                                 word == fraction;
            s->legacy_rf_integer_valid = false;
        }
        s->legacy_rf_shift = 0;
        s->legacy_rf_bits = 0;
    }
}
/* split-source-end: 9bafff77eec5f289 */
/* split-source: cc687ea00d8e8628 */


void msm5xxx_poc_legacy_decoder_tick(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint64_t interval;
    bool valid;
    uint16_t words[14] = {0};

    if (s->legacy_decoder_mode == 0x40) {
        interval = 80000000;
        valid = msm5xxx_sync_clock_frame(s->legacy_sync, sizeof(s->legacy_sync),
                                         s->legacy_frame, s->legacy_epoch,
                                         words);
    } else if (s->legacy_decoder_mode == 0x20) {
        interval = 20000000;
        msm5xxx_poc_tx_init_poll(s);
        if (s->access_response_probe) {
            uint64_t encoded = s->access_paging.replies_encoded;
            valid = !(s->rex_irq_pending[0] & 0x10) && !s->virtual_service_off &&
                    msm5xxx_poc_legacy_gate(s) && s->legacy_rf_tuned &&
                    msm5xxx_paging_stream_frame(&s->access_paging, s->legacy_paging,
                        s->legacy_paging_lengths, 0, words);
            s->access_ack_encoded += s->access_paging.replies_encoded - encoded;
        } else {
            valid = msm5xxx_paging_decoder_frame(s->legacy_paging,
                        s->legacy_paging_lengths, 0, s->legacy_frame, words);
        }
    } else {
        return;
    }
    /* Ideal decoded receiver: programmed LC and combiner timing are retained,
     * while decoder latency and the silicon state-load boundary are abstracted. */
    if (valid && !s->virtual_service_off && msm5xxx_poc_legacy_gate(s) && s->legacy_rf_tuned &&
        !(s->rex_irq_pending[0] & 0x10)) {
        memcpy(s->legacy_decoder_words, words, sizeof(words));
        if (s->legacy_decoder_mode == 0x40) {
            s->decoder_sync_frames++;
        } else {
            s->decoder_paging_frames++;
        }
        s->legacy_frame++;
        s->rex_irq_pending[0] |= 0x10;
        msm5xxx_poc_rex_irq_update(s);
    }
    timer_mod(s->legacy_decoder_timer,
              qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + interval);
}
/* split-source-end: cc687ea00d8e8628 */
/* split-source: 84676d305d2b72d9 */


void msm5xxx_poc_legacy_roll_tick(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (msm5xxx_poc_legacy_gate(s)) {
        s->rex_irq_pending[0] |= 0x100;
        msm5xxx_poc_rex_irq_update(s);
    }
    s->legacy_roll++;
    timer_mod(s->legacy_roll_timer, s->legacy_clock_origin +
              msm5xxx_combiner_deadline(s->legacy_roll));
}
/* split-source-end: 84676d305d2b72d9 */
/* split-source: 871fc0581b0f4124 */


static uint64_t msm5xxx_poc_legacy_decoder_read(void *opaque, hwaddr offset,
                                                 unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (msm5xxx_poc_legacy_gate(s) && offset == 0x10 && size == 2) {
        unsigned cursor = s->legacy_decoder_cursor++;
        if (s->legacy_decoder_mode == 0x40 && cursor < 6) {
            s->decoder_sync_reads++;
        }
        /* shortcut: high-bank metrics read zero until traffic status is decoded. */
        return cursor < G_N_ELEMENTS(s->legacy_decoder_words) ?
            s->legacy_decoder_words[cursor] : 0;
    }
    return msm5xxx_poc_backing_read(memory_region_get_ram_ptr(&s->msm),
                                    0xd00 + offset, size);
}
/* split-source-end: 871fc0581b0f4124 */
/* split-source: 84c8c05857f89f27 */


static void msm5xxx_poc_legacy_decoder_write(void *opaque, hwaddr offset,
                                              uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    msm5xxx_poc_backing_write(memory_region_get_ram_ptr(&s->msm),
                              0xd00 + offset, value, size);
    if (!msm5xxx_poc_legacy_gate(s)) {
        return;
    }
    if (offset == 8 && size == 2) {
        unsigned mode = value & 0x60;
        if (mode != s->legacy_decoder_mode) {
            if (s->tx_init_enabled) {
                msm5xxx_poc_tx_init_cancel(s);
                msm5xxx_poc_access_response_reset(s);
            }
            s->legacy_decoder_mode = mode;
            s->legacy_frame = 0;
            timer_del(s->legacy_decoder_timer);
            if (mode == 0x40 || mode == 0x20) {
                timer_mod(s->legacy_decoder_timer,
                    qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) +
                    (mode == 0x40 ? 80000000 : 20000000));
            }
        }
    } else if (offset == 0x58 && size == 2) {
        s->legacy_decoder_cursor = value;
    }
}
/* split-source-end: 84c8c05857f89f27 */
/* split-source: dbfd494d819eb6e6 */


const MemoryRegionOps msm5xxx_poc_legacy_decoder_ops = {
    .read = msm5xxx_poc_legacy_decoder_read,
    .write = msm5xxx_poc_legacy_decoder_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1, .valid.max_access_size = 2,
    .impl.min_access_size = 1, .impl.max_access_size = 2,
};
/* split-source-end: dbfd494d819eb6e6 */
/* split-source: df9fddd378232b22 */


/* Uploaded MDSP master: device-owned ready, mailbox and module result.
 * Selection comes from linked reset/upload/completion instructions, and a
 * command completes only after an actual program upload and reset release. */
static const hwaddr mdsp_bases[] = {
    0x50000000, 0x50200000, 0x50400000, 0x50c00000
};
/* split-source-end: df9fddd378232b22 */
/* split-source: ce0c22d5dbc923a9 */

static const unsigned mdsp_sizes[] = { 0x4000, 0x4000, 0x1000, 0x1000 };
/* split-source-end: ce0c22d5dbc923a9 */
/* split-source: 86a8f3ca87eabcc3 */


static void msm5xxx_poc_boot_legacy_key_expired(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;
    msm5xxx_pmic_boot_key(&s->pmic);
    s->boot_nand.pending |= UINT32_C(0x800);
    msm5xxx_poc_boot_events_irq(s);
}
/* split-source-end: 86a8f3ca87eabcc3 */
/* split-source: 9ff2a4bd28c8174f */


/* 32768 Hz compare, sleep controller and serial power bus. */
static void msm5xxx_poc_boot_legacy_expired(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;
    s->boot_nand.pending |= UINT32_C(0x00200000);
    msm5xxx_poc_boot_events_irq(s);
}
/* split-source-end: 9ff2a4bd28c8174f */
/* split-source: f0e2aaf6036e1d5e */


static uint64_t msm5xxx_poc_boot_legacy_read(void *opaque, hwaddr offset,
                                            unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    if (!size || size > 4 || offset >= sizeof(s->boot_legacy_regs) ||
        size > sizeof(s->boot_legacy_regs) - offset) {
        return 0;
    }
    if (s->boot_legacy_services && size == 4 && !(offset & 3) &&
        offset >= 0x500 && offset < 0x608) {
        return s->boot_legacy_sbi[(offset - 0x500) / 4];
    }
    if (size == 4) {
        switch (offset) {
        case 0x008: case 0x220:
            return (uint32_t)msm5xxx_poc_boot_rex_ticks();
        case 0x0c0: return s->boot_legacy_compare_ready;
        case 0x0c4: return s->boot_legacy_compare;
        case 0x210: return s->boot_legacy_sleep_ready[0];
        case 0x218: return s->boot_legacy_sleep_ready[1];
        case 0x224: return s->boot_legacy_sleep_state;
        }
    }
    return msm5xxx_poc_backing_read(s->boot_legacy_regs, offset, size);
}
/* split-source-end: f0e2aaf6036e1d5e */
/* split-source: d02ee9df8c077ca2 */


static void msm5xxx_poc_boot_legacy_write(void *opaque, hwaddr offset,
                                         uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    if (!size || size > 4 || offset >= sizeof(s->boot_legacy_regs) ||
        size > sizeof(s->boot_legacy_regs) - offset) {
        return;
    }
    if (s->boot_legacy_services && size == 4 && !(offset & 3) &&
        offset >= 0x500 && offset < 0x608) {
        unsigned off = offset - 0x500, channel = off / 0x40;
        if (off == 0x100) {
            s->boot_legacy_sbi[0x104 / 4] &= ~value;
            return;
        }
        s->boot_legacy_sbi[off / 4] = value;
        if (off < 0x100 && off % 0x40 == 8) {
            uint8_t data = msm5xxx_pmic_boot_command(&s->pmic, channel, value);

            if (value & UINT32_C(0x1000000)) {
                s->boot_legacy_sbi[(channel * 0x40 + 0x10) / 4] = data;
            }
            s->boot_legacy_sbi[0x104 / 4] |= 1u << channel;
        }
        return;
    }
    /* shortcut: other control registers retain writes; upgrade as their device semantics are identified. */
    msm5xxx_poc_backing_write(s->boot_legacy_regs, offset, value, size);
    if (size != 4) {
        return;
    }
    if (offset == 0x0c4) {
        uint64_t ticks = msm5xxx_poc_boot_rex_ticks();
        uint64_t target = ticks + (uint32_t)((uint32_t)value - (uint32_t)ticks);
        int64_t deadline = (target / 32768) * 1000000000 +
            ((target % 32768) * 1000000000 + 32767) / 32768;
        s->boot_legacy_compare = value;
        s->boot_legacy_compare_ready = true;
        timer_mod(s->boot_legacy_deadline, deadline);
    } else if (offset == 0x20c || offset == 0x214) {
        s->boot_legacy_sleep_ready[(offset - 0x20c) / 8] = true;
    } else if (offset == 0x230 && !value) {
        s->boot_legacy_sleep_state = 1;
    }
}
/* split-source-end: d02ee9df8c077ca2 */
/* split-source: ca3dd42535b241d0 */


static const MemoryRegionOps msm5xxx_poc_boot_legacy_ops = {
    .read = msm5xxx_poc_boot_legacy_read,
    .write = msm5xxx_poc_boot_legacy_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
};
/* split-source-end: ca3dd42535b241d0 */
/* split-source: 0f54b34cc9a95d25 */


void msm5xxx_poc_boot_legacy_reset(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;
    memset(s->boot_legacy_regs, 0, sizeof(s->boot_legacy_regs));
    memset(s->boot_legacy_sleep_ready, 0, sizeof(s->boot_legacy_sleep_ready));
    s->boot_legacy_compare = s->boot_legacy_sleep_state = 0;
    s->boot_legacy_compare_ready = false;
    s->boot_nand.pending &= ~UINT32_C(0x00200000);
    timer_del(s->boot_legacy_deadline);
    if (s->boot_legacy_services) {
        memset(s->boot_legacy_sbi, 0, sizeof(s->boot_legacy_sbi));
        msm5xxx_pmic_boot_reset(&s->pmic);
        s->boot_legacy_key_armed = false;
        s->boot_nand.pending &= ~UINT32_C(0x800);
        timer_del(s->boot_legacy_key_deadline);
    }
    msm5xxx_poc_boot_events_irq(s);
}
/* split-source-end: 0f54b34cc9a95d25 */
/* split-source: d3af207899deec99 */


void msm5xxx_poc_boot_legacy_init(MachineState *machine,
                                         MSM5xxxPOCMachineState *s)
{
    MemoryRegionSection section;
    bool conflict;
    if (s->boot_legacy_services && (!s->boot_legacy_clock || !s->boot_legacy_map)) {
        error_report("legacy boot services require the source-bound clock and map");
        exit(EXIT_FAILURE);
    }
    if (!s->boot_legacy_clock) {
        return;
    }
    if (!s->boot_w18 || !s->standalone_boot_events) {
        error_report("legacy boot clock requires the W18 boot bus");
        exit(EXIT_FAILURE);
    }
    section = memory_region_find(get_system_memory(), 0x88004000, 0x5000);
    conflict = section.mr != NULL;
    memory_region_unref(section.mr);
    if (conflict) {
        error_report("legacy boot clock overlaps an existing route");
        exit(EXIT_FAILURE);
    }
    s->boot_legacy_deadline = timer_new_ns(QEMU_CLOCK_VIRTUAL,
                                           msm5xxx_poc_boot_legacy_expired, s);
    if (s->boot_legacy_services) {
        s->boot_legacy_key_deadline = timer_new_ns(QEMU_CLOCK_VIRTUAL,
            msm5xxx_poc_boot_legacy_key_expired, s);
    }
    memory_region_init_io(&s->boot_legacy_region, OBJECT(machine),
        &msm5xxx_poc_boot_legacy_ops, s, "boot-legacy-clock", 0x5000);
    memory_region_add_subregion(get_system_memory(), 0x88004000,
                                &s->boot_legacy_region);
    qemu_register_reset(msm5xxx_poc_boot_legacy_reset, s);
    msm5xxx_poc_boot_legacy_reset(s);
}
/* split-source-end: d3af207899deec99 */
/* split-source: a0559c43e53d0f82 */


/* Source-bound bus configuration and DSP data apertures. */
static const hwaddr boot_legacy_map_bases[] = {
    0x60000000, 0x64800000, 0x50c00000, 0x78000000,
    0x20100000, 0x88000000, 0x48200000, 0x62000400, 0x50000000, 0x50200000,
    0x50400000, 0x50800000, 0x48400000, 0x48c00000, 0x48000000, 0x48800000
};
/* split-source-end: a0559c43e53d0f82 */
/* split-source: c345294549bf62c6 */

static const unsigned boot_legacy_map_sizes[] = {
    0x200, 0x300, 0x10, 4, 2, 0x500, 0x2000, 0x60, 0x8000, 0x8000, 0x4000, 0x4000,
    0x1000, 0x1000, 0x8000, 0x8000
};
/* split-source-end: c345294549bf62c6 */
/* split-source: 50cb5a90ba47543c */


static uint64_t msm5xxx_poc_boot_legacy_map_read(void *opaque, hwaddr offset,
                                                unsigned size)
{
    const typeof(((MSM5xxxPOCMachineState *)0)->boot_legacy_map_port[0]) *port = opaque;
    if (!size || size > 4 || offset >= boot_legacy_map_sizes[port->index] ||
        size > boot_legacy_map_sizes[port->index] - offset) {
        return 0;
    }
    return msm5xxx_poc_backing_read(port->machine->boot_legacy_map_data[port->index],
                                     offset, size);
}
/* split-source-end: 50cb5a90ba47543c */
/* split-source: fee7adffc10fcc33 */


static void msm5xxx_poc_boot_legacy_map_write(void *opaque, hwaddr offset,
                                             uint64_t value, unsigned size)
{
    const typeof(((MSM5xxxPOCMachineState *)0)->boot_legacy_map_port[0]) *port = opaque;
    if (!size || size > 4 || offset >= boot_legacy_map_sizes[port->index] ||
        size > boot_legacy_map_sizes[port->index] - offset) {
        return;
    }
    /* shortcut: unobserved controller side effects are not modelled; upgrade on source evidence. */
    msm5xxx_poc_backing_write(port->machine->boot_legacy_map_data[port->index],
                              offset, value, size);
    MSM5xxxPOCMachineState *s = port->machine;
    if (!s->boot_legacy_services) {
        return;
    }
    if (port->index == LEGACY_DSP_PROGRAM && s->boot_legacy_dsp_held) {
        s->boot_legacy_dsp_program = true;
    } else if (port->index == LEGACY_DSP_DATA && s->boot_legacy_dsp_held && offset < 0x1000) {
        s->boot_legacy_dsp_data = true;
    } else if (port->index == LEGACY_DSP_CONTROL && offset == 0 && size == 4) {
        if (value & 1) {
            s->boot_legacy_dsp_held = true;
            s->boot_legacy_dsp_program = s->boot_legacy_dsp_data = false;
            s->boot_legacy_dsp_ready = false;
            msm5xxx_poc_backing_write(s->boot_legacy_map_data[LEGACY_DSP_DATA], 0x10d4, 0, 2);
        } else if (s->boot_legacy_dsp_held && s->boot_legacy_dsp_program &&
                   s->boot_legacy_dsp_data) {
            s->boot_legacy_dsp_held = false;
            s->boot_legacy_dsp_ready = true;
            msm5xxx_poc_backing_write(s->boot_legacy_map_data[LEGACY_DSP_DATA], 0x10d4, 1, 2);
        }
    } else if (port->index == LEGACY_DSP_CONTROL && offset == 8 && size == 4 &&
               (value & UINT32_C(0x80000000)) && s->boot_legacy_dsp_ready &&
               msm5xxx_poc_backing_read(s->boot_legacy_map_data[LEGACY_DSP_DATA], 0x1134, 2) == 1) {
        uint64_t requested = msm5xxx_poc_backing_read(
            s->boot_legacy_map_data[LEGACY_DSP_SHARED], 0x700, 4);
        msm5xxx_poc_backing_write(s->boot_legacy_map_data[LEGACY_DSP_SHARED], 0x6fc, requested, 4);
        msm5xxx_poc_backing_write(s->boot_legacy_map_data[LEGACY_DSP_DATA], 0x1134, 0, 2);
    }
}
/* split-source-end: fee7adffc10fcc33 */
/* split-source: fb47dea5fe97783b */


static const MemoryRegionOps msm5xxx_poc_boot_legacy_map_ops = {
    .read = msm5xxx_poc_boot_legacy_map_read,
    .write = msm5xxx_poc_boot_legacy_map_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
};
/* split-source-end: fb47dea5fe97783b */
/* split-source: b67103eb1634f79a */


void msm5xxx_poc_boot_legacy_map_reset(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;
    memset(s->boot_legacy_map_data, 0, sizeof(s->boot_legacy_map_data));
    s->boot_legacy_dsp_held = s->boot_legacy_dsp_program = false;
    s->boot_legacy_dsp_data = s->boot_legacy_dsp_ready = false;
}
/* split-source-end: b67103eb1634f79a */
/* split-source: 83ff93f090d160a4 */


void msm5xxx_poc_boot_legacy_map_init(MachineState *machine,
                                             MSM5xxxPOCMachineState *s)
{
    unsigned i;
    if (!s->boot_legacy_map) {
        return;
    }
    if (!s->boot_legacy_clock) {
        error_report("legacy boot map requires the source-bound clock");
        exit(EXIT_FAILURE);
    }
    for (i = 0; i < ARRAY_SIZE(boot_legacy_map_bases); i++) {
        MemoryRegionSection section = memory_region_find(get_system_memory(),
            boot_legacy_map_bases[i], boot_legacy_map_sizes[i]);
        bool conflict = section.mr != NULL;
        g_autofree char *name = g_strdup_printf("boot-legacy-map-%u", i);
        memory_region_unref(section.mr);
        if (conflict) {
            error_report("legacy boot map overlaps an existing route");
            exit(EXIT_FAILURE);
        }
        s->boot_legacy_map_port[i].machine = s;
        s->boot_legacy_map_port[i].index = i;
        memory_region_init_io(&s->boot_legacy_map_region[i], OBJECT(machine),
            &msm5xxx_poc_boot_legacy_map_ops, &s->boot_legacy_map_port[i],
            name, boot_legacy_map_sizes[i]);
        memory_region_add_subregion(get_system_memory(), boot_legacy_map_bases[i],
                                    &s->boot_legacy_map_region[i]);
    }
    qemu_register_reset(msm5xxx_poc_boot_legacy_map_reset, s);
    msm5xxx_poc_boot_legacy_map_reset(s);
}
/* split-source-end: 83ff93f090d160a4 */
/* split-source: 9313681a1e164597 */


static uint64_t msm5xxx_poc_mdsp_read(void *opaque, hwaddr offset, unsigned size)
{
    const typeof(((MSM5xxxPOCMachineState *)0)->mdsp_context[0]) *port = opaque;
    if (!size || size > 4 || offset >= mdsp_sizes[port->index] ||
        size > mdsp_sizes[port->index] - offset) {
        return 0;
    }
    return msm5xxx_poc_backing_read(
        port->machine->mdsp_backing[port->index], offset, size);
}
/* split-source-end: 9313681a1e164597 */
/* split-source: e28aa9d4843e55b6 */


static void msm5xxx_poc_mdsp_write(void *opaque, hwaddr offset,
                                    uint64_t value, unsigned size)
{
    const typeof(((MSM5xxxPOCMachineState *)0)->mdsp_context[0]) *port = opaque;
    MSM5xxxPOCMachineState *s = port->machine;
    hwaddr address = mdsp_bases[port->index] + offset;
    unsigned command;
    uint8_t *data = s->mdsp_backing[1];
    uint8_t *modules = s->mdsp_backing[2];

    if (!size || size > 4 || offset >= mdsp_sizes[port->index] ||
        size > mdsp_sizes[port->index] - offset) {
        return;
    }
    msm5xxx_poc_backing_write(s->mdsp_backing[port->index], offset, value, size);
    if (port->index == 0 && value &&
        msm5xxx_poc_backing_read(s->mdsp_backing[3], 0, 4) & 1) {
        s->mdsp_uploaded = true;
    }
    if (address == 0x50c00000 && size == 4) {
        if (value & 1) {
            s->mdsp_held = true;
            s->mdsp_uploaded = false;
            s->mdsp_pending = 0;
            msm5xxx_poc_backing_write(data, 0x1514, 0, 2);
            msm5xxx_poc_backing_write(data, s->mdsp_mailbox - 0x50200000, 0, 2);
            msm5xxx_poc_boot_events_irq(s);
        } else if (s->mdsp_held && s->mdsp_uploaded &&
                   (msm5xxx_poc_backing_read(s->mdsp_backing[3], 0x10, 4) &
                    0x3b) == 0x3b) {
            msm5xxx_poc_backing_write(data, 0x1514, 1, 2);
        }
    }
    if (address != 0x50c00008 || size != 4 || !(value & 0x80000000) ||
        !msm5xxx_poc_backing_read(data, 0x1514, 2)) {
        return;
    }
    command = msm5xxx_poc_backing_read(data, s->mdsp_mailbox - 0x50200000, 2);
    if (command == 1) {
        value = msm5xxx_poc_backing_read(modules,
                                          s->mdsp_response + 4 - 0x50400000, 4);
        msm5xxx_poc_backing_write(modules,
                                  s->mdsp_response - 0x50400000, value, 4);
    } else if (command != 4 && command != 5) {
        return; /* Unsupported commands stay pending for firmware timeout. */
    }
    msm5xxx_poc_backing_write(data, s->mdsp_mailbox - 0x50200000, 0, 2);
    if (command == 1) {
        s->mdsp_pending |= s->mdsp_irq_mask;
        msm5xxx_poc_boot_events_irq(s);
    }
}
/* split-source-end: e28aa9d4843e55b6 */
/* split-source: ea9e3b6dd6b971a8 */


static const MemoryRegionOps msm5xxx_poc_mdsp_ops = {
    .read = msm5xxx_poc_mdsp_read,
    .write = msm5xxx_poc_mdsp_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
};
/* split-source-end: ea9e3b6dd6b971a8 */
/* split-source: c2592e395dad9acd */


void msm5xxx_poc_mdsp_reset(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;
    memset(s->mdsp_backing, 0, sizeof(s->mdsp_backing));
    s->mdsp_held = s->mdsp_uploaded = s->boot_events_irq_level = false;
    s->mdsp_pending = 0;
    msm5xxx_poc_boot_events_irq(s);
}
/* split-source-end: c2592e395dad9acd */
/* split-source: 4aa91fff7cde84b1 */


void msm5xxx_poc_mdsp_init(MachineState *machine,
                                  MSM5xxxPOCMachineState *s)
{
    unsigned i;
    if (!s->mdsp_mailbox) {
        return;
    }
    if (!s->boot_nand_word) {
        error_report("MDSP master requires the admitted word-bootstrap bus");
        exit(EXIT_FAILURE);
    }
    for (i = 0; i < ARRAY_SIZE(mdsp_bases); i++) {
        s->mdsp_context[i].machine = s;
        s->mdsp_context[i].index = i;
        memory_region_init_io(&s->mdsp_regions[i], OBJECT(machine),
            &msm5xxx_poc_mdsp_ops, &s->mdsp_context[i],
            "msm5xxx-poc.mdsp-master", mdsp_sizes[i]);
        memory_region_add_subregion_overlap(get_system_memory(), mdsp_bases[i],
                                            &s->mdsp_regions[i], 3);
    }
    qemu_register_reset(msm5xxx_poc_mdsp_reset, s);
}
/* split-source-end: 4aa91fff7cde84b1 */
/* split-source: 84f9a1067c295e41 */


char *msm5xxx_poc_get_mdsp_master(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    return g_strdup_printf("%x:%x:%x", s->mdsp_mailbox, s->mdsp_response,
                            s->mdsp_irq_mask);
}
/* split-source-end: 84f9a1067c295e41 */
/* split-source: 5eb78c584c8b35ee */


void msm5xxx_poc_set_mdsp_master(Object *obj, const char *value,
                                        Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint32_t fields[3];
    if (s->signal_memory_realized || s->mdsp_mailbox ||
        !msm5xxx_poc_boot_storage_hex(value, fields, 3) ||
        fields[0] < 0x50201500 || fields[0] >= 0x50201600 || (fields[0] & 1) ||
        fields[1] < 0x50400000 || fields[1] > 0x50400ff8 || (fields[1] & 3) ||
        !fields[2] || (fields[2] & (fields[2] - 1))) {
        error_setg(errp, "MDSP master requires source-bound MAILBOX:RESULT:IRQ_MASK before realization");
        return;
    }
    s->mdsp_mailbox = fields[0];
    s->mdsp_response = fields[1];
    s->mdsp_irq_mask = fields[2];
}
/* split-source-end: 5eb78c584c8b35ee */
/* split-source: 9988c28c53cc5541 */


bool msm5xxx_poc_get_access_response_probe(Object *obj, Error **errp)
{
    return MSM5XXX_POC_MACHINE(obj)->access_response_probe;
}
/* split-source-end: 9988c28c53cc5541 */
/* split-source: 1e22635ec11d9e66 */


void msm5xxx_poc_set_access_response_probe(Object *obj, bool value,
                                                 Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (s->msm.name) {
        error_setg(errp, "access-response-probe must be set before init");
        return;
    }
    s->access_response_probe = value;
}
/* split-source-end: 1e22635ec11d9e66 */
/* split-source: e68bbfc9467e4603 */


char *msm5xxx_poc_get_access_assignment_code(Object *obj, Error **errp)
{
    return g_strdup_printf("%x", (unsigned)MSM5XXX_POC_MACHINE(obj)->access_assignment_code);
}
/* split-source-end: e68bbfc9467e4603 */
/* split-source: cc1a34d3fb3d1909 */


void msm5xxx_poc_set_access_assignment_code(Object *obj, const char *value,
                                                  Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    char *end;
    uint64_t code;

    if (s->msm.name || !value || !*value) {
        error_setg(errp, "access-assignment-code needs a hexadecimal value before init");
        return;
    }
    code = g_ascii_strtoull(value, &end, 16);
    if (end == value || *end || !g_ascii_isxdigit(value[0]) || code > 128) {
        error_setg(errp, "access-assignment-code must be 0..80 hexadecimal");
        return;
    }
    s->access_assignment_code = (uint8_t)code;
}
/* split-source-end: cc1a34d3fb3d1909 */
/* split-source: 1c176fe39dcba1da */


char *msm5xxx_poc_get_tx_init_probe(Object *obj, Error **errp)
{
    return g_strdup(MSM5XXX_POC_MACHINE(obj)->tx_init_description);
}
/* split-source-end: 1c176fe39dcba1da */
/* split-source: 2ab39f065c8348d5 */


void msm5xxx_poc_set_tx_init_probe(Object *obj, const char *value,
                                        Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    g_auto(GStrv) fields = g_strsplit(value, ":", -1);
    uint64_t values[11] = {0};
    unsigned i, count = g_strv_length(fields);

    if (s->tx_init_timer || (count != 2 && count != 8 && count != 9 && count != 11)) {
        error_setg(errp, "tx-init-probe needs delay-ns:frame-period-ns or callback:slot:flag:tcb:signal:control:registration:delay-ns[:frame-period-ns[:mode-base:writer]] before init");
        return;
    }
    for (i = 0; i < count; i++) {
        const char *end;
        if (!fields[i][0] || fields[i][0] == '-' || fields[i][0] == '+' ||
            qemu_strtou64(fields[i], &end, 16, &values[i]) || *end || values[i] > UINT32_MAX) {
            error_setg(errp, "invalid tx-init-probe field");
            return;
        }
    }
    if (count == 2) {
        values[7] = values[0];
        values[8] = values[1];
        values[0] = values[1] = 0;
    }
    if (!values[7] || values[7] > 1000000000) {
        error_setg(errp, "tx-init-probe delay must be 1..1000000000 ns");
        return;
    }
    if ((count == 2 || count >= 9) && (!values[8] || values[8] > 1000000000)) {
        error_setg(errp, "tx-init-probe frame period must be 1..1000000000 ns");
        return;
    }
    for (i = 0; i < G_N_ELEMENTS(s->tx_init_route); i++) {
        s->tx_init_route[i] = values[i];
    }
    s->tx_init_delay_ns = values[7];
    s->tx_frame_period_ns = values[8];
    s->tx_fifo_enabled = count == 2 || count == 11;
    s->tx_fifo_mode_base = values[9];
    s->tx_fifo_writer = values[10];
    s->tx_init_enabled = true;
    g_free(s->tx_init_description);
    s->tx_init_description = g_strdup(value);
}
/* split-source-end: 2ab39f065c8348d5 */
/* split-source: 5b55f624e2b902dd */


char *msm5xxx_poc_get_decoder_init_probe(Object *obj, Error **errp)
{
    return g_strdup(MSM5XXX_POC_MACHINE(obj)->decoder_init_description);
}
/* split-source-end: 5b55f624e2b902dd */
/* split-source: 96546f0a2bd40e47 */


void msm5xxx_poc_set_decoder_init_probe(Object *obj, const char *value,
                                        Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    g_auto(GStrv) fields = g_strsplit(value, ":", -1);
    uint64_t values[7];

    if (s->decoder_init_timer || g_strv_length(fields) != G_N_ELEMENTS(values)) {
        error_setg(errp, "decoder-init-probe needs reader:init-write:isr:delay:callback-slot:callback:searcher-mask before init");
        return;
    }
    for (unsigned i = 0; i < G_N_ELEMENTS(values); i++) {
        const char *end;
        if (!fields[i][0] || fields[i][0] == '-' || fields[i][0] == '+' ||
            qemu_strtou64(fields[i], &end, 16, &values[i]) || *end ||
            values[i] > UINT32_MAX || (i < 3 && (values[i] & 1))) {
            error_setg(errp, "invalid decoder-init-probe field");
            return;
        }
    }
    if (!values[3] || values[3] > NANOSECONDS_PER_SECOND ||
        (values[4] & 3) || (values[5] & 1) || values[6] != 0x80) {
        error_setg(errp, "decoder-init-probe needs bounded delay and aligned MSM5000 searcher IRQ context");
        return;
    }
    s->decoder_init_reader = values[0];
    s->decoder_init_write_pc = values[1];
    s->decoder_init_isr = values[2];
    s->decoder_init_delay_ns = values[3];
    s->searcher_irq_callback_slot = values[4];
    s->searcher_irq_callback = values[5];
    s->searcher_irq_mask = values[6];
    s->decoder_init_enabled = true;
    g_free(s->decoder_init_description);
    s->decoder_init_description = g_strdup(value);
}
/* split-source-end: 96546f0a2bd40e47 */
/* split-source: e58c415925909b03 */


char *msm5xxx_poc_get_decoder_sync_source(Object *obj, Error **errp)
{
    return g_strdup(MSM5XXX_POC_MACHINE(obj)->decoder_sync_description);
}
/* split-source-end: e58c415925909b03 */
/* split-source: c351dcea3c971053 */


void msm5xxx_poc_set_decoder_sync_source(Object *obj, const char *value,
                                               Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    g_auto(GStrv) fields = g_strsplit(value, ":", -1);
    uint64_t values[3];
    uint8_t message[MSM5XXX_SYNC_MAX_BYTES];
    uint16_t words[8];
    unsigned i, length;

    if (g_strv_length(fields) != 4) {
        error_setg(errp, "decoder-sync-source needs position-getter:roll-isr:consumer:message-hex");
        return;
    }
    for (i = 0; i < 3; i++) {
        const char *end;
        if (!fields[i][0] || !g_ascii_isxdigit(fields[i][0]) ||
            qemu_strtou64(fields[i], &end, 16, &values[i]) || *end ||
            values[i] > UINT32_MAX || values[i] & 1) {
            error_setg(errp, "invalid decoder-sync-source code field");
            return;
        }
    }
    if (s->decoder_init_timer && (!s->decoder_sync_enabled ||
        values[0] != s->combiner_position_reader ||
        values[1] != s->combiner_roll_isr ||
        values[2] != s->decoder_sync_consumer)) {
        error_setg(errp, "decoder-sync-source route cannot change after init");
        return;
    }
    length = strlen(fields[3]);
    if (length < 10 || length > sizeof(message) * 2 || length & 1) {
        error_setg(errp, "invalid decoder-sync-source message length");
        return;
    }
    length /= 2;
    for (i = 0; i < length; i++) {
        int hi = g_ascii_xdigit_value(fields[3][2 * i]);
        int lo = g_ascii_xdigit_value(fields[3][2 * i + 1]);
        if (hi < 0 || lo < 0) {
            error_setg(errp, "invalid decoder-sync-source message hex");
            return;
        }
        message[i] = (hi << 4) | lo;
    }
    if (!msm5xxx_sync_frame(message, length, 0, words)) {
        error_setg(errp, "decoder-sync-source message length byte or CRC30 invalid");
        return;
    }
    s->combiner_position_reader = values[0];
    s->combiner_roll_isr = values[1];
    s->decoder_sync_consumer = values[2];
    memcpy(s->decoder_sync_message, message, length);
    s->decoder_sync_message_length = length;
    s->decoder_sync_enabled = true;
    g_free(s->decoder_sync_description);
    s->decoder_sync_description = g_strdup(value);
}
/* split-source-end: c351dcea3c971053 */
/* split-source: 8ad55178faa67dee */


char *msm5xxx_poc_get_decoder_paging_source(Object *obj, Error **errp)
{
    return g_strdup(MSM5XXX_POC_MACHINE(obj)->decoder_paging_description);
}
/* split-source-end: 8ad55178faa67dee */
/* split-source: 83e81d5d18426b7f */


void msm5xxx_poc_set_decoder_paging_source(Object *obj, const char *value,
                                                 Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    g_auto(GStrv) fields = g_strsplit(value, ":", -1);
    uint64_t values[8];
    uint8_t messages[MSM5XXX_PAGING_MESSAGES][MSM5XXX_PAGING_MAX_BYTES] = {{0}};
    uint8_t lengths[MSM5XXX_PAGING_MESSAGES];
    uint16_t words[14];
    unsigned i, j;

    if (s->decoder_init_timer || g_strv_length(fields) != 12) {
        error_setg(errp, "decoder-paging-source needs isr:reader:status:initializer:wordcount:consumer:cache:layout and four message-hex fields before init");
        return;
    }
    for (i = 0; i < 8; i++) {
        const char *end;
        if (!fields[i][0] || !g_ascii_isxdigit(fields[i][0]) ||
            qemu_strtou64(fields[i], &end, 16, &values[i]) || *end ||
            values[i] > UINT32_MAX || values[i] & 1) {
            error_setg(errp, "invalid decoder-paging-source address field");
            return;
        }
    }
    for (i = 0; i < MSM5XXX_PAGING_MESSAGES; i++) {
        unsigned length = strlen(fields[8 + i]);
        if (length < 10 || length > MSM5XXX_PAGING_MAX_BYTES * 2 || length & 1) {
            error_setg(errp, "invalid decoder-paging-source message length");
            return;
        }
        lengths[i] = length / 2;
        for (j = 0; j < lengths[i]; j++) {
            int hi = g_ascii_xdigit_value(fields[8 + i][2 * j]);
            int lo = g_ascii_xdigit_value(fields[8 + i][2 * j + 1]);
            if (hi < 0 || lo < 0) {
                error_setg(errp, "invalid decoder-paging-source message hex");
                return;
            }
            messages[i][j] = (hi << 4) | lo;
        }
    }
    if (!msm5xxx_paging_decoder_frame(messages, lengths, 0, 0, words)) {
        error_setg(errp, "decoder-paging-source message length byte or CRC30 invalid");
        return;
    }
    s->decoder_paging_isr = values[0];
    s->decoder_paging_reader = values[1];
    s->decoder_paging_status = values[2];
    s->decoder_paging_initializer = values[3];
    s->decoder_paging_count = values[4];
    s->decoder_paging_consumer = values[5];
    s->decoder_paging_cache = values[6];
    s->decoder_paging_layout = values[7];
    memcpy(s->decoder_paging_messages, messages, sizeof(messages));
    memcpy(s->decoder_paging_lengths, lengths, sizeof(lengths));
    s->decoder_paging_enabled = true;
    g_free(s->decoder_paging_description);
    s->decoder_paging_description = g_strdup(value);
}
/* split-source-end: 83e81d5d18426b7f */
/* split-source: d0bc2ada4a2db317 */


char *msm5xxx_poc_get_decoder_traffic_source(Object *obj, Error **errp)
{
    return g_strdup(MSM5XXX_POC_MACHINE(obj)->decoder_traffic_description);
}
/* split-source-end: d0bc2ada4a2db317 */
/* split-source: 244b6ccb03224474 */


void msm5xxx_poc_set_decoder_traffic_source(Object *obj, const char *value,
                                                 Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    g_auto(GStrv) fields = g_strsplit(value, ":", -1);
    uint32_t route[8];
    unsigned i;
    if (s->decoder_init_timer || g_strv_length(fields) != 8) {
        error_setg(errp, "decoder-traffic-source needs eight addresses before init");
        return;
    }
    for (i = 0; i < 8; i++) {
        uint64_t number;
        const char *end;
        if (!fields[i][0] || !g_ascii_isxdigit(fields[i][0]) ||
            qemu_strtou64(fields[i], &end, 16, &number) || *end ||
            number > UINT32_MAX || number & 1) {
            error_setg(errp, "invalid decoder-traffic-source address");
            return;
        }
        route[i] = number;
    }
    memcpy(s->decoder_traffic_route, route, sizeof(route));
    s->decoder_traffic_enabled = true;
    g_free(s->decoder_traffic_description);
    s->decoder_traffic_description = g_strdup(value);
}
/* split-source-end: 244b6ccb03224474 */
/* split-source: ab3c8632f7d03184 */


char *msm5xxx_poc_get_decoder_traffic_frame(Object *obj, Error **errp)
{
    return g_strdup(MSM5XXX_POC_MACHINE(obj)->decoder_traffic_frame_description);
}
/* split-source-end: ab3c8632f7d03184 */
/* split-source: e0b79600d33594d4 */


static void msm5xxx_poc_set_decoder_traffic_data(Object *obj, const char *value,
                                                bool response, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint8_t frame[24];
    MSM5xxxTrafficResponse next;
    unsigned i;

    if (s->traffic_service_enabled || (response && s->decoder_traffic_frame_enabled) ||
        (!response && s->decoder_traffic_response_enabled)) {
        error_setg(errp, "traffic frame and response sources are mutually exclusive");
        return;
    }
    if (s->decoder_init_timer || !value || strlen(value) != 48) {
        error_setg(errp, "decoder-traffic-frame needs 24 hex bytes before init");
        return;
    }
    for (i = 0; i < sizeof(frame); i++) {
        int hi = g_ascii_xdigit_value(value[2 * i]);
        int lo = g_ascii_xdigit_value(value[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            error_setg(errp, "invalid decoder-traffic-frame hex");
            return;
        }
        frame[i] = (hi << 4) | lo;
    }
    if (frame[23] != 0) {
        error_setg(errp, "decoder-traffic-frame requires zero encoder tail bits");
        return;
    }
    if (response && !msm5xxx_traffic_response_init(&next, frame, sizeof(frame))) {
        error_setg(errp, "decoder-traffic-response requires a CRC-valid unencrypted ACK-requested service response");
        return;
    }
    memcpy(s->decoder_traffic_frame, frame, sizeof(frame));
    s->decoder_traffic_frame_enabled = true;
    s->decoder_traffic_response_enabled = response;
    if (response) {
        s->decoder_traffic_response = next;
    }
    g_free(s->decoder_traffic_frame_description);
    s->decoder_traffic_frame_description = g_strdup(value);
}
/* split-source-end: e0b79600d33594d4 */
/* split-source: 4b8be65b2d968795 */


void msm5xxx_poc_set_decoder_traffic_frame(Object *obj, const char *value,
                                                Error **errp)
{
    msm5xxx_poc_set_decoder_traffic_data(obj, value, false, errp);
}
/* split-source-end: 4b8be65b2d968795 */
/* split-source: 572df9d877ba675a */


void msm5xxx_poc_set_decoder_traffic_response(Object *obj, const char *value,
                                                   Error **errp)
{
    msm5xxx_poc_set_decoder_traffic_data(obj, value, true, errp);
}
/* split-source-end: 572df9d877ba675a */
/* split-source: b837aa0f7a24e57e */


char *msm5xxx_poc_get_traffic_service_source(Object *obj, Error **errp)
{
    return g_strdup(MSM5XXX_POC_MACHINE(obj)->traffic_service_description);
}
/* split-source-end: b837aa0f7a24e57e */
/* split-source: 8d2d566bf8e83341 */


void msm5xxx_poc_set_traffic_service_source(Object *obj, const char *value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    g_auto(GStrv) fields = g_strsplit(value ? value : "", ":", -1);
    uint32_t route[4];
    unsigned i;
    if (s->msm.name || s->decoder_traffic_frame_enabled ||
        s->traffic_service_enabled || g_strv_length(fields) != 4) {
        error_setg(errp, "traffic-service-source needs an exclusive four-field profile before init");
        return;
    }
    for (i = 0; i < 4; i++) {
        const char *end;
        uint64_t number;
        if (!fields[i][0] || !g_ascii_isxdigit(fields[i][0]) ||
            qemu_strtou64(fields[i], &end, 16, &number) || *end ||
            number > UINT32_MAX || (i < 3 && (number & 1))) {
            error_setg(errp, "invalid traffic-service-source address");
            return;
        }
        route[i] = number;
    }
    memcpy(s->traffic_service_route, route, sizeof(route));
    s->traffic_service_enabled = s->decoder_traffic_response_enabled = true;
    s->traffic_service_description = g_strdup(value);
}
/* split-source-end: 8d2d566bf8e83341 */
/* split-source: 651693d653259dce */


char *msm5xxx_poc_get_virtual_service(Object *obj, Error **errp)
{
    return g_strdup(MSM5XXX_POC_MACHINE(obj)->virtual_service_off ? "off" : "on");
}
/* split-source-end: 651693d653259dce */
/* split-source: 33a81e305f5a1d52 */


void msm5xxx_poc_set_virtual_service(Object *obj, const char *value,
                                             Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    if (!s->search2_virtual && !s->legacy_decoder_enabled &&
        !s->decoder_register_model) {
        error_setg(errp, "virtual service is not configured");
        return;
    }
    if (!strcmp(value, "off")) {
        if (!s->virtual_service_off) {
            s->virtual_service_energy = s->search2_peak_energy;
            s->search2_peak_energy = 0;
            s->virtual_service_off = true;
            msm5xxx_poc_decoder_register_service(s, false);
        }
    } else if (!strcmp(value, "on")) {
        if (s->virtual_service_off) {
            s->search2_peak_energy = s->virtual_service_energy;
            s->virtual_service_off = false;
            msm5xxx_poc_decoder_register_service(s, true);
        }
    } else {
        error_setg(errp, "virtual-service requires on or off");
    }
}
/* split-source-end: 33a81e305f5a1d52 */
/* split-source: a21effd621518eb8 */


char *msm5xxx_poc_get_legacy_cdma(Object *obj, Error **errp)
{
    return g_strdup(MSM5XXX_POC_MACHINE(obj)->legacy_cdma ? "on" : "off");
}
/* split-source-end: a21effd621518eb8 */
/* split-source: a7be24bb6c52a685 */


void msm5xxx_poc_set_legacy_cdma(Object *obj, const char *value,
                                        Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (!strcmp(value, "on")) {
        s->legacy_cdma = true;
    } else if (!strcmp(value, "off")) {
        s->legacy_cdma = false;
    } else {
        error_setg(errp, "legacy-cdma requires on or off");
    }
}
/* split-source-end: a7be24bb6c52a685 */
/* split-source: dddf588a51741ffb */


char *msm5xxx_poc_get_legacy_search(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    return g_strdup_printf("%x:%x:%x:%x:%x", s->search2_pilot_phase,
                           s->search2_peak_energy, s->legacy_masks_i,
                           s->legacy_masks_q, s->legacy_cell_channel);
}
/* split-source-end: dddf588a51741ffb */
/* split-source: b1591fe9846ab325 */


void msm5xxx_poc_set_legacy_search(Object *obj, const char *value,
                                          Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned phase, energy, masks_i, masks_q, channel;
    int end = -1;

    if (sscanf(value, "%x:%x:%x:%x:%x%n", &phase, &energy, &masks_i,
               &masks_q, &channel, &end) != 5 || end < 0 || value[end] ||
        phase > 0x3ffff || energy > 0xffff || !masks_i || !masks_q ||
        channel > 1199) {
        error_setg(errp, "legacy-search requires PHASE:ENERGY:MASK_I:MASK_Q:CHANNEL");
        return;
    }
    s->search2_pilot_phase = phase;
    s->search2_peak_energy = energy;
    s->legacy_masks_i = masks_i;
    s->legacy_masks_q = masks_q;
    s->legacy_cell_channel = channel;
}
/* split-source-end: b1591fe9846ab325 */
/* split-source: b98181b462664838 */


char *msm5xxx_poc_get_legacy_profile(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    return s->legacy_profile_enabled ? g_strdup_printf(
        "%x:%x:%x:%x:%x:%x:%x:%x:%x", s->legacy_profile[0],
        s->legacy_profile[1], s->legacy_profile[2], s->legacy_profile[3],
        s->legacy_profile[4], s->legacy_profile[5], s->legacy_profile[6],
        s->legacy_profile[7], s->legacy_profile[8]) : g_strdup("");
}
/* split-source-end: b98181b462664838 */
/* split-source: 91265f9a8c1cb4d7 */


void msm5xxx_poc_set_legacy_profile(Object *obj, const char *value,
                                           Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    g_auto(GStrv) fields = g_strsplit(value ? value : "", ":", -1);
    uint32_t parsed[9];
    unsigned i;

    if (s->legacy_profile_enabled || g_strv_length(fields) != 9) {
        error_setg(errp, "legacy-profile requires nine signature fields");
        return;
    }
    for (i = 0; i < G_N_ELEMENTS(parsed); i++) {
        uint64_t number;
        const char *end;
        if (!fields[i][0] || qemu_strtou64(fields[i], &end, 16, &number) ||
            *end || number > UINT32_MAX ||
            (i != 7 && (number >= 0x10000000 || (number & 1)))) {
            error_setg(errp, "invalid legacy-profile field");
            return;
        }
        parsed[i] = number;
    }
    /* Zero PLL width selects the indexed result consumer and low writer. */
    if (parsed[7] != 0 && parsed[7] != 22 && parsed[7] != 24 && parsed[7] != 0x118) {
        error_setg(errp, "legacy-profile requires a supported PLL encoding");
        return;
    }
    memcpy(s->legacy_profile, parsed, sizeof(parsed));
    s->legacy_profile_enabled = true;
}
/* split-source-end: 91265f9a8c1cb4d7 */
/* split-source: f08a8e6456b5ea3e */


static bool msm5xxx_poc_legacy_packet(const char *hex, uint8_t *out,
                                       size_t maximum, uint8_t *length)
{
    size_t i, n = strlen(hex);

    if ((n & 1) || n < 10 || n / 2 > maximum) {
        return false;
    }
    for (i = 0; i < n / 2; i++) {
        int hi = g_ascii_xdigit_value(hex[i * 2]);
        int lo = g_ascii_xdigit_value(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = (hi << 4) | lo;
    }
    *length = n / 2;
    return out[0] == *length;
}
/* split-source-end: f08a8e6456b5ea3e */
/* split-source: 965d9e1c32e8ef94 */


char *msm5xxx_poc_get_legacy_decoder(Object *obj, Error **errp)
{
    return g_strdup(MSM5XXX_POC_MACHINE(obj)->legacy_decoder_description);
}
/* split-source-end: 965d9e1c32e8ef94 */
/* split-source: 6c183a376491d7a7 */


void msm5xxx_poc_set_legacy_decoder(Object *obj, const char *value,
                                            Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    g_auto(GStrv) fields = g_strsplit(value ? value : "", ":", -1);
    uint8_t sync[26], sync_length, paging[4][MSM5XXX_PAGING_MAX_BYTES] = {{0}};
    uint8_t lengths[4];
    uint16_t sync_words[8], paging_words[14];
    uint64_t epoch;
    const char *end;
    unsigned i;

    if (g_strv_length(fields) != 6 ||
        qemu_strtou64(fields[0], &end, 16, &epoch) || *end ||
        epoch >= (UINT64_C(1) << 36) ||
        !msm5xxx_poc_legacy_packet(fields[1], sync, sizeof(sync), &sync_length) ||
        sync_length != sizeof(sync) || sync[1] != 1 ||
        !msm5xxx_sync_frame(sync, sync_length, 0, sync_words)) {
        error_setg(errp, "legacy-decoder requires epoch and a valid Sync packet");
        return;
    }
    for (i = 0; i < 4; i++) {
        if (!msm5xxx_poc_legacy_packet(fields[i + 2], paging[i],
                                       sizeof(paging[i]), &lengths[i]) ||
            paging[i][1] != (i == 2 ? 14 : i + 1)) {
            error_setg(errp, "legacy-decoder requires four paging packets");
            return;
        }
    }
    if (!msm5xxx_paging_decoder_frame(paging, lengths, 0, 0, paging_words)) {
        error_setg(errp, "legacy-decoder paging CRC is invalid");
        return;
    }
    /* Live clock changes preserve the serving cell and paging configuration. */
    if (s->legacy_decoder_enabled &&
        (memcmp(s->legacy_sync, sync, 9) ||
         ((s->legacy_sync[20] ^ sync[20]) & 7) ||
         s->legacy_sync[21] != sync[21] ||
         ((s->legacy_sync[22] ^ sync[22]) & 0xc0) ||
         memcmp(s->legacy_paging, paging, sizeof(paging)) ||
         memcmp(s->legacy_paging_lengths, lengths, sizeof(lengths)))) {
        error_setg(errp, "legacy-decoder live updates may only change the clock");
        return;
    }
    memcpy(s->legacy_sync, sync, sizeof(sync));
    memcpy(s->legacy_paging, paging, sizeof(paging));
    memcpy(s->legacy_paging_lengths, lengths, sizeof(lengths));
    s->legacy_epoch = msm5xxx_sync_clock_epoch(epoch, s->legacy_frame);
    s->legacy_decoder_enabled = true;
    g_free(s->legacy_decoder_description);
    s->legacy_decoder_description = g_strdup(value);
}
/* split-source-end: 6c183a376491d7a7 */
/* split-source: 9ce0de97be6016ff */


char *msm5xxx_poc_get_searcher_register_access_summary(Object *obj,
                                                       Error **errp)
{
    static const char *const names[] = {"search1", "search2", "fingers"};
    static const unsigned bases[] = {0x03000000, 0x03000800, 0x03000060};
    static const unsigned lengths[] = {0x50, 0x1c, 0x88};
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    GString *out = g_string_new("{");
    unsigned block, offset, width;

    for (block = 0; block < G_N_ELEMENTS(names); block++) {
        bool first = true;

        if (block) {
            g_string_append_c(out, ',');
        }
        g_string_append_printf(out, "\"%s\":[", names[block]);
        for (offset = 0; offset < lengths[block]; offset++) {
            MSM5xxxPOCRegisterAccess *access =
                &s->searcher_register_access[block][offset];
            bool used = false;

            for (width = 0; width < 4; width++) {
                used |= access->reads[width] || access->writes[width];
            }
            if (!used) {
                continue;
            }
            if (!first) {
                g_string_append_c(out, ',');
            }
            first = false;
            g_string_append_printf(out,
                                   "{\"address\":\"0x%08x\",\"reads\":[",
                                   bases[block] + offset);
            for (width = 0; width < 4; width++) {
                if (width) {
                    g_string_append_c(out, ',');
                }
                g_string_append_printf(out, "%" G_GUINT64_FORMAT,
                                       access->reads[width]);
            }
            g_string_append(out, "],\"writes\":[");
            for (width = 0; width < 4; width++) {
                if (width) {
                    g_string_append_c(out, ',');
                }
                g_string_append_printf(out, "%" G_GUINT64_FORMAT,
                                       access->writes[width]);
            }
            g_string_append(out, "]}");
        }
        g_string_append_c(out, ']');
    }
    g_string_append_c(out, '}');
    return g_string_free(out, FALSE);
}
/* split-source-end: 9ce0de97be6016ff */
/* split-source: 71e3782741f77ba7 */


char *msm5xxx_poc_get_decoder_register_access_summary(Object *obj,
                                                      Error **errp)
{
    static const unsigned positions[] = {
        0x030000f4, 0x030000f8, 0x030000fc
    };
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    GString *out = g_string_new("[");
    unsigned index, width;
    bool first = true;

    for (index = 0; index < G_N_ELEMENTS(s->decoder_register_access); index++) {
        MSM5xxxPOCRegisterAccess *access = &s->decoder_register_access[index];
        unsigned address = index < 0x80 ? 0x03000a00 + index :
                           positions[index - 0x80];
        bool used = false;

        for (width = 0; width < 4; width++) {
            used |= access->reads[width] || access->writes[width];
        }
        if (!used) {
            continue;
        }
        if (!first) {
            g_string_append_c(out, ',');
        }
        first = false;
        g_string_append_printf(out,
                               "{\"address\":\"0x%08x\",\"reads\":[",
                               address);
        for (width = 0; width < 4; width++) {
            if (width) {
                g_string_append_c(out, ',');
            }
            g_string_append_printf(out, "%" G_GUINT64_FORMAT,
                                   access->reads[width]);
        }
        g_string_append(out, "],\"writes\":[");
        for (width = 0; width < 4; width++) {
            if (width) {
                g_string_append_c(out, ',');
            }
            g_string_append_printf(out, "%" G_GUINT64_FORMAT,
                                   access->writes[width]);
        }
        g_string_append(out, "]}");
    }
    g_string_append_c(out, ']');
    return g_string_free(out, FALSE);
}
/* split-source-end: 71e3782741f77ba7 */
/* split-source: da2fd91c9e16c6aa */


bool msm5xxx_poc_get_searcher_register_model(Object *obj, Error **errp)
{
    return MSM5XXX_POC_MACHINE(obj)->searcher_register_model;
}
/* split-source-end: da2fd91c9e16c6aa */
/* split-source: 4f97c808cceae362 */


void msm5xxx_poc_set_searcher_register_model(Object *obj, bool value,
                                             Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (s->msm.name) {
        error_setg(errp, "searcher-register-model must be set before init");
        return;
    }
    s->searcher_register_model = value;
}
/* split-source-end: 4f97c808cceae362 */
/* split-source: 45c0464b184c1ccf */


bool msm5xxx_poc_get_decoder_register_model(Object *obj, Error **errp)
{
    return MSM5XXX_POC_MACHINE(obj)->decoder_register_model;
}
/* split-source-end: 45c0464b184c1ccf */

extern const MemoryRegionOps msm5xxx_poc_legacy_rf_ops;
void msm5xxx_poc_legacy_rf_low_edge(MSM5xxxPOCMachineState *s,
                                         uint16_t old, uint16_t value);
void msm5xxx_poc_legacy_decoder_tick(void *opaque);
void msm5xxx_poc_legacy_roll_tick(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_legacy_decoder_ops;
extern const MemoryRegionOps msm5xxx_poc_legacy_combiner_ops;
extern const MemoryRegionOps msm5xxx_poc_sbi_ops;
void msm5xxx_poc_sbi_a00_reset(void *opaque);
uint64_t msm5xxx_poc_sbi_a80_read(void *opaque, hwaddr offset,
                                        unsigned size);
void msm5xxx_poc_sbi_a80_write(void *opaque, hwaddr offset,
                                     uint64_t value, unsigned size);
extern const MemoryRegionOps msm5xxx_poc_sbi_a00_ops;
extern const MemoryRegionOps msm5xxx_poc_sbi_a80_ops;
extern const MemoryRegionOps msm5xxx_poc_dc0_ops;
void msm5xxx_poc_lcd_trace_write(MSM5xxxPOCMachineState *s,
                                        hwaddr address, uint64_t value,
                                        unsigned size);
void msm5xxx_poc_raw_nand_controller_reset(
    MSM5xxxPOCMachineState *s);
uint64_t msm5xxx_poc_raw_nand_ready_read(
    void *opaque, hwaddr offset, unsigned size);
void msm5xxx_poc_raw_nand_ready_write(
    void *opaque, hwaddr offset, uint64_t value, unsigned size);
extern const MemoryRegionOps msm5xxx_poc_raw_nand_ready_gpio_ops;
const MemoryRegionOps *msm5xxx_poc_raw_nand_ready_ops_for(
    const MSM5xxxPOCMachineState *s);
extern const MemoryRegionOps msm5xxx_poc_raw_nand_command_ops;
extern const MemoryRegionOps msm5xxx_poc_raw_nand_address_ops;
extern const MemoryRegionOps msm5xxx_poc_raw_nand_data_ops;
bool msm5xxx_poc_audio_packet_read(MSM5xxxPOCMachineState *s,
                                         hwaddr address, unsigned size,
                                         uint64_t *value);
bool msm5xxx_poc_audio_packet_write(MSM5xxxPOCMachineState *s,
                                          hwaddr address, uint64_t value,
                                          unsigned size);
extern const MemoryRegionOps msm5xxx_poc_audio_packet_ops;
extern const MemoryRegionOps msm5xxx_poc_lcd029_ops;
char *msm5xxx_poc_get_lcd029(Object *obj, Error **errp);
void msm5xxx_poc_set_lcd029(Object *obj, const char *value, Error **errp);
extern const MemoryRegionOps msm5xxx_poc_lcd_aperture_ops;
int msm5xxx_poc_ma5_shared_lcd_port(const MSM5xxxPOCMachineState *s);
extern const MemoryRegionOps msm5xxx_poc_ma5_shared_lcd_ops;
bool msm5xxx_poc_intel_adjacent_valid(const MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_sharp_boot_block(const MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_sharp_primary_valid(const MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_amd_mapping_valid(const MSM5xxxPOCMachineState *s,
                                         uint64_t ram_size);
bool msm5xxx_poc_direct_lcd_audio_conflict(const MSM5xxxPOCMachineState *s);
void msm5xxx_poc_direct_lcd_reset(MSM5xxxPOCMachineState *s);
extern const MemoryRegionOps msm5xxx_poc_direct_lcd_ops;
extern const MemoryRegionOps msm5xxx_poc_direct_lcd_control_ops;
extern const MemoryRegionOps msm5xxx_poc_lcd_ops;
uint64_t msm5xxx_poc_read(void *opaque, hwaddr offset, unsigned size);
void msm5xxx_poc_write(void *opaque, hwaddr offset,
                              uint64_t value, unsigned size);
void msm5xxx_poc_audio_reset(void *opaque);
void msm5xxx_poc_small_nand_poison(MSM5xxxPOCMachineState *s,
                                          const char *operation);
bool msm5xxx_poc_small_nand_sync(MSM5xxxPOCMachineState *s,
                                       uint64_t now);
void msm5xxx_poc_small_nand_arm(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_small_nand_reset(void *opaque);
void msm5xxx_poc_small_nand_init(MachineState *machine,
                                       MSM5xxxPOCMachineState *s, Error **errp);
char *msm5xxx_poc_get_small_nand_state(Object *obj, Error **errp);
char *msm5xxx_poc_get_small_nand(Object *obj, Error **errp);
void msm5xxx_poc_set_small_nand(Object *obj, const char *value,
                                       Error **errp);
char *msm5xxx_poc_get_nand_part(Object *obj, Error **errp);
void msm5xxx_poc_set_nand_part(Object *obj, const char *value, Error **errp);
bool msm5xxx_poc_boot_storage_guest(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_boot_storage_hex(const char *value, uint32_t *out,
                                         unsigned count);
void msm5xxx_poc_boot_keysense_reset(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_boot_keysense_init(MachineState *machine,
                                          MSM5xxxPOCMachineState *s,
                                          Error **errp);
void msm5xxx_poc_boot_contact_init(MachineState *machine,
                                         MSM5xxxPOCMachineState *s,
                                         Error **errp);
char *msm5xxx_poc_get_boot_contact(Object *obj, Error **errp);
void msm5xxx_poc_set_boot_contact(Object *obj, const char *value,
                                        Error **errp);
char *msm5xxx_poc_get_boot_contact_state(Object *obj, Error **errp);
void msm5xxx_poc_gpio_lcd_init(MachineState *machine,
                                      MSM5xxxPOCMachineState *s, Error **errp);
char *msm5xxx_poc_get_gpio_lcd(Object *obj, Error **errp);
void msm5xxx_poc_set_gpio_lcd(Object *obj, const char *value, Error **errp);
char *msm5xxx_poc_get_gpio_lcd_state(Object *obj, Error **errp);
bool msm5xxx_poc_get_gpio728_raster(Object *obj, Error **errp);
void msm5xxx_poc_set_gpio728_raster(Object *obj, bool value, Error **errp);
void msm5xxx_poc_gpio728_raster_init(MachineState *machine,
                                           MSM5xxxPOCMachineState *s);
char *msm5xxx_poc_get_boot_keysense_release(Object *obj, Error **errp);
void msm5xxx_poc_set_boot_keysense_release(Object *obj, const char *value,
                                                 Error **errp);
char *msm5xxx_poc_get_boot_keysense_state(Object *obj, Error **errp);
char *msm5xxx_poc_get_spi_nv_source_geometry(Object *obj, Error **errp);
void msm5xxx_poc_set_spi_nv_source_geometry(Object *obj, const char *value,
                                                  Error **errp);
void msm5xxx_poc_spi_nv_sync(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_spi_nv_reset(void *opaque);
void msm5xxx_poc_spi_nv_init(MachineState *machine,
                                   MSM5xxxPOCMachineState *s, Error **errp);
char *msm5xxx_poc_get_spi_nv_write_ns(Object *obj, Error **errp);
void msm5xxx_poc_set_spi_nv_write_ns(Object *obj, const char *value,
                                          Error **errp);
char *msm5xxx_poc_get_spi_nv_state(Object *obj, Error **errp);
void msm5xxx_poc_protected_reset(void *opaque);
char *msm5xxx_poc_get_protected(Object *obj, Error **errp);
char *msm5xxx_poc_get_protected_stats(Object *obj, Error **errp);
void msm5xxx_poc_set_protected(Object *obj, const char *value, Error **errp);
char *msm5xxx_poc_get_protected_source(Object *obj, Error **errp);
void msm5xxx_poc_set_protected_source(Object *obj, const char *value, Error **errp);
char *msm5xxx_poc_get_protected_bank(Object *obj, Error **errp);
void msm5xxx_poc_set_protected_bank(Object *obj, const char *value,
                                           Error **errp);
void msm5xxx_poc_protected_realize(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_ram_reserved_valid(MSM5xxxPOCMachineState *s);
char *msm5xxx_poc_get_whole_primary_x16(Object *obj, Error **errp);
void msm5xxx_poc_set_whole_primary_x16(Object *obj, const char *value,
                                             Error **errp);
bool msm5xxx_poc_configure_whole_primary(MSM5xxxPOCMachineState *s,
                                               Error **errp);
bool msm5xxx_poc_external_uart_configuration_valid(
    MSM5xxxPOCMachineState *s);
extern const MemoryRegionOps msm5xxx_poc_external_uart_ops;
extern const MemoryRegionOps msm5xxx_poc_indexed_18_ops;
void msm5xxx_poc_indexed_18_reset(void *opaque);
void msm5xxx_poc_external_lcd_18_window_reset(void *opaque);
void msm5xxx_poc_external_lcd_register_reset(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_external_lcd_18_window_ops;
extern const MemoryRegionOps msm5xxx_poc_external_lcd_ops;
uint64_t msm5xxx_poc_gpio_input_merge(MSM5xxxPOCMachineState *s,
                                              hwaddr address, uint64_t value,
                                              unsigned size);
void msm5xxx_poc_gpio_pmic_serial_reset(void *opaque);
void msm5xxx_poc_pmic_control_init(MachineState *machine,
                                         MSM5xxxPOCMachineState *s);
char *msm5xxx_poc_get_pmic_control(Object *obj, Error **errp);
void msm5xxx_poc_set_pmic_control(Object *obj, const char *value, Error **errp);
char *msm5xxx_poc_get_pmic_control_state(Object *obj, Error **errp);
uint64_t msm5xxx_poc_gpio_bank_read(void *opaque, hwaddr offset,
                                           unsigned size);
void msm5xxx_poc_gpio_bank_write(void *opaque, hwaddr offset,
                                        uint64_t value, unsigned size);
extern const MemoryRegionOps msm5xxx_poc_gpio_bank_ops;
extern const MemoryRegionOps msm5xxx_poc_experimental_status_ops;
void msm5xxx_poc_boot_events_irq(MSM5xxxPOCMachineState *s);
uint64_t msm5xxx_poc_boot_rex_ticks(void);
void msm5xxx_poc_boot_rex_expired(void *opaque);
void msm5xxx_poc_boot_rex_schedule(MSM5xxxPOCMachineState *s,
                                          uint32_t value);
void msm5xxx_poc_boot_legacy_reset(void *opaque);
void msm5xxx_poc_boot_legacy_init(MachineState *machine,
                                         MSM5xxxPOCMachineState *s);
void msm5xxx_poc_boot_legacy_map_reset(void *opaque);
void msm5xxx_poc_boot_legacy_map_init(MachineState *machine,
                                             MSM5xxxPOCMachineState *s);
void msm5xxx_poc_mdsp_reset(void *opaque);
void msm5xxx_poc_mdsp_init(MachineState *machine,
                                  MSM5xxxPOCMachineState *s);
extern const MemoryRegionOps msm5xxx_poc_boot_events_ops;
extern const MemoryRegionOps msm5xxx_poc_boot_presence_ops;
extern const MemoryRegionOps msm5xxx_poc_boot_lcd_ops;
extern const MemoryRegionOps msm5xxx_poc_boot_video_ops;
void msm5xxx_poc_boot_nand_reset(void *opaque);
char *msm5xxx_poc_get_mdsp_master(Object *obj, Error **errp);
void msm5xxx_poc_set_mdsp_master(Object *obj, const char *value,
                                        Error **errp);
char *msm5xxx_poc_get_boot_control_windows(Object *obj, Error **errp);
void msm5xxx_poc_set_boot_control_windows(Object *obj, const char *value,
                                          Error **errp);
char *msm5xxx_poc_get_a80_timer_stats(Object *obj, Error **errp);
extern const MemoryRegionOps msm5xxx_poc_boot_keys_ops;
void msm5xxx_poc_boot_control_init(MSM5xxxPOCMachineState *s);
void msm5xxx_poc_boot_nand_init(MachineState *machine,
                                       MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_external_lcd_18_data_configuration_valid(
    MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_matrix_wires_conflict(MSM5xxxPOCMachineState *s);
bool msm5xxx_poc_matrix_wire_board_status_descriptor_valid(
    MSM5xxxPOCMachineState *s, uint64_t ram_start, uint64_t ram_end);
bool msm5xxx_poc_matrix_encoded_conflict(MSM5xxxPOCMachineState *s);
uint32_t msm5xxx_poc_upper_nor_base(const MSM5xxxPOCMachineState *s);
void msm5xxx_poc_init(MachineState *machine);
bool msm5xxx_poc_get_sbi(Object *obj, Error **errp);
bool msm5xxx_poc_get_audio_pcm(Object *obj, Error **errp);
bool msm5xxx_poc_get_tone(Object *obj, Error **errp);
void msm5xxx_poc_set_tone(Object *obj, bool value, Error **errp);
bool msm5xxx_poc_get_tone_log(Object *obj, Error **errp);
void msm5xxx_poc_set_tone_log(Object *obj, bool value, Error **errp);
void msm5xxx_poc_set_audio_pcm(Object *obj, bool value, Error **errp);
bool msm5xxx_poc_get_ma5_pcm_output(Object *obj, Error **errp);
void msm5xxx_poc_set_ma5_pcm_output(Object *obj, bool value, Error **errp);
bool msm5xxx_poc_get_audio_readback(Object *obj, Error **errp);
void msm5xxx_poc_set_audio_readback(Object *obj, bool value, Error **errp);
char *msm5xxx_poc_get_ma5_byte_ns(Object *obj, Error **errp);
void msm5xxx_poc_set_ma5_byte_ns(Object *obj, const char *value,
                                       Error **errp);
char *msm5xxx_poc_get_ma5_clki_hz(Object *obj, Error **errp);
void msm5xxx_poc_set_ma5_clki_hz(Object *obj, const char *value,
                                      Error **errp);
char *msm5xxx_poc_get_ma5_target_rate_hz(Object *obj, Error **errp);
void msm5xxx_poc_set_ma5_target_rate_hz(Object *obj, const char *value,
                                               Error **errp);
char *msm5xxx_poc_get_ma5_irq_route(Object *obj, Error **errp);
void msm5xxx_poc_set_ma5_irq_route(Object *obj, const char *value,
                                         Error **errp);
char *msm5xxx_poc_get_ma3_gpio_irq(Object *obj, Error **errp);
void msm5xxx_poc_set_ma3_gpio_irq(Object *obj, const char *value,
                                          Error **errp);
void msm5xxx_poc_set_audio_packet_sequence(Object *obj, bool value,
                                                Error **errp);
bool msm5xxx_poc_get_audio_packet_clear_pulse(Object *obj, Error **errp);
void msm5xxx_poc_set_audio_packet_clear_pulse(Object *obj, bool value,
                                                   Error **errp);
bool msm5xxx_poc_get_sbi_a00(Object *obj, Error **errp);
void msm5xxx_poc_set_sbi_a00(Object *obj, bool value, Error **errp);
void msm5xxx_poc_set_sbi(Object *obj, bool value, Error **errp);
bool msm5xxx_poc_get_direct_lcd(Object *obj, Error **errp);
void msm5xxx_poc_set_direct_lcd(Object *obj, bool value, Error **errp);
bool msm5xxx_poc_get_upper_x8_nor(Object *obj, Error **errp);
void msm5xxx_poc_set_upper_x8_nor(Object *obj, bool value,
                                         Error **errp);
char *msm5xxx_poc_get_upper_nor_base(Object *obj, Error **errp);
void msm5xxx_poc_set_upper_nor_base(Object *obj, const char *value,
                                           Error **errp);
bool msm5xxx_poc_get_upper_x16_nor(Object *obj, Error **errp);
void msm5xxx_poc_set_upper_x16_nor(Object *obj, bool value,
                                          Error **errp);
bool msm5xxx_poc_get_display_native(Object *obj, Error **errp);
void msm5xxx_poc_set_display_native(Object *obj, bool value, Error **errp);
bool msm5xxx_poc_get_lcd_trace(Object *obj, Error **errp);
void msm5xxx_poc_set_lcd_trace(Object *obj, bool value, Error **errp);
char *msm5xxx_poc_get_lcd_trace_chardev(Object *obj, Error **errp);
void msm5xxx_poc_set_lcd_trace_chardev(Object *obj, const char *value,
                                               Error **errp);
char *msm5xxx_poc_get_input_chardev(Object *obj, Error **errp);
void msm5xxx_poc_set_input_chardev(Object *obj, const char *value,
                                           Error **errp);
char *msm5xxx_poc_get_audio_stream_chardev(Object *obj, Error **errp);
void msm5xxx_poc_set_audio_stream_chardev(Object *obj,
                                                  const char *value,
                                                  Error **errp);
char *msm5xxx_poc_get_fujitsu_x16_nor(Object *obj, Error **errp);
char *msm5xxx_poc_get_primary_x16_nor(Object *obj, Error **errp);
char *msm5xxx_poc_get_record_x16_nor(Object *obj, Error **errp);
char *msm5xxx_poc_get_intel_x16_nor(Object *obj, Error **errp);
char *msm5xxx_poc_get_amd_x16_nor(Object *obj, Error **errp);
char *msm5xxx_poc_get_mapped_primary_x16_nor(Object *obj,
                                                     Error **errp);
char *msm5xxx_poc_get_matrix_input(Object *obj, Error **errp);
char *msm5xxx_poc_get_board_status_input(Object *obj, Error **errp);
char *msm5xxx_poc_get_board_status_peer(Object *obj, Error **errp);
void msm5xxx_poc_set_board_status_peer(Object *obj, const char *value,
                                             Error **errp);
char *msm5xxx_poc_get_board_revision(Object *obj, Error **errp);
void msm5xxx_poc_set_board_revision(Object *obj, const char *value,
                                            Error **errp);
void msm5xxx_poc_set_board_status_input(Object *obj, const char *value,
                                                Error **errp);
char *msm5xxx_poc_get_board_status_descriptor(Object *obj, Error **errp);
void msm5xxx_poc_set_board_status_descriptor(Object *obj,
                                                      const char *value,
                                                      Error **errp);
char *msm5xxx_poc_get_audio_aperture(Object *obj, Error **errp);
void msm5xxx_poc_set_audio_aperture(Object *obj, const char *value,
                                            Error **errp);
char *msm5xxx_poc_get_audio_irq_route(Object *obj, Error **errp);
void msm5xxx_poc_set_audio_irq_route(Object *obj, const char *value,
                                            Error **errp);
void msm5xxx_poc_set_matrix_input(Object *obj, const char *value,
                                          Error **errp);
char *msm5xxx_poc_get_matrix_halfword(Object *obj, Error **errp);
char *msm5xxx_poc_get_matrix_halfword_wires(Object *obj, Error **errp);
char *msm5xxx_poc_get_matrix_halfword_five_wires(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_halfword(Object *obj, const char *value,
                                             Error **errp);
char *msm5xxx_poc_get_matrix_third_port(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_third_port(Object *obj, const char *value,
                                              Error **errp);
char *msm5xxx_poc_get_matrix_key_irq(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_key_irq(Object *obj, const char *value,
                                           Error **errp);
char *msm5xxx_poc_get_matrix_halfword_wire_registers(Object *obj,
                                                         Error **errp);
void msm5xxx_poc_set_matrix_halfword_wire_registers(Object *obj,
    const char *value, Error **errp);
void msm5xxx_poc_set_matrix_halfword_wires(Object *obj,
    const char *value, Error **errp);
void msm5xxx_poc_set_matrix_halfword_five_wires(Object *obj,
    const char *value, Error **errp);
char *msm5xxx_poc_get_matrix_encoded_ports(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_encoded_ports(Object *obj,
                                                  const char *value,
                                                  Error **errp);
char *msm5xxx_poc_get_matrix_contact_input(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_contact_input(Object *obj,
                                                       const char *value,
                                                       Error **errp);
char *msm5xxx_poc_get_matrix_external_wires(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_external_wires(Object *obj,
                                                  const char *value,
                                                  Error **errp);
char *msm5xxx_poc_get_matrix_gpio(Object *obj, Error **errp);
char *msm5xxx_poc_get_matrix_gpio_five_senses(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_gpio_five_senses(Object *obj, const char *value,
                                             Error **errp);
void msm5xxx_poc_set_matrix_gpio(Object *obj, const char *value,
                                       Error **errp);
void msm5xxx_poc_set_fujitsu_x16_nor(Object *obj, const char *value,
                                             Error **errp);
void msm5xxx_poc_set_primary_x16_nor(Object *obj, const char *value,
                                             Error **errp);
void msm5xxx_poc_set_record_x16_nor(Object *obj, const char *value,
                                            Error **errp);
void msm5xxx_poc_set_intel_x16_nor(Object *obj, const char *value,
                                           Error **errp);
char *msm5xxx_poc_get_intel_adjacent_nv(Object *obj, Error **errp);
void msm5xxx_poc_set_intel_adjacent_nv(Object *obj, const char *value,
                                             Error **errp);
char *msm5xxx_poc_get_intel_adjacent_nv16(Object *obj, Error **errp);
void msm5xxx_poc_set_intel_adjacent_nv16(Object *obj, const char *value, Error **errp);
char *msm5xxx_poc_get_sharp_primary_nv(Object *obj, Error **errp);
void msm5xxx_poc_set_sharp_primary_nv(Object *obj, const char *value, Error **errp);
bool msm5xxx_poc_get_amd_adjacent_nv(Object *obj, Error **errp);
void msm5xxx_poc_set_amd_adjacent_nv(Object *obj, bool value, Error **errp);
void msm5xxx_poc_set_amd_x16_nor(Object *obj, const char *value,
                                         Error **errp);
void msm5xxx_poc_set_mapped_primary_x16_nor(Object *obj,
                                                    const char *value,
                                                    Error **errp);
char *msm5xxx_poc_get_rex_irq(Object *obj, Error **errp);
void msm5xxx_poc_set_rex_irq(Object *obj, const char *value,
                                     Error **errp);
char *msm5xxx_poc_get_rex_static_c80(Object *obj, Error **errp);
void msm5xxx_poc_set_rex_static_c80(Object *obj, const char *value,
                                            Error **errp);
char *msm5xxx_poc_get_rex_sv130(Object *obj, Error **errp);
void msm5xxx_poc_set_rex_sv130(Object *obj, const char *value, Error **errp);
char *msm5xxx_poc_get_rex_copied_c80(Object *obj, Error **errp);
void msm5xxx_poc_set_rex_copied_c80(Object *obj, const char *value,
                                          Error **errp);
char *msm5xxx_poc_get_raw_nand_main(Object *obj, Error **errp);
void msm5xxx_poc_set_raw_nand_main(Object *obj, const char *value,
                                           Error **errp);
char *msm5xxx_poc_get_raw_nand_ready(Object *obj, Error **errp);
void msm5xxx_poc_set_raw_nand_ready(Object *obj, const char *value,
                                         Error **errp);
char *msm5xxx_poc_get_eeprom_gpio(Object *obj, Error **errp);
void msm5xxx_poc_set_eeprom_gpio(Object *obj, const char *value,
                                         Error **errp);
void msm5xxx_poc_get_watchdog_register(Object *obj, Visitor *v,
    const char *name, void *opaque, Error **errp);
void msm5xxx_poc_set_watchdog_register(Object *obj, Visitor *v,
    const char *name, void *opaque, Error **errp);
void msm5xxx_poc_get_watchdog_mask(Object *obj, Visitor *v,
    const char *name, void *opaque, Error **errp);
void msm5xxx_poc_set_watchdog_mask(Object *obj, Visitor *v,
    const char *name, void *opaque, Error **errp);
void msm5xxx_poc_get_watchdog_timeout_ms(Object *obj, Visitor *v,
    const char *name, void *opaque, Error **errp);
void msm5xxx_poc_set_watchdog_timeout_ms(Object *obj, Visitor *v,
    const char *name, void *opaque, Error **errp);
char *msm5xxx_poc_get_sbi_battery_input(Object *obj, Error **errp);
void msm5xxx_poc_set_sbi_battery_input(Object *obj, const char *value,
                                            Error **errp);
void msm5xxx_poc_get_board_adc_value(Object *obj, Visitor *v,
                                             const char *name, void *opaque,
                                             Error **errp);
void msm5xxx_poc_set_board_adc_value(Object *obj, Visitor *v,
                                             const char *name, void *opaque,
                                             Error **errp);
void msm5xxx_poc_set_dc0_board_adc_value(Object *obj, Visitor *v,
                                                 const char *name,
                                                 void *opaque, Error **errp);
void msm5xxx_poc_get_dc0_battery_mux(Object *obj, Visitor *v,
                                                 const char *name,
                                                 void *opaque, Error **errp);
void msm5xxx_poc_set_dc0_battery_mux(Object *obj, Visitor *v,
                                                 const char *name,
                                                 void *opaque, Error **errp);
char *msm5xxx_poc_get_memory_profile(Object *obj, Error **errp);
void msm5xxx_poc_set_memory_profile(Object *obj, const char *value,
                                            Error **errp);
char *msm5xxx_poc_get_ram_reserved(Object *obj, Error **errp);
void msm5xxx_poc_set_ram_reserved(Object *obj, const char *value,
                                         Error **errp);
char *msm5xxx_poc_get_searcher_register_inputs(Object *obj, Error **errp);
void msm5xxx_poc_set_searcher_register_inputs(Object *obj, const char *value,
                                               Error **errp);
bool msm5xxx_poc_get_access_response_probe(Object *obj, Error **errp);
void msm5xxx_poc_set_access_response_probe(Object *obj, bool value,
                                                 Error **errp);
char *msm5xxx_poc_get_access_assignment_code(Object *obj, Error **errp);
void msm5xxx_poc_set_access_assignment_code(Object *obj, const char *value,
                                                  Error **errp);
char *msm5xxx_poc_get_tx_init_probe(Object *obj, Error **errp);
void msm5xxx_poc_set_tx_init_probe(Object *obj, const char *value,
                                        Error **errp);
char *msm5xxx_poc_get_decoder_init_probe(Object *obj, Error **errp);
void msm5xxx_poc_set_decoder_init_probe(Object *obj, const char *value,
                                        Error **errp);
char *msm5xxx_poc_get_decoder_sync_source(Object *obj, Error **errp);
void msm5xxx_poc_set_decoder_sync_source(Object *obj, const char *value,
                                               Error **errp);
char *msm5xxx_poc_get_decoder_paging_source(Object *obj, Error **errp);
void msm5xxx_poc_set_decoder_paging_source(Object *obj, const char *value,
                                                 Error **errp);
char *msm5xxx_poc_get_decoder_traffic_source(Object *obj, Error **errp);
void msm5xxx_poc_set_decoder_traffic_source(Object *obj, const char *value,
                                                 Error **errp);
char *msm5xxx_poc_get_decoder_traffic_frame(Object *obj, Error **errp);
void msm5xxx_poc_set_decoder_traffic_frame(Object *obj, const char *value,
                                                Error **errp);
void msm5xxx_poc_set_decoder_traffic_response(Object *obj, const char *value,
                                                   Error **errp);
char *msm5xxx_poc_get_traffic_service_source(Object *obj, Error **errp);
void msm5xxx_poc_set_traffic_service_source(Object *obj, const char *value, Error **errp);
char *msm5xxx_poc_get_virtual_service(Object *obj, Error **errp);
void msm5xxx_poc_set_virtual_service(Object *obj, const char *value,
                                             Error **errp);
char *msm5xxx_poc_get_legacy_cdma(Object *obj, Error **errp);
void msm5xxx_poc_set_legacy_cdma(Object *obj, const char *value,
                                        Error **errp);
char *msm5xxx_poc_get_legacy_search(Object *obj, Error **errp);
void msm5xxx_poc_set_legacy_search(Object *obj, const char *value,
                                          Error **errp);
char *msm5xxx_poc_get_legacy_profile(Object *obj, Error **errp);
void msm5xxx_poc_set_legacy_profile(Object *obj, const char *value,
                                           Error **errp);
char *msm5xxx_poc_get_legacy_decoder(Object *obj, Error **errp);
void msm5xxx_poc_set_legacy_decoder(Object *obj, const char *value,
                                            Error **errp);
char *msm5xxx_poc_get_gpio_input_edge_irq(Object *obj, Error **errp);
void msm5xxx_poc_set_gpio_input_edge_irq(Object *obj, const char *value,
                                           Error **errp);
char *get_verification_pause(Object *obj, Error **errp);
void set_verification_pause(Object *obj, const char *value, Error **errp);
char *get_verification_lcd_pending(Object *obj, Error **errp);
char *msm5xxx_poc_get_searcher_register_access_summary(Object *obj,
                                                       Error **errp);
char *msm5xxx_poc_get_decoder_register_access_summary(Object *obj,
                                                      Error **errp);
void msm5xxx_poc_machine_class_init(ObjectClass *oc, const void *data);
bool msm5xxx_poc_ma3_ram_overlap_profile_valid(
    const MSM5xxxPOCMachineState *s, uint64_t ram_size);
bool msm5xxx_poc_get_audio_packet_sequence(Object *obj, Error **errp);
hwaddr msm5xxx_poc_dmd_program_port_address(MSM5xxxPOCMachineState *s,
                                             unsigned index);
void msm5xxx_poc_dmd_program_reset(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_dmd_program_ops;
void msm5xxx_poc_dmd_5500_complete(void *opaque);
extern const MemoryRegionOps msm5xxx_poc_dmd_5500_start_ops;
extern const MemoryRegionOps msm5xxx_poc_dmd_5500_completion_ops;
extern const MemoryRegionOps msm5xxx_poc_dmd_5500_status_ops;
bool msm5xxx_poc_get_dmd_programming(Object *obj, Error **errp);
void msm5xxx_poc_set_dmd_programming(Object *obj, bool value, Error **errp);
bool msm5xxx_poc_get_dmd_program_readback_760(Object *obj, Error **errp);
void msm5xxx_poc_set_dmd_program_readback_760(Object *obj, bool value,
                                               Error **errp);
bool msm5xxx_poc_get_dmd_5500_device(Object *obj, Error **errp);
void msm5xxx_poc_set_dmd_5500_device(Object *obj, bool value, Error **errp);
void msm5xxx_poc_get_dc0_board_adc_value(Object *obj, Visitor *v,
                                                 const char *name,
                                                 void *opaque, Error **errp);
char *msm5xxx_poc_get_dinor_part(Object *obj, Error **errp);
void msm5xxx_poc_set_dinor_part(Object *obj, const char *value, Error **errp);
char *msm5xxx_poc_get_matrix_halfword_wire_sites(Object *obj, Error **errp);
void msm5xxx_poc_set_matrix_halfword_wire_sites(Object *obj, const char *value, Error **errp);
bool msm5xxx_poc_get_searcher_register_model(Object *obj, Error **errp);
void msm5xxx_poc_set_searcher_register_model(Object *obj, bool value,
                                             Error **errp);
bool msm5xxx_poc_get_decoder_register_model(Object *obj, Error **errp);
void msm5xxx_poc_set_decoder_register_model(Object *obj, bool value,
                                            Error **errp);

void msm5xxx_poc_a80_sync(MSM5xxxPOCMachineState *s);

/* split-source: 627e55319daed45a */


void msm5xxx_poc_set_decoder_register_model(Object *obj, bool value,
                                            Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (s->msm.name) {
        error_setg(errp, "decoder-register-model must be set before init");
        return;
    }
    s->decoder_register_model = value;
}
/* split-source-end: 627e55319daed45a */
