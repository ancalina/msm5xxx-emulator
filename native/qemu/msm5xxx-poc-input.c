#include "msm5xxx-poc-internal.h"

static void msm5xxx_poc_input_stream_write(MSM5xxxPOCMachineState *s);
static uint16_t msm5xxx_poc_halfword_sense(uint16_t backing, uint16_t output,
                                           bool pressed, unsigned row,
                                           unsigned sense);
static bool msm5xxx_poc_mapped_halfword_sense(uint16_t backing, uint16_t output,
                                             uint16_t mask, bool presence,
                                             bool pressed, unsigned row,
                                             unsigned sense, uint16_t *result);
static bool msm5xxx_poc_low5_sense(uint16_t backing, uint16_t output728,
                                    uint16_t output724, bool presence,
                                    bool pressed, unsigned row, unsigned sense,
                                    uint16_t *result);
static bool msm5xxx_poc_kp_low5_sense(uint16_t backing, uint16_t output728,
                                      uint16_t output720,
                                      bool pressed, unsigned row, unsigned sense,
                                      uint16_t *result);
static bool msm5xxx_poc_row734_sense(uint16_t backing, uint16_t enable728,
        uint16_t output734, bool presence, bool boot, bool pressed,
        unsigned row, unsigned sense, uint16_t *result);
static bool msm5xxx_poc_row734_physical_sense(uint16_t backing,
        uint16_t enable728, uint16_t output734, bool pressed,
        unsigned row, unsigned sense, uint16_t *result);
static bool msm5xxx_poc_loop_sense(uint16_t backing, uint16_t output728,
                                  uint16_t output720, bool presence,
                                  bool pressed, unsigned row, unsigned sense,
                                  uint16_t *value);
static uint64_t msm5xxx_poc_sd810_accessory_read(void *opaque, hwaddr offset,
                                                  unsigned size);
static void msm5xxx_poc_sd810_accessory_write(void *opaque, hwaddr offset,
                                               uint64_t value, unsigned size);
static bool msm5xxx_poc_matrix_wire_field_count_valid(unsigned count);
static bool msm5xxx_poc_matrix_wire_site(MSM5xxxPOCMachineState *s,
                                          uint32_t pc);
static uint16_t msm5xxx_poc_matrix_wire_backing_read(
    MSM5xxxPOCMachineState *s, uint32_t address);
static uint64_t msm5xxx_poc_matrix_halfword_backing_read(
    MSM5xxxPOCMachineState *s, hwaddr offset, unsigned size);
static bool msm5xxx_poc_matrix_encoded_read_gate(
    MSM5xxxPOCMachineState *s, hwaddr offset, unsigned size);
static uint16_t msm5xxx_poc_encoded_port_value(
    MSM5xxxPOCMachineState *s, uint32_t pc, uint16_t backing,
    uint32_t descriptor_row, uint32_t descriptor_sense);
static bool msm5xxx_poc_matrix_wire_contact(
    MSM5xxxPOCMachineState *s, uint16_t backing, uint32_t pc,
    uint32_t descriptor_contact, uint32_t descriptor_sense, uint16_t *value);
static uint32_t msm5xxx_poc_matrix_wire_control_register(
    MSM5xxxPOCMachineState *s, unsigned port);
static bool msm5xxx_poc_matrix_wire_outputs_enabled(MSM5xxxPOCMachineState *s);
static bool msm5xxx_poc_matrix_wire_sense(MSM5xxxPOCMachineState *s,
                                         uint16_t backing,
                                         uint16_t *result);
static bool msm5xxx_poc_matrix_wire_boot_contact_shared(MSM5xxxPOCMachineState *s);
static bool msm5xxx_poc_matrix_wire_boot_value(
    MSM5xxxPOCMachineState *s, uint16_t backing, uint32_t pc,
    unsigned size, uint16_t *value);
static uint16_t msm5xxx_poc_row734_u16(uint32_t address);
static uint16_t msm5xxx_poc_matrix_row734_read(MSM5xxxPOCMachineState *s,
                                               uint16_t backing, uint32_t pc);
static uint64_t msm5xxx_poc_matrix_halfword_read(void *opaque, hwaddr offset,
                                                  unsigned size);
static void msm5xxx_poc_matrix_halfword_write(void *opaque, hwaddr offset,
                                               uint64_t value, unsigned size);
static uint64_t msm5xxx_poc_matrix_encoded_row_read(void *opaque,
                                                     hwaddr offset,
                                                     unsigned size);
static void msm5xxx_poc_matrix_encoded_row_write(void *opaque, hwaddr offset,
                                                  uint64_t value,
                                                  unsigned size);
static uint64_t msm5xxx_poc_matrix_input_read(void *opaque, hwaddr offset,
                                               unsigned size);
static void msm5xxx_poc_matrix_input_write(void *opaque, hwaddr offset,
                                            uint64_t value, unsigned size);
static uint64_t msm5xxx_poc_matrix_external_read(void *opaque, hwaddr offset,
                                                unsigned size);
static void msm5xxx_poc_matrix_external_write(void *opaque, hwaddr offset,
                                              uint64_t value, unsigned size);
static void msm5xxx_poc_sd810_fold_edge(MSM5xxxPOCMachineState *s,
                                         unsigned old_level, unsigned new_level);
static void msm5xxx_poc_matrix_key_irq(MSM5xxxPOCMachineState *s);
static bool msm5xxx_poc_sbi_raw_input_guest(MSM5xxxPOCMachineState *s);
static bool msm5xxx_poc_sbi_raw_input_selected(MSM5xxxPOCMachineState *s);
static uint64_t msm5xxx_poc_boot_keysense_read(void *opaque, hwaddr offset,
                                               unsigned size);
static void msm5xxx_poc_boot_keysense_write(void *opaque, hwaddr offset,
                                            uint64_t value, unsigned size);
static uint64_t msm5xxx_poc_boot_contact_read(void *opaque, hwaddr offset,
                                             unsigned size);
static void msm5xxx_poc_boot_contact_write(void *opaque, hwaddr offset,
                                          uint64_t value, unsigned size);
static char *msm5xxx_poc_format_matrix_halfword_wires(
    MSM5xxxPOCMachineState *s);
static void msm5xxx_poc_set_matrix_halfword_wires_common(Object *obj,
    const char *value, bool five_senses, Error **errp);
/* split-source: 316abee7c5e0b7b2 */


gboolean msm5xxx_poc_input_stream_flush(void *unused,
                                                GIOCondition condition,
                                                void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;
    (void)s;
    int written;

    s->matrix_input_ack_watch = 0;
    if (condition & (G_IO_HUP | G_IO_ERR | G_IO_NVAL)) {
        s->matrix_input_host_enabled = false;
        s->matrix_input_ack_length = 0;
        s->matrix_input_ack_offset = 0;
        return G_SOURCE_REMOVE;
    }
    written = qemu_chr_fe_write(
        &s->input_chr,
        s->matrix_input_ack + s->matrix_input_ack_offset,
        s->matrix_input_ack_length - s->matrix_input_ack_offset
    );
    if (written > 0) {
        s->matrix_input_ack_offset += written;
    }
    if (s->matrix_input_ack_offset == s->matrix_input_ack_length) {
        s->matrix_input_ack_length = 0;
        s->matrix_input_ack_offset = 0;
        qemu_chr_fe_accept_input(&s->input_chr);
        return G_SOURCE_REMOVE;
    }
    s->matrix_input_ack_watch = qemu_chr_fe_add_watch(
        &s->input_chr, G_IO_OUT | G_IO_HUP | G_IO_ERR | G_IO_NVAL,
        msm5xxx_poc_input_stream_flush, s
    );
    if (!s->matrix_input_ack_watch) {
        s->matrix_input_host_enabled = false;
        s->matrix_input_ack_length = 0;
        s->matrix_input_ack_offset = 0;
    }
    return G_SOURCE_REMOVE;
}
/* split-source-end: 316abee7c5e0b7b2 */
/* split-source: 17c45e20ea95d187 */


static void msm5xxx_poc_input_stream_write(MSM5xxxPOCMachineState *s)
{
    uint8_t *record = s->matrix_input_ack;

    assert(!s->matrix_input_ack_length);
    memset(record, 0, MSM5XXX_POC_LCD_STREAM_RECORD_SIZE);
    record[0] = MSM5XXX_POC_INPUT_STREAM_TELEMETRY;
    record[1] = s->matrix_input_pressed;

    msm5xxx_poc_backing_write(
        record, 4,
        s->matrix_input_row | (s->matrix_input_sense << 8) |
        (MIN(s->matrix_input_rejections, UINT16_MAX) << 16), 4);
    msm5xxx_poc_backing_write(
        record, 8, s->matrix_input_host_events, 4);
    msm5xxx_poc_backing_write(
        record, 12, s->matrix_input_active_reads, 4);
    s->matrix_input_ack_length = MSM5XXX_POC_LCD_STREAM_RECORD_SIZE;
    s->matrix_input_ack_offset = 0;
    msm5xxx_poc_input_stream_flush(NULL, G_IO_OUT, s);
}
/* split-source-end: 17c45e20ea95d187 */
/* split-source: de0cac4bb43e2052 */


int msm5xxx_poc_host_input_can_read(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;

    return (s->matrix_input_host_enabled || s->board_status_input_enabled) &&
        !s->matrix_input_ack_length ?
        MSM5XXX_POC_HOST_INPUT_SIZE - s->matrix_input_buffer_length : 0;
}
/* split-source-end: de0cac4bb43e2052 */
/* split-source: e906a6e00090d78d */


void msm5xxx_poc_host_input_read(void *opaque, const uint8_t *buf,
                                         int size)
{
    MSM5xxxPOCMachineState *s = opaque;

    while (size > 0) {
        unsigned available = MSM5XXX_POC_HOST_INPUT_SIZE -
            s->matrix_input_buffer_length;
        unsigned consumed = MIN((unsigned)size, available);
        const uint8_t *record;

        memcpy(s->matrix_input_buffer + s->matrix_input_buffer_length,
               buf, consumed);
        s->matrix_input_buffer_length += consumed;
        buf += consumed;
        size -= consumed;
        if (s->matrix_input_buffer_length != MSM5XXX_POC_HOST_INPUT_SIZE) {
            continue;
        }
        record = s->matrix_input_buffer;
        if (record[0] == MSM5XXX_POC_HOST_BOARD_STATUS &&
            s->board_status_input_enabled) {
            bool peer = record[2] == 1 && s->board_status_peer_address;
            unsigned mask = peer ? s->board_status_peer_mask :
                s->board_status_input_mask;

            if ((record[1] & ~mask) || record[2] > 1 ||
                (record[2] == 1 && !peer) || record[3]) {
                if (peer) {
                    s->board_status_peer_rejections++;
                } else {
                    s->board_status_input_rejections++;
                }
            } else if (peer) {
                s->board_status_peer_level = record[1];
                s->board_status_peer_events++;
            } else {
                unsigned old_level = s->board_status_input_level;
                s->board_status_input_level = record[1];
                s->board_status_input_backing =
                    (s->board_status_input_backing & ~s->board_status_input_mask) |
                    s->board_status_input_level;
                s->board_status_input_events++;
                msm5xxx_poc_sd810_fold_edge(s, old_level, record[1]);
            }
            s->matrix_input_buffer_length = 0;
            msm5xxx_poc_board_status_stream_write(s, peer);
            continue;
        }
        if (!s->matrix_input_host_enabled ||
            record[0] != MSM5XXX_POC_HOST_INPUT || record[1] > 1 ||
            (record[1] ? s->matrix_input_pressed :
                         !s->matrix_input_pressed) ||
            (!record[1] && (record[2] || record[3])) ||
            (record[1] &&
             (record[2] == MSM5XXX_POC_HOST_INPUT_SIDEBAND_ROW ?
              (!s->matrix_input_sideband_mask ||
               (s->matrix_input_low5 && !s->matrix_input_contact_precheck[0]) ||
               record[3] != s->matrix_input_sideband_mask) :
              (record[2] >= s->matrix_input_rows ||
               record[3] > ((s->matrix_input_low5 || s->matrix_input_loop ||
                             (s->matrix_input_wires &&
                              s->matrix_input_no_key == 0x1f) ||
                             s->matrix_input_row734 ||
                             s->matrix_input_external_wires ||
                             s->matrix_input_encoded) ? 0x1f : 0x0f) ||
               !(s->matrix_input_sense_bitmap & (1U << record[3])))))) {
            s->matrix_input_rejections++;
        } else {
            s->matrix_input_pressed = record[1];
            if (record[1]) {
                s->matrix_input_row = record[2];
                s->matrix_input_sense = record[3];
                msm5xxx_poc_matrix_key_irq(s);
            }
            s->matrix_input_host_events++;
        }
        s->matrix_input_buffer_length = 0;
        msm5xxx_poc_input_stream_write(s);
    }
}
/* split-source-end: e906a6e00090d78d */
/* split-source: ce3776c120296884 */



char *msm5xxx_poc_get_uart_halfword_console(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    return g_strdup(s->uart_console_halfword_controls ? "3000f0c" : "");
}
/* split-source-end: ce3776c120296884 */
/* split-source: 2bc104c2ce8dcd85 */


void msm5xxx_poc_set_uart_halfword_console(Object *obj,
                                                 const char *value,
                                                 Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (strcmp(value, "3000f0c") || s->uart_console_realized ||
        s->uart_console_enabled) {
        error_setg(errp, "experimental-uart-halfword-console requires 3000f0c before UART configuration");
        return;
    }
    msm5xxx_poc_set_uart_console(obj, "3000f0c:2:ff", errp);
    s->uart_console_halfword_controls = true;
}
/* split-source-end: 2bc104c2ce8dcd85 */
/* split-source: 4d138eb5e9b1fbf3 */


/* Six active-low rows, four active-low sense lines. Other GPIO bits belong
 * to the firmware. This class is explicit opt-in until detector admission. */
static uint16_t msm5xxx_poc_halfword_sense(uint16_t backing, uint16_t output,
                                           bool pressed, unsigned row,
                                           unsigned sense)
{
    unsigned value = 0xf;

    if (pressed && row < 6 &&
        (sense == 0xe || sense == 0xd || sense == 0xb || sense == 7) &&
        !(output & (1U << (row + 8)))) {
        value = sense;
    }
    return (backing & 0xfff0) | value;
}
/* split-source-end: 4d138eb5e9b1fbf3 */
/* split-source: 3dba65cfbdfbf3d0 */


/* Temporary electrical approximation: opt-in active-low selector mapping.
 * Ascending mask bits identify host rows; other GPIO bits stay firmware-owned. */
static bool msm5xxx_poc_mapped_halfword_sense(uint16_t backing, uint16_t output,
                                             uint16_t mask, bool presence,
                                             bool pressed, unsigned row,
                                             unsigned sense, uint16_t *result)
{
    unsigned selected = (~output) & mask;
    unsigned bits = mask;
    unsigned row_bit;

    *result = backing;
    if (!mask || (presence ? selected != mask :
                  !selected || (selected & (selected - 1)))) {
        return false;
    }
    for (unsigned i = 0; i < row && bits; i++) {
        bits &= bits - 1;
    }
    row_bit = bits & -bits;
    if (pressed && (!row_bit ||
        !(sense == 0xe || sense == 0xd || sense == 0xb || sense == 7))) {
        return false;
    }
    *result = (backing & 0xfff0) |
        (pressed && (selected & row_bit) ? sense : 0xf);
    return true;
}
/* split-source-end: 3dba65cfbdfbf3d0 */
/* split-source: 1f37f26326be3846 */


/* Temporary electrical approximation: firmware-qualified low-five-bit
 * no-key/single-key levels, not measured physical idle or clock fidelity.
 * Selector/backing bits outside this input plane remain firmware-owned. */
static bool msm5xxx_poc_low5_sense(uint16_t backing, uint16_t output728,
                                    uint16_t output724, bool presence,
                                    bool pressed, unsigned row, unsigned sense,
                                    uint16_t *result)
{
    unsigned low = output728 & 0x1f;
    unsigned selected;

    *result = backing;
    if (presence) {
        if (low || (output724 & 0x4000)) {
            return false;
        }
        selected = 0x3f; /* All six rows selected for the global sense. */
    } else {
        unsigned remaining;

        selected = (low ^ 0x1f) |
            ((output724 & 0x4000) ? 0 : 0x20);
        /* The row scanner selects its first anchor plus the current row. */
        remaining = selected & (selected - 1);
        if (!selected || (remaining & (remaining - 1))) {
            return false;
        }
    }
    if (pressed && (row >= 6 ||
        !(sense == 30 || sense == 29 || sense == 27 ||
          sense == 23 || sense == 15))) {
        return false;
    }
    *result = (backing & 0xffe0) |
        (pressed && (selected & (1U << row)) ? sense : 0x1f);
    return true;
}
/* split-source-end: 1f37f26326be3846 */
/* split-source: 79f1bc1ef8537907 */


static bool msm5xxx_poc_kp_low5_sense(uint16_t backing, uint16_t output728,
                                      uint16_t output720,
                                      bool pressed, unsigned row, unsigned sense,
                                      uint16_t *result)
{
    unsigned selected = ((~output728 >> 1) & 0xf) |
        ((output720 & 0x400) ? 0 : 0x10) |
        ((output720 & 0x200) ? 0 : 0x20);

    *result = backing;
    if (pressed && (row >= 6 ||
         !(sense == 30 || sense == 29 || sense == 27 ||
           sense == 23 || sense == 15))) {
        return false;
    }
    *result = (backing & 0xffe0) |
        (pressed && (selected & (1U << row)) ? sense : 0x1f);
    return true;
}
/* split-source-end: 79f1bc1ef8537907 */
/* split-source: 1f123924aa062972 */


/* Source-selected high one-hot rows; upper input/control bits stay native.
 * The boot transaction is restricted to the proven released-contact case. */
static bool msm5xxx_poc_row734_sense(uint16_t backing, uint16_t enable728,
        uint16_t output734, bool presence, bool boot, bool pressed,
        unsigned row, unsigned sense, uint16_t *result)
{
    unsigned selected = output734 & 0x9f;
    unsigned row_bit;
    *result = backing;
    if ((enable728 & 0x9f) || (presence && boot) ||
        (pressed && (row >= 6 ||
         !(sense == 30 || sense == 29 || sense == 27 ||
           sense == 23 || sense == 15)))) {
        return false;
    }
    if (boot) {
        if (selected != 0x1f || pressed) {
            return false;
        }
    } else if (presence) {
        if (selected != 0x9f) {
            return false;
        }
    } else if (!selected || (selected & (selected - 1))) {
        return false;
    }
    row_bit = row < 5 ? 1U << row : 0x80;
    *result = (backing & 0xffe0) |
        (pressed && (selected & row_bit) ? sense : 0x1f);
    return true;
}
/* split-source-end: 1f123924aa062972 */
/* split-source: 857f49019f17779e */


/* Physical row734 outputs conduct only while the matching enable728 bit is low. */
static bool msm5xxx_poc_row734_physical_sense(uint16_t backing,
        uint16_t enable728, uint16_t output734, bool pressed,
        unsigned row, unsigned sense, uint16_t *result)
{
    *result = backing;
    if (pressed && (row >= 6 ||
        !(sense == 30 || sense == 29 || sense == 27 ||
          sense == 23 || sense == 15))) {
        return false;
    }
    unsigned row_bit = row < 5 ? 1U << row : 0x80;
    bool selected = (output734 & row_bit) && !(enable728 & row_bit);
    *result = (backing & 0xffe0) | (pressed && selected ? sense : 31);
    return true;
}
/* split-source-end: 857f49019f17779e */
/* split-source: 49c3311391cb0abb */


/* Temporary opt-in electrical approximation, independent of control backing. */
static bool msm5xxx_poc_loop_sense(uint16_t backing, uint16_t output728,
                                  uint16_t output720, bool presence,
                                  bool pressed, unsigned row, unsigned sense,
                                  uint16_t *value)
{
    unsigned low = output728 & 31, selected = 6;
    bool all = presence && low == 0 && !(output720 & 32);

    *value = backing;
    if (!all) {
        if (presence) {
            if (low != 30 || !(output720 & 32)) {
                return false;
            }
            selected = 0;
        } else if (low == 31 && !(output720 & 32)) {
            selected = 5;
        } else if (output720 & 32) {
            for (unsigned i = 0; i < 5; i++) {
                if (low == (31u ^ (1u << i))) {
                    selected = i;
                }
            }
            if (selected == 6) {
                return false;
            }
        } else {
            return false;
        }
    }
    unsigned result = 31;
    if (pressed && row < 6 && (all || row == selected) &&
        (sense == 30 || sense == 29 || sense == 27 || sense == 23)) {
        result = sense;
    }
    *value = (backing & 0xffe0) | result;
    return true;
}
/* split-source-end: 49c3311391cb0abb */
/* split-source: 994f684b24700076 */



bool msm5xxx_poc_loop_status_matches(MSM5xxxPOCMachineState *s)
{
    return s->matrix_input_loop && s->board_status_input_enabled &&
           s->board_status_input_descriptor == s->matrix_input_descriptor &&
           s->board_status_input_address == MSM5XXX_POC_MSM_BASE + 0x720 &&
           s->board_status_input_mask == 0x10;
}
/* split-source-end: 994f684b24700076 */

/* The fold level is one bit of 0x720; the scanner samples only 0x72c. */
bool msm5xxx_poc_sv130_fold_level(MSM5xxxPOCMachineState *s)
{
    return s->matrix_input_sv130_low5 && s->board_status_input_enabled &&
           !s->board_status_input_descriptor &&
           s->board_status_input_address == MSM5XXX_POC_MSM_BASE + 0x720 &&
           s->board_status_input_mask == 1;
}

/* split-source: 1d06255de650f138 */


/* SD810 uses a separate active-low hands-free accessory contact on the
 * GPIO output/input halfword. Preserve the output latch on writes; project
 * the disconnected contact only on guest halfword reads after the firmware
 * has initialized its port descriptor. */
static uint64_t msm5xxx_poc_sd810_accessory_read(void *opaque, hwaddr offset,
                                                  unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint64_t value = msm5xxx_poc_backing_read(memory_region_get_ram_ptr(&s->msm),
                                               0x724 + offset, size);
    CPUState *cpu = current_cpu;

    if (!offset && size == 2 && qemu_in_vcpu_thread() && cpu == CPU(s->cpu) &&
        cpu->running && cpu->neg.can_do_io &&
        msm5xxx_poc_guest_u32(s->board_status_input_descriptor + 0x14) ==
            MSM5XXX_POC_MSM_BASE + 0x724) {
        value |= 0x400;
    }
    return value;
}
/* split-source-end: 1d06255de650f138 */
/* split-source: 9528dd1cdce2379b */


static void msm5xxx_poc_sd810_accessory_write(void *opaque, hwaddr offset,
                                               uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    msm5xxx_poc_backing_write(memory_region_get_ram_ptr(&s->msm),
                              0x724 + offset, value, size);
}
/* split-source-end: 9528dd1cdce2379b */
/* split-source: 0042fcae855e47da */


const MemoryRegionOps msm5xxx_poc_sd810_accessory_ops = {
    .read = msm5xxx_poc_sd810_accessory_read,
    .write = msm5xxx_poc_sd810_accessory_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 2,
    .impl.min_access_size = 1,
    .impl.max_access_size = 2,
};
/* split-source-end: 0042fcae855e47da */
/* split-source: f847cf10d9deeb81 */



/* Mapped halfword and distributed byte overlays retain the effective EEPROM
 * GPIO owner. Legacy classes keep their original backing and write behavior. */
uint64_t msm5xxx_poc_halfword_backing_read(MSM5xxxPOCMachineState *s,
                                                 hwaddr offset, unsigned size)
{
    uint64_t address = MSM5XXX_POC_MSM_BASE + offset;

    if ((s->matrix_input_row_mask || s->matrix_input_gpio ||
         s->matrix_input_wires || s->matrix_input_loop ||
         s->matrix_input_encoded) &&
        s->eeprom_gpio_enabled &&
        address >= s->eeprom_gpio_base &&
        address + size <= (uint64_t)s->eeprom_gpio_base +
                          MSM5XXX_POC_EEPROM_GPIO_SIZE) {
        return msm5xxx_poc_eeprom_gpio_read(s,
            address - s->eeprom_gpio_base, size);
    }
    return msm5xxx_poc_backing_read(memory_region_get_ram_ptr(&s->msm),
                                   offset, size);
}
/* split-source-end: f847cf10d9deeb81 */
/* split-source: 3b2c318f49baa47f */


void msm5xxx_poc_halfword_backing_write(MSM5xxxPOCMachineState *s,
                                               hwaddr offset, uint64_t value,
                                               unsigned size)
{
    uint64_t address = MSM5XXX_POC_MSM_BASE + offset;

    if ((s->matrix_input_row_mask || s->matrix_input_gpio ||
         s->matrix_input_wires || s->matrix_input_loop ||
         s->matrix_input_encoded) &&
        s->eeprom_gpio_enabled &&
        address >= s->eeprom_gpio_base &&
        address + size <= (uint64_t)s->eeprom_gpio_base +
                          MSM5XXX_POC_EEPROM_GPIO_SIZE) {
        msm5xxx_poc_eeprom_gpio_write(s,
            address - s->eeprom_gpio_base, value, size);
        return;
    }
    msm5xxx_poc_backing_write(memory_region_get_ram_ptr(&s->msm),
                              offset, value, size);
}
/* split-source-end: 3b2c318f49baa47f */
/* split-source: fc56cf9447424d43 */


uint32_t msm5xxx_poc_matrix_wire_register(uint32_t port)
{
    if (port == MSM5XXX_POC_MSM_BASE + 0x674) {
        return MSM5XXX_POC_MSM_BASE + 0x66c;
    }
    if (port == MSM5XXX_POC_MSM_BASE + 0x734) {
        return MSM5XXX_POC_MSM_BASE + 0x72c;
    }
    if (port >= MSM5XXX_POC_MSM_BASE + 0x660 &&
        port <= MSM5XXX_POC_MSM_BASE + 0x668 && !(port & 3)) {
        return MSM5XXX_POC_MSM_BASE + 0x66c;
    }
    if (port >= MSM5XXX_POC_MSM_BASE + 0x720 &&
        port <= MSM5XXX_POC_MSM_BASE + 0x728 && !(port & 3)) {
        return MSM5XXX_POC_MSM_BASE + 0x72c;
    }
    return 0;
}
/* split-source-end: fc56cf9447424d43 */
/* split-source: 25f9712af65423d9 */


static bool msm5xxx_poc_matrix_wire_field_count_valid(unsigned count)
{
    return count >= 7 && count <= 13 && (count & 1);
}
/* split-source-end: 25f9712af65423d9 */
/* split-source: 140e704224b58d59 */


static bool msm5xxx_poc_matrix_wire_site(MSM5xxxPOCMachineState *s,
                                          uint32_t pc)
{
    for (unsigned i = 0; i < s->matrix_input_wire_site_count; i++) {
        if (s->matrix_input_wire_sites[i] == pc) {
            return true;
        }
    }
    return false;
}
/* split-source-end: 140e704224b58d59 */
/* split-source: 86d62183c48da155 */


uint32_t msm5xxx_poc_matrix_wire_registers(uint32_t port0,
                                                   uint32_t port1)
{
    uint32_t sense = msm5xxx_poc_matrix_wire_register(port0);

    if (!sense || (port1 && msm5xxx_poc_matrix_wire_register(port1) != sense)) {
        return 0;
    }
    return sense;
}
/* split-source-end: 86d62183c48da155 */
/* split-source: 46c0fc0347104948 */


static uint16_t msm5xxx_poc_matrix_wire_backing_read(
    MSM5xxxPOCMachineState *s, uint32_t address)
{
    uint16_t value = msm5xxx_poc_halfword_backing_read(
        s, address - MSM5XXX_POC_MSM_BASE, 2);

    if (s->board_status_input_enabled &&
        s->board_status_input_address >= address &&
        s->board_status_input_address < address + 2) {
        unsigned shift = (s->board_status_input_address - address) * 8;
        uint16_t mask = s->board_status_input_mask << shift;
        value = (value & ~mask) |
                ((uint16_t)s->board_status_input_backing << shift & mask);
    }
    if (s->board_status_peer_address >= address &&
        s->board_status_peer_address < address + 2) {
        unsigned shift = (s->board_status_peer_address - address) * 8;
        uint16_t mask = s->board_status_peer_mask << shift;
        value = (value & ~mask) |
                ((uint16_t)s->board_status_peer_level << shift & mask);
    }
    return value;
}
/* split-source-end: 46c0fc0347104948 */
/* split-source: c881673ba3ff50f5 */


/* Source-qualified matrix reads own the sense bits while ordinary reads
 * retain the independent board contact. Both use the same GPIO backing. */
bool msm5xxx_poc_matrix_wire_board_shared(MSM5xxxPOCMachineState *s)
{
    return s->matrix_input_wires && s->board_status_input_enabled &&
        !s->board_status_input_descriptor &&
        s->board_status_input_address == s->matrix_input_address &&
        s->board_status_input_mask &&
        (!(s->board_status_input_mask & ~(unsigned)s->matrix_input_no_key) ||
         (!(s->board_status_input_mask & s->matrix_input_no_key) &&
          !(s->experimental_matrix_contact_enabled &&
            (s->board_status_input_mask & 0x10))));
}
/* split-source-end: c881673ba3ff50f5 */
/* split-source: 72b0c613f34bb5ae */


static uint64_t msm5xxx_poc_matrix_halfword_backing_read(
    MSM5xxxPOCMachineState *s, hwaddr offset, unsigned size)
{
    uint32_t address = s->matrix_input_wires ? s->matrix_input_address :
                       MSM5XXX_POC_MSM_BASE + 0x72c;

    uint64_t value = msm5xxx_poc_halfword_backing_read(
        s, address - MSM5XXX_POC_MSM_BASE + offset, size);

    if (msm5xxx_poc_matrix_wire_board_shared(s) && !offset && size <= 2) {
        value = (value & ~(uint64_t)s->board_status_input_mask) |
                (s->board_status_input_backing & s->board_status_input_mask);
    }
    return value;
}
/* split-source-end: 72b0c613f34bb5ae */
/* split-source: 4b8feb056f43c8b3 */


static bool msm5xxx_poc_matrix_encoded_read_gate(
    MSM5xxxPOCMachineState *s, hwaddr offset, unsigned size)
{
    CPUState *cpu = current_cpu;

    if (offset || size != 2 || !qemu_in_vcpu_thread() ||
        cpu != CPU(s->cpu) || !cpu->running || !cpu->neg.can_do_io ||
        !s->cpu->env.thumb) {
        s->matrix_input_rejections++;
        return false;
    }
    return true;
}
/* split-source-end: 4b8feb056f43c8b3 */
/* split-source: 2cc776edefd64329 */


static uint16_t msm5xxx_poc_encoded_port_value(
    MSM5xxxPOCMachineState *s, uint32_t pc, uint16_t backing,
    uint32_t descriptor_row, uint32_t descriptor_sense)
{
    bool row_site = pc == s->matrix_input_encoded_row_site ||
        (s->matrix_input_encoded_aliases &&
         pc == s->matrix_input_encoded_row_site2);
    bool col_site = pc == s->matrix_input_encoded_col_site ||
        pc == s->matrix_input_encoded_idle_site ||
        (s->matrix_input_encoded_aliases &&
         pc == s->matrix_input_encoded_col_site2);

    bool aux_site = s->matrix_input_encoded_aux_site &&
        pc == s->matrix_input_encoded_aux_site;

    if (!s->matrix_input_encoded || (!row_site && !col_site && !aux_site)) {
        return backing;
    }
    if (descriptor_row != MSM5XXX_POC_MSM_BASE + 0x728 ||
        descriptor_sense != MSM5XXX_POC_MSM_BASE + 0x72c) {
        s->matrix_input_rejections++;
        return backing;
    }
    if (aux_site) {
        return backing | 1U;
    }
    if (row_site) {
        uint16_t row = s->matrix_input_pressed ?
            (uint16_t)(s->matrix_input_row & 7) << 1 : 0x0e;

        /* A separately source-proved active-low contact remains released. */
        return (backing & ~0x0eU) | row |
            (s->matrix_input_encoded_aux_site ? 1U : 0);
    }
    if (s->matrix_input_pressed) {
        s->matrix_input_active_reads++;
    }
    return (backing & ~0x1fU) |
        (s->matrix_input_pressed ? s->matrix_input_sense : 0x1f);
}
/* split-source-end: 2cc776edefd64329 */
/* split-source: 7a0c02aeb9d13f72 */


bool msm5xxx_poc_matrix_contact_site_valid(MSM5xxxPOCMachineState *s)
{
    uint32_t site = s->experimental_matrix_contact_site;

    if (!s->matrix_input_halfword ||
        (!s->matrix_input_wires && !s->matrix_input_row_mask) ||
        (s->matrix_input_wires && s->matrix_input_no_key != 0xf) ||
        s->matrix_input_loop || s->matrix_input_low5 || s->matrix_input_gpio ||
        s->primary_nor_size < 2 || (site & 1) ||
        site > s->primary_nor_size - 2 ||
        site == s->matrix_input_presence_site ||
        site == s->matrix_input_sense_site) {
        return false;
    }
    if (s->matrix_input_wires) {
        if (s->matrix_input_wire_site_count >
            ARRAY_SIZE(s->matrix_input_wire_sites)) {
            return false;
        }
        for (unsigned i = 0; i < s->matrix_input_wire_site_count; i++) {
            if (site == s->matrix_input_wire_sites[i]) {
                return false;
            }
        }
    }
    return true;
}
/* split-source-end: 7a0c02aeb9d13f72 */
/* split-source: 463c9fe7e78d6541 */


static bool msm5xxx_poc_matrix_wire_contact(
    MSM5xxxPOCMachineState *s, uint16_t backing, uint32_t pc,
    uint32_t descriptor_contact, uint32_t descriptor_sense, uint16_t *value)
{
    if (!s->matrix_input_wires || !s->experimental_matrix_contact_enabled ||
        pc != s->experimental_matrix_contact_site) {
        return false;
    }
    *value = backing;
    if (descriptor_contact != s->matrix_input_address ||
        descriptor_sense != s->matrix_input_address) {
        s->matrix_input_rejections++;
        return true;
    }
    *value = (backing & ~0x10U) | s->experimental_matrix_contact_level;
    if (s->matrix_input_pressed &&
        s->matrix_input_row == MSM5XXX_POC_HOST_INPUT_SIDEBAND_ROW) {
        *value &= ~s->matrix_input_sideband_mask;
    }
    return true;
}
/* split-source-end: 463c9fe7e78d6541 */
/* split-source: 31dc37238a148ce0 */


static uint32_t msm5xxx_poc_matrix_wire_control_register(
    MSM5xxxPOCMachineState *s, unsigned port)
{
    uint32_t address = s->matrix_input_wire_port[port];

    if (s->matrix_input_wire_control[port]) {
        return s->matrix_input_wire_control[port];
    }
    return address == MSM5XXX_POC_MSM_BASE + 0x674 ||
           address == MSM5XXX_POC_MSM_BASE + 0x734 ? address - 12 :
                                                   address + 12;
}
/* split-source-end: 31dc37238a148ce0 */
/* split-source: 0c76a60ef7d216b6 */


bool msm5xxx_poc_matrix_wire_registers_valid(MSM5xxxPOCMachineState *s)
{
    uint32_t sense = s->matrix_input_wire_sense_override;

    if (!sense) {
        return !s->matrix_input_wire_control[0] &&
               !s->matrix_input_wire_control[1];
    }
    if (!s->matrix_input_wires ||
        (sense != MSM5XXX_POC_MSM_BASE + 0x66c &&
         sense != MSM5XXX_POC_MSM_BASE + 0x670 &&
         sense != MSM5XXX_POC_MSM_BASE + 0x72c)) {
        return false;
    }
    for (unsigned port = 0; port < 3; port++) {
        uint32_t address = s->matrix_input_wire_port[port];
        uint32_t control = s->matrix_input_wire_control[port];
        uint32_t distance;

        if (!address) {
            if (control) {
                return false;
            }
            continue;
        }
        if (!control) {
            return false;
        }
        distance = address == MSM5XXX_POC_MSM_BASE + 0x674 ||
                   address == MSM5XXX_POC_MSM_BASE + 0x734 ?
                   address - control : control - address;
        if (distance != 12 && distance != 16) {
            return false;
        }
    }
    return true;
}
/* split-source-end: 0c76a60ef7d216b6 */
/* split-source: 3b23779978601b72 */


static bool msm5xxx_poc_matrix_wire_outputs_enabled(MSM5xxxPOCMachineState *s)
{
    /* shortcut: shared input bits belong to the matrix after all declared
     * output rows are enabled; upgrade when GPIO mux/pull controls are modeled. */
    for (unsigned port = 0; port < 3; port++) {
        uint32_t address = s->matrix_input_wire_port[port];
        uint16_t mask = s->matrix_input_wire_mask[port];

        if (!mask || address == MSM5XXX_POC_MSM_BASE + 0x674 ||
            address == MSM5XXX_POC_MSM_BASE + 0x734) {
            continue;
        }
        if ((msm5xxx_poc_matrix_wire_backing_read(s,
                msm5xxx_poc_matrix_wire_control_register(s, port)) & mask) != mask) {
            return false;
        }
    }
    return true;
}
/* split-source-end: 3b23779978601b72 */
/* split-source: 45f95e43017bcace */


static bool msm5xxx_poc_matrix_wire_sense(MSM5xxxPOCMachineState *s,
                                         uint16_t backing,
                                         uint16_t *result)
{
    unsigned row = 0;
    unsigned sense_mask = s->matrix_input_no_key;

    if ((sense_mask != 0xf && sense_mask != 0x1f) ||
        (s->matrix_input_pressed &&
         s->matrix_input_row != MSM5XXX_POC_HOST_INPUT_SIDEBAND_ROW &&
        (s->matrix_input_row >= s->matrix_input_rows ||
         s->matrix_input_sense > sense_mask ||
         !s->matrix_input_sense ||
         ((sense_mask ^ s->matrix_input_sense) &
          ((sense_mask ^ s->matrix_input_sense) - 1)) ||
         s->matrix_input_sense == sense_mask))) {
        return false;
    }
    *result = (backing & ~sense_mask) | sense_mask;
    for (unsigned port = 0; port < 3; port++) {
        uint16_t value;
        uint16_t mask = s->matrix_input_wire_mask[port];

        if (!mask) {
            continue;
        }
        value = msm5xxx_poc_matrix_wire_backing_read(
            s, s->matrix_input_wire_port[port]);
        if (s->matrix_input_wire_port[port] == MSM5XXX_POC_MSM_BASE + 0x734 ||
            s->matrix_input_wire_port[port] == MSM5XXX_POC_MSM_BASE + 0x674) {
            uint16_t drive = msm5xxx_poc_matrix_wire_backing_read(
                s, msm5xxx_poc_matrix_wire_control_register(s, port));

            value = ~(value & ~drive);
        }
        for (unsigned bit = 1; bit <= 0x8000; bit <<= 1) {
            if (mask & bit) {
                if (s->matrix_input_pressed &&
                    row == s->matrix_input_row && !(value & bit)) {
                    *result = (backing & ~sense_mask) | s->matrix_input_sense;
                }
                row++;
            }
        }
    }
    return true;
}
/* split-source-end: 45f95e43017bcace */
/* split-source: b99a3837b9a48291 */


static bool msm5xxx_poc_matrix_wire_boot_contact_shared(MSM5xxxPOCMachineState *s)
{
    uint32_t mask = s->boot_contact_mask;

    return s->matrix_input_wires && s->boot_contact_enabled &&
        s->boot_contact_address == s->matrix_input_address &&
        (s->boot_contact_width == 1 || s->boot_contact_width == 2) &&
        mask && !(mask & (mask - 1)) &&
        !(mask & ~(unsigned)s->matrix_input_no_key) &&
        !msm5xxx_poc_matrix_wire_site(s, s->boot_contact_pc);
}
/* split-source-end: b99a3837b9a48291 */
/* split-source: 929034200c402916 */


static bool msm5xxx_poc_matrix_wire_boot_value(
    MSM5xxxPOCMachineState *s, uint16_t backing, uint32_t pc,
    unsigned size, uint16_t *value)
{
    uint16_t sense;

    if (!msm5xxx_poc_matrix_wire_boot_contact_shared(s) ||
        pc != s->boot_contact_pc || size != s->boot_contact_width) {
        return false;
    }
    *value = backing;
    if (!msm5xxx_poc_matrix_wire_sense(s, backing, &sense)) {
        s->matrix_input_rejections++;
        return true;
    }
    *value = (backing & ~s->boot_contact_mask) | (sense & s->boot_contact_mask);
    s->boot_contact_reads++;
    if ((sense & s->boot_contact_mask) == s->boot_contact_mask) {
        s->boot_contact_releases++;
    }
    return true;
}
/* split-source-end: 929034200c402916 */
/* split-source: f64a8c3a4b7f25dc */


static uint16_t msm5xxx_poc_row734_u16(uint32_t address)
{
    return msm5xxx_poc_guest_u32(address & ~3U) >> ((address & 2) * 8);
}
/* split-source-end: f64a8c3a4b7f25dc */
/* split-source: f677bff6b4d05334 */


void msm5xxx_poc_matrix_row734_reset(MSM5xxxPOCMachineState *s)
{
    s->matrix_row734_boot_seen = false;
    s->matrix_row734_boot_reads = s->matrix_row734_normal_reads = 0;
    s->matrix_row734_reason = 0;
}
/* split-source-end: f677bff6b4d05334 */
/* split-source: 5d448ea06daa893c */


static uint16_t msm5xxx_poc_matrix_row734_read(MSM5xxxPOCMachineState *s,
                                               uint16_t backing, uint32_t pc)
{
    bool presence = pc == s->matrix_input_presence_site ||
                    pc == s->matrix_row734_presence2;
    bool row = pc == s->matrix_input_sense_site ||
               pc == s->matrix_row734_sense2;
    bool boot = pc == s->matrix_row734_boot_site;
    uint8_t *msm = memory_region_get_ram_ptr(&s->msm);
    uint16_t enable = msm5xxx_poc_backing_read(msm, 0x728, 2);
    uint16_t drive = msm5xxx_poc_backing_read(msm, 0x734, 2);
    uint16_t pointer, opcode, value;
    uint32_t pool, descriptor = s->matrix_input_descriptor;
    unsigned reason = 0, reg;

    if (!presence && !row && !boot) {
        return backing;
    }
    if (boot && s->matrix_row734_boot_seen) {
        return backing;
    }
    if (!s->cpu->env.thumb || s->primary_nor_size < 4 ||
        pc < 2 || pc > s->primary_nor_size - 2) {
        reason = 1;
        goto reject;
    }
    pointer = msm5xxx_poc_row734_u16(pc - 2);
    opcode = msm5xxx_poc_row734_u16(pc);
    if (boot) {
        pool = ((pc + 2) & ~3U) + (pointer & 255) * 4;
        if ((pointer & 0xff00) != 0x4800 || opcode != 0x8980 ||
            s->cpu->env.regs[0] != MSM5XXX_POC_MSM_BASE + 0x720 ||
            pool > s->primary_nor_size - 4 ||
            msm5xxx_poc_guest_u32(pool) != MSM5XXX_POC_MSM_BASE + 0x720) {
            reason = 1;
            goto reject;
        }
        if (s->matrix_input_pressed) {
            reason = 5; /* Held boot contacts are not in the admitted transaction. */
            goto reject;
        }
    } else {
        reg = pointer & 7;
        if ((pointer & 0xf800) != 0x6800 || ((pointer >> 6) & 31) != 13 ||
            opcode != (0x8800 | (reg << 3) | reg)) {
            reason = 1;
            goto reject;
        }
        /* A self-overwriting pointer load has no recoverable pre-load base. */
        if (s->cpu->env.regs[reg] != MSM5XXX_POC_MSM_BASE + 0x72c ||
            (((pointer >> 3) & 7) != reg &&
             s->cpu->env.regs[(pointer >> 3) & 7] != descriptor)) {
            reason = 6;
            goto reject;
        }
        if (msm5xxx_poc_guest_u32(descriptor + 4) != MSM5XXX_POC_MSM_BASE + 0x720 ||
            msm5xxx_poc_guest_u32(descriptor + 0x20) != MSM5XXX_POC_MSM_BASE + 0x728 ||
            msm5xxx_poc_guest_u32(descriptor + 0x28) != MSM5XXX_POC_MSM_BASE + 0x734 ||
            msm5xxx_poc_guest_u32(descriptor + 0x34) != MSM5XXX_POC_MSM_BASE + 0x72c) {
            reason = 2;
            goto reject;
        }
        uint32_t row_table = s->matrix_row734_row_tables[
            pc == s->matrix_row734_presence2 || pc == s->matrix_row734_sense2];
        for (unsigned i = 0; i < 6; i++) {
            if (msm5xxx_poc_row734_u16(row_table + i * 2) !=
                (i < 5 ? 1U << i : 0x80)) {
                reason = 7;
                goto reject;
            }
        }
        if (((msm5xxx_poc_row734_u16(descriptor + 0x2c) ^ enable) & 0x9f) ||
            ((msm5xxx_poc_row734_u16(descriptor + 0x2e) ^ drive) & 0x9f)) {
            reason = 3;
            goto reject;
        }
    }
    if (!msm5xxx_poc_row734_sense(backing, enable, drive, presence, boot,
            s->matrix_input_pressed, s->matrix_input_row,
            s->matrix_input_sense, &value)) {
        reason = 4;
        goto reject;
    }
    if (boot) {
        s->matrix_row734_boot_seen = true;
        s->matrix_row734_boot_reads++;
    } else {
        s->matrix_row734_normal_reads++;
    }
    s->matrix_row734_reason = 0;
    return value;
reject:
    s->matrix_row734_reason = reason;
    s->matrix_input_rejections++;
    return backing;
}
/* split-source-end: 5d448ea06daa893c */
/* split-source: 8718edd701fc135e */


static uint64_t msm5xxx_poc_matrix_halfword_read(void *opaque, hwaddr offset,
                                                  unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint64_t backing = msm5xxx_poc_matrix_halfword_backing_read(s, offset,
                                                                 size);
    CPUState *cpu = current_cpu;
    uint32_t pc;

    /* The source-qualified boot contact owns its pin before keypad setup. */
    if (s->matrix_input_wires && !offset && qemu_in_vcpu_thread() &&
        cpu == CPU(s->cpu) && cpu->running && cpu->neg.can_do_io &&
        s->cpu->env.thumb) {
        uint16_t value;

        pc = CPU_GET_CLASS(cpu)->get_pc(cpu) & ~1U;
        if (msm5xxx_poc_matrix_wire_boot_value(s, backing, pc, size, &value)) {
            return value;
        }
    }
    if (s->matrix_input_row734 && !offset && (size == 1 || size == 2)) {
        uint16_t value;
        uint8_t *msm = memory_region_get_ram_ptr(&s->msm);

        /* Keep source/descriptor checks as telemetry; physical pins also serve
         * other readers and arbitrary output/enable combinations. */
        if (size == 2 && qemu_in_vcpu_thread() && cpu && cpu == CPU(s->cpu) &&
            cpu->running && cpu->neg.can_do_io) {
            pc = CPU_GET_CLASS(cpu)->get_pc(cpu) & ~1U;
            msm5xxx_poc_matrix_row734_read(s, backing, pc);
        }
        if (!msm5xxx_poc_row734_physical_sense(backing,
                msm5xxx_poc_backing_read(msm, 0x728, 2),
                msm5xxx_poc_backing_read(msm, 0x734, 2),
                s->matrix_input_pressed, s->matrix_input_row,
                s->matrix_input_sense, &value)) {
            s->matrix_input_rejections++;
            return backing;
        }
        if (s->matrix_input_pressed && (value & 31) != 31) {
            s->matrix_input_active_reads++;
        }
        return value & (size == 1 ? 0xff : 0xffff);
    }
    if (s->matrix_input_wires && s->matrix_input_electrical && !offset &&
        (size == 1 || size == 2)) {
        uint16_t value;

        /* Physical row latches drive the sense plane at every reader. */
        if (s->experimental_matrix_contact_enabled && qemu_in_vcpu_thread() &&
            cpu && cpu == CPU(s->cpu) && cpu->running && cpu->neg.can_do_io &&
            s->cpu->env.thumb) {
            pc = CPU_GET_CLASS(cpu)->get_pc(cpu) & ~1U;
            if (msm5xxx_poc_matrix_wire_contact(s, backing, pc,
                    msm5xxx_poc_guest_u32(s->matrix_input_descriptor + 8),
                    msm5xxx_poc_guest_u32(s->matrix_input_descriptor + 0x34),
                    &value)) {
                backing = value;
            }
        }
        if (!msm5xxx_poc_matrix_wire_outputs_enabled(s)) {
            return backing;
        }
        if (!msm5xxx_poc_matrix_wire_sense(s, backing, &value)) {
            s->matrix_input_rejections++;
            return backing;
        }
        if (s->matrix_input_pressed &&
            (value & s->matrix_input_no_key) != s->matrix_input_no_key) {
            s->matrix_input_active_reads++;
        }
        return value;
    }
    if (s->matrix_input_encoded &&
        !msm5xxx_poc_matrix_encoded_read_gate(s, offset, size)) {
        return backing;
    }
    if (!offset && (size == 1 || size == 2) &&
        s->matrix_input_electrical && s->matrix_input_row_mask == 0x3b03) {
        /* Seven source-declared row pins at GPIO724, four sense pins at
         * GPIO72c. Each column has a pull-up; a closed contact conducts only
         * when its actual row output is low. This also covers all-row scans
         * and arbitrary row combinations, without consulting the CPU. */
        unsigned bits = s->matrix_input_row_mask;
        unsigned row_bit;
        backing |= 0xf;
        if (s->experimental_matrix_contact_enabled) {
            backing = (backing & ~(uint64_t)0x10) |
                s->experimental_matrix_contact_level;
        }
        if (s->matrix_input_pressed && s->matrix_input_row < 7) {
            for (unsigned i = 0; i < s->matrix_input_row; i++) {
                bits &= bits - 1;
            }
            row_bit = bits & -bits;
            if (!(msm5xxx_poc_halfword_backing_read(s, 0x724, 2) & row_bit)) {
                backing = (backing & ~(uint64_t)0xf) | s->matrix_input_sense;
                s->matrix_input_active_reads++;
            }
        }
        return backing;
    }
    if (s->matrix_input_low5 && !s->matrix_input_kp_low5 &&
        !s->matrix_input_sv130_low5 &&
        !s->matrix_input_loop && !offset && (size == 1 || size == 2)) {
        unsigned selected =
            (~msm5xxx_poc_halfword_backing_read(s, 0x728, 2) & 0x1f) |
            ((msm5xxx_poc_halfword_backing_read(s, 0x724, 2) & 0x4000) ?
                0 : 0x20);
        bool sideband = s->matrix_input_pressed &&
            s->matrix_input_row == MSM5XXX_POC_HOST_INPUT_SIDEBAND_ROW &&
            s->matrix_input_contact_precheck[0] &&
            s->matrix_input_sense == 0x10;
        uint16_t value = (backing & 0xffe0) | 0x1f;

        /* Pull-ups and closed contacts are independent of the reader PC,
         * descriptor RAM and whether one, several or no rows are selected. */
        if (s->matrix_input_pressed && !sideband) {
            if (s->matrix_input_row >= 6 ||
                !(s->matrix_input_sense == 30 || s->matrix_input_sense == 29 ||
                  s->matrix_input_sense == 27 || s->matrix_input_sense == 23 ||
                  s->matrix_input_sense == 15)) {
                s->matrix_input_rejections++;
                return backing;
            }
            if (selected & (1U << s->matrix_input_row)) {
                value = (value & 0xffe0) | s->matrix_input_sense;
            }
        }
        if (sideband) {
            value &= ~0x10U;
        }
        if (s->matrix_input_pressed && (value & 31) != 31) {
            s->matrix_input_active_reads++;
        }
        return value;
    }
    if (s->matrix_input_kp_low5 && !offset && (size == 1 || size == 2)) {
        uint16_t value;

        if (!msm5xxx_poc_kp_low5_sense(backing,
                msm5xxx_poc_halfword_backing_read(s, 0x728, 2),
                msm5xxx_poc_halfword_backing_read(s, 0x720, 2),
                s->matrix_input_pressed, s->matrix_input_row,
                s->matrix_input_sense, &value)) {
            s->matrix_input_rejections++;
            return backing;
        }
        if (s->matrix_input_pressed && (value & 31) != 31) {
            s->matrix_input_active_reads++;
        }
        return value;
    }
    if (s->matrix_input_sv130_low5 && !offset && size == 1) {
        /* Byte readers (boot strap checks) see the idle pull-ups. */
        return backing | 0x1f;
    }
    if (offset || size != 2 || !qemu_in_vcpu_thread() ||
        cpu != CPU(s->cpu) || !cpu->running || !cpu->neg.can_do_io) {
        return backing;
    }
    pc = CPU_GET_CLASS(cpu)->get_pc(cpu) & ~1U;
    if (s->matrix_input_encoded) {
        return msm5xxx_poc_encoded_port_value(s, pc, backing,
            msm5xxx_poc_guest_u32(s->matrix_input_descriptor + 0x24),
            msm5xxx_poc_guest_u32(s->matrix_input_descriptor + 0x34));
    }
    if (s->matrix_input_wires) {
        uint16_t value;

        if (!s->cpu->env.thumb) {
            return backing;
        }
        if (msm5xxx_poc_matrix_wire_contact(s, backing, pc,
                msm5xxx_poc_guest_u32(s->matrix_input_descriptor + 8),
                msm5xxx_poc_guest_u32(s->matrix_input_descriptor + 0x34),
                &value)) {
            return value;
        }
        if (!msm5xxx_poc_matrix_wire_site(s, pc)) {
            return backing;
        }
        if (msm5xxx_poc_guest_u32(s->matrix_input_descriptor + 0x34) !=
                s->matrix_input_address) {
            s->matrix_input_rejections++;
            return backing;
        }
        if (!msm5xxx_poc_matrix_wire_sense(s, backing, &value)) {
            s->matrix_input_rejections++;
            return backing;
        }
        if (s->matrix_input_pressed &&
            (value & s->matrix_input_no_key) != s->matrix_input_no_key) {
            s->matrix_input_active_reads++;
        }
        return value;
    }
    if (s->matrix_input_sv130_low5) {
        uint16_t value;
        if (msm5xxx_poc_guest_u32(s->matrix_input_descriptor) !=
                MSM5XXX_POC_MSM_BASE + 0x720 ||
            msm5xxx_poc_guest_u32(s->matrix_input_descriptor + 0x20) !=
                MSM5XXX_POC_MSM_BASE + 0x728 ||
            msm5xxx_poc_guest_u32(s->matrix_input_descriptor + 0x34) !=
                MSM5XXX_POC_MSM_BASE + 0x72c) {
            return backing;
        }
        if (pc == s->matrix_input_contact_site) {
            return backing | 0x10;
        }
        if (pc != s->matrix_input_presence_site &&
            pc != s->matrix_input_sense_site) {
            return backing;
        }
        if (!msm5xxx_poc_low5_sense(backing,
                msm5xxx_poc_halfword_backing_read(s, 0x728, 2),
                (msm5xxx_poc_halfword_backing_read(s, 0x720, 2) & 0x10) ?
                    0x4000 : 0,
                pc == s->matrix_input_presence_site,
                s->matrix_input_pressed, s->matrix_input_row,
                s->matrix_input_sense, &value)) {
            s->matrix_input_rejections++;
            return backing;
        }
        if (s->matrix_input_pressed && (value & 31) != 31) {
            s->matrix_input_active_reads++;
        }
        return value;
    }

    /* Explicit electrical approximation at one descriptor-qualified read only. */
    if (s->experimental_matrix_contact_enabled &&
        pc == s->experimental_matrix_contact_site) {
        if (msm5xxx_poc_guest_u32(s->matrix_input_descriptor + 8) !=
                MSM5XXX_POC_MSM_BASE + 0x72c ||
            msm5xxx_poc_guest_u32(s->matrix_input_descriptor + 0x34) !=
                MSM5XXX_POC_MSM_BASE + 0x72c) {
            s->matrix_input_rejections++;
            return backing;
        }
        return (backing & ~(uint64_t)0x10) |
               s->experimental_matrix_contact_level;
    }
    if (pc != s->matrix_input_presence_site &&
        pc != s->matrix_input_sense_site &&
        (!s->matrix_input_low5 || !s->matrix_input_sense_site2 ||
         pc != s->matrix_input_sense_site2) &&
        (!s->matrix_input_loop || pc != s->matrix_input_contact_site)) {
        return backing;
    }
    if (s->matrix_input_loop) {
        uint16_t value;

        if (msm5xxx_poc_guest_u32(s->matrix_input_descriptor) !=
                MSM5XXX_POC_MSM_BASE + 0x720 ||
            msm5xxx_poc_guest_u32(s->matrix_input_descriptor + 8) !=
                MSM5XXX_POC_MSM_BASE + 0x72c ||
            msm5xxx_poc_guest_u32(s->matrix_input_descriptor + 0x20) !=
                MSM5XXX_POC_MSM_BASE + 0x728 ||
            msm5xxx_poc_guest_u32(s->matrix_input_descriptor + 0x34) !=
                MSM5XXX_POC_MSM_BASE + 0x72c) {
            s->matrix_input_rejections++;
            return backing;
        }
        /* Dedicated contact remains released; no host raw-contact support. */
        if (pc == s->matrix_input_contact_site) {
            return backing | 0x10;
        }
        if (!msm5xxx_poc_loop_sense(backing,
                msm5xxx_poc_halfword_backing_read(s, 0x728, 2),
                msm5xxx_poc_halfword_backing_read(s, 0x720, 2),
                pc == s->matrix_input_presence_site, s->matrix_input_pressed,
                s->matrix_input_row, s->matrix_input_sense, &value)) {
            s->matrix_input_rejections++;
            return backing;
        }
        if (s->matrix_input_pressed && (value & 31) != 31) {
            s->matrix_input_active_reads++;
        }
        return value;
    }
    if (msm5xxx_poc_guest_u32(s->matrix_input_descriptor + 0x10) !=
            MSM5XXX_POC_MSM_BASE + 0x724 ||
        msm5xxx_poc_guest_u32(s->matrix_input_descriptor + 0x34) !=
            MSM5XXX_POC_MSM_BASE + 0x72c) {
        s->matrix_input_rejections++;
        return backing;
    }
    uint16_t value;
    uint16_t output = msm5xxx_poc_halfword_backing_read(s, 0x724, 2);

    if (s->matrix_input_row_mask) {
        if (!msm5xxx_poc_mapped_halfword_sense(backing, output,
                s->matrix_input_row_mask, pc == s->matrix_input_presence_site,
                s->matrix_input_pressed, s->matrix_input_row,
                s->matrix_input_sense, &value)) {
            s->matrix_input_rejections++;
            return backing;
        }
    } else {
        value = msm5xxx_poc_halfword_sense(backing, output,
            s->matrix_input_pressed, s->matrix_input_row, s->matrix_input_sense);
    }
    if (s->matrix_input_pressed && (value & 0xf) != 0xf) {
        s->matrix_input_active_reads++;
    }
    return value;
}
/* split-source-end: 8718edd701fc135e */
/* split-source: 857728a867b7a9f1 */


static void msm5xxx_poc_matrix_halfword_write(void *opaque, hwaddr offset,
                                               uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint32_t address = s->matrix_input_wires ? s->matrix_input_address :
                       MSM5XXX_POC_MSM_BASE + 0x72c;

    if (msm5xxx_poc_matrix_wire_board_shared(s) && !offset && size <= 2) {
        msm5xxx_poc_board_status_input_write(s, 0, value & 0xff, 1);
    }
    msm5xxx_poc_halfword_backing_write(s,
        address - MSM5XXX_POC_MSM_BASE + offset, value, size);
}
/* split-source-end: 857728a867b7a9f1 */
/* split-source: 74e7e9b5d7b4a85c */


static uint64_t msm5xxx_poc_matrix_encoded_row_read(void *opaque,
                                                     hwaddr offset,
                                                     unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint16_t backing = msm5xxx_poc_halfword_backing_read(s, 0x728 + offset,
                                                         size);
    CPUState *cpu = current_cpu;
    uint32_t pc;

    if (!msm5xxx_poc_matrix_encoded_read_gate(s, offset, size)) {
        return backing;
    }
    pc = CPU_GET_CLASS(cpu)->get_pc(cpu) & ~1U;
    return msm5xxx_poc_encoded_port_value(s, pc, backing,
        msm5xxx_poc_guest_u32(s->matrix_input_descriptor + 0x24),
        msm5xxx_poc_guest_u32(s->matrix_input_descriptor + 0x34));
}
/* split-source-end: 74e7e9b5d7b4a85c */
/* split-source: 82b6edfa8da37ffe */


static void msm5xxx_poc_matrix_encoded_row_write(void *opaque, hwaddr offset,
                                                  uint64_t value,
                                                  unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    msm5xxx_poc_halfword_backing_write(s, 0x728 + offset, value, size);
}
/* split-source-end: 82b6edfa8da37ffe */
/* split-source: 17757ea3b778ef8d */


const MemoryRegionOps msm5xxx_poc_matrix_halfword_ops = {
    .read = msm5xxx_poc_matrix_halfword_read,
    .write = msm5xxx_poc_matrix_halfword_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 2,
};
/* split-source-end: 17757ea3b778ef8d */
/* split-source: 03cfab5f86258c78 */


const MemoryRegionOps msm5xxx_poc_matrix_encoded_row_ops = {
    .read = msm5xxx_poc_matrix_encoded_row_read,
    .write = msm5xxx_poc_matrix_encoded_row_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 2,
};
/* split-source-end: 03cfab5f86258c78 */
/* split-source: a65a4355d36b50f7 */


static uint64_t msm5xxx_poc_matrix_input_read(void *opaque, hwaddr offset,
                                               unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    CPUClass *cc = CPU_GET_CLASS(s->cpu);

    if (s->matrix_input_gpio) {
        return msm5xxx_poc_matrix_gpio_read(opaque, offset, size);
    }
    if (offset || size != 1) {
        return 0;
    }
    if (s->matrix_input_pressed &&
        s->matrix_input_row == MSM5XXX_POC_HOST_INPUT_SIDEBAND_ROW) {
        s->matrix_input_active_reads++;
        return s->matrix_input_backing & ~s->matrix_input_sense;
    }
    if (cc->get_pc(CPU(s->cpu)) == s->matrix_input_sense_site + 2) {
        uint8_t sense = s->matrix_input_no_key;

        if (s->matrix_input_pressed &&
            (s->cpu->env.regs[s->matrix_input_row_register] & 0xff) ==
            s->matrix_input_row) {
            sense = s->matrix_input_sense;
            s->matrix_input_active_reads++;
        }
        return (s->matrix_input_backing & 0xf0) | sense;
    }
    return s->matrix_input_backing;
}
/* split-source-end: a65a4355d36b50f7 */
/* split-source: f53a6bd23203f576 */


static void msm5xxx_poc_matrix_input_write(void *opaque, hwaddr offset,
                                            uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (s->matrix_input_gpio) {
        if (!offset && size == 1) {
            msm5xxx_poc_halfword_backing_write(s,
                s->matrix_input_address - MSM5XXX_POC_MSM_BASE, value, 1);
        }
        return;
    }
    if (!offset && size == 1) {
        s->matrix_input_backing = value;
    }
}
/* split-source-end: f53a6bd23203f576 */
/* split-source: 39a4b88851b6d389 */


const MemoryRegionOps msm5xxx_poc_matrix_input_ops = {
    .read = msm5xxx_poc_matrix_input_read,
    .write = msm5xxx_poc_matrix_input_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 1,
};
/* split-source-end: 39a4b88851b6d389 */
/* split-source: 99a06a01ff502068 */


bool msm5xxx_poc_matrix_external_word_address(uint32_t address)
{
    return !(address & 3) && address >= 0x09000000 && address <= 0x09000ffc;
}
/* split-source-end: 99a06a01ff502068 */
/* split-source: bc120f14646f17ad */


static uint64_t msm5xxx_poc_matrix_external_read(void *opaque, hwaddr offset,
                                                unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t *backing = memory_region_get_ram_ptr(&s->external_cs09);
    unsigned sense = s->matrix_input_no_key;
    unsigned row = s->matrix_input_row;
    uint64_t value;

    if (offset > 4 || !size || size > 4 - offset) {
        return 0;
    }
    value = msm5xxx_poc_backing_read(backing,
        s->matrix_input_address - 0x09000000 + offset, size);
    if (offset) {
        return value;
    }
    if (s->matrix_input_pressed && row < s->matrix_input_rows) {
        for (unsigned port = 0; port < 2; port++) {
            unsigned bits = s->matrix_input_wire_mask[port];
            unsigned level = msm5xxx_poc_backing_read(backing,
                s->matrix_input_wire_port[port] - 0x09000000, 4);

            while (bits) {
                unsigned bit = bits & -bits;

                bits &= bits - 1;
                if (row) {
                    row--;
                    continue;
                }
                if (!!(level & bit) == s->matrix_input_external_active_high) {
                    sense = s->matrix_input_sense;
                    if (qemu_in_vcpu_thread() && current_cpu == CPU(s->cpu) &&
                        current_cpu->running && current_cpu->neg.can_do_io) {
                        s->matrix_input_active_reads++;
                    }
                }
                goto selected;
            }
        }
    }
selected:
    return (value & ~(uint64_t)s->matrix_input_no_key) | sense;
}
/* split-source-end: bc120f14646f17ad */
/* split-source: b8772d7887bef854 */


static void msm5xxx_poc_matrix_external_write(void *opaque, hwaddr offset,
                                              uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (offset > 4 || !size || size > 4 - offset) {
        return;
    }
    msm5xxx_poc_backing_write(memory_region_get_ram_ptr(&s->external_cs09),
        s->matrix_input_address - 0x09000000 + offset, value, size);
}
/* split-source-end: b8772d7887bef854 */
/* split-source: eabb3744cceb6e92 */


const MemoryRegionOps msm5xxx_poc_matrix_external_ops = {
    .read = msm5xxx_poc_matrix_external_read,
    .write = msm5xxx_poc_matrix_external_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
};
/* split-source-end: eabb3744cceb6e92 */
/* split-source: e8a1669be0268c46 */


/* The SD810 GPIO0 input is edge triggered. Only project an edge after the
 * guest has installed the proven GPIO callback and parent route. */
static void msm5xxx_poc_sd810_fold_edge(MSM5xxxPOCMachineState *s,
                                         unsigned old_level, unsigned new_level)
{
    uint8_t *msm;
    unsigned enabled, rising;

    if (!s->sd810_fold_irq_enabled || old_level == new_level ||
        !s->rex_irq_c80 || !s->rex_irq_route_active ||
        s->rex_irq_read_consume || s->ma5_irq_configured ||
        msm5xxx_poc_guest_u32(s->sd810_fold_group) != 0x03000c88 ||
        msm5xxx_poc_guest_u32(s->sd810_fold_group + 4) != 0x03000ca4 ||
        msm5xxx_poc_guest_u32(s->sd810_fold_group + 8) != 0x03000cb0 ||
        msm5xxx_poc_guest_u32(s->sd810_fold_vector) != s->sd810_fold_callback ||
        msm5xxx_poc_guest_u32(s->sd810_fold_parent_slot) !=
            s->sd810_fold_parent_handler ||
        !(msm5xxx_poc_guest_u32(s->sd810_fold_group + 0x10) & 1)) {
        return;
    }
    msm = memory_region_get_ram_ptr(&s->msm);
    enabled = msm5xxx_poc_backing_read(msm, 0xca4, 2);
    rising = msm5xxx_poc_backing_read(msm, 0xcb0, 2) & 1;
    if (!(enabled & 1) || rising != !!new_level) {
        return;
    }
    /* GPIO0 child status, W1C at C88. */
    s->rex_irq_backing[8] = msm5xxx_gpio_irq_edge(
        s->rex_irq_backing[8], 1, !!old_level, !!new_level, enabled, rising);
    s->rex_irq_pending[1] |= 0x2000; /* Parent line 29, C84 bit 13. */
    msm5xxx_poc_rex_irq_update(s);
}
/* split-source-end: e8a1669be0268c46 */
/* split-source: 0854838858259d25 */


/* An idle scanner holds every drive low and sleeps until a key closes a
 * sense line. Latch that line only while the guest has its scanner installed;
 * a running scan already samples the contact. */
static void msm5xxx_poc_matrix_key_irq(MSM5xxxPOCMachineState *s)
{
    if (!s->matrix_key_irq_mask || !s->rex_irq_route_active ||
        msm5xxx_poc_guest_u32(s->matrix_key_irq_slot) !=
            s->matrix_key_irq_callback) {
        return;
    }
    s->rex_irq_pending[0] |= s->matrix_key_irq_mask;
    msm5xxx_poc_rex_irq_update(s);
}
/* split-source-end: 0854838858259d25 */
/* split-source: 6ac302118f6fcfab */


bool msm5xxx_poc_sbi_raw_input_valid(MSM5xxxPOCMachineState *s)
{
    return s->sbi_enabled && !s->sbi_bootstrap_only &&
           s->board_adc_value <= UINT8_MAX && s->primary_nor_size >= 2 &&
           s->sbi_raw_input_pc <= s->primary_nor_size - 2;
}
/* split-source-end: 6ac302118f6fcfab */
/* split-source: 3880786556ace20e */


void msm5xxx_poc_sbi_raw_input_reset(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;

    s->sbi_raw_input_last_pc = 0;
    s->sbi_raw_input_reject_reason = NULL;
    if (!s->sbi_raw_input_enabled) {
        return;
    }
    memset(s->sbi_backing, 0, sizeof(s->sbi_backing));
    s->sbi_status = MSM5XXX_POC_SBI_OBSERVING;
    s->sbi_bootstrap_phase = s->sbi_validation_phase = 0;
    s->sbi_control = 0;
    s->sbi_started = s->sbi_read_pending = s->sbi_read_full = false;
    s->sbi_board_adc_phase = 0;
    s->sbi_board_adc_selector = 0;
    s->sbi_board_adc_responses = s->sbi_reads = s->sbi_writes = 0;
}
/* split-source-end: 3880786556ace20e */
/* split-source: 86784121d73bfdc4 */


static bool msm5xxx_poc_sbi_raw_input_guest(MSM5xxxPOCMachineState *s)
{
    CPUState *cpu = CPU(s->cpu);

    return qemu_in_vcpu_thread() && current_cpu == cpu && cpu->running &&
           cpu->neg.can_do_io;
}
/* split-source-end: 86784121d73bfdc4 */
/* split-source: 47ea65ff9a09a4b8 */


static bool msm5xxx_poc_sbi_raw_input_selected(MSM5xxxPOCMachineState *s)
{
    return s->sbi_control == 0x086a &&
           (s->sbi_board_adc_selector & s->sbi_raw_input_mask) ==
               s->sbi_raw_input_value && s->board_adc_value <= UINT8_MAX;
}
/* split-source-end: 47ea65ff9a09a4b8 */
/* split-source: 9be7dd3f138eba61 */


bool msm5xxx_poc_sbi_raw_input_read_allowed(
    MSM5xxxPOCMachineState *s, hwaddr offset, unsigned size)
{
    CPUState *cpu;

    if (s->sbi_status != MSM5XXX_POC_SBI_ACCEPTED) {
        return true;
    }
    if (offset == 0 && size == 2) {
        return true;
    }
    if (offset != 0x0c || size != 2) {
        s->sbi_raw_input_reject_reason = "unsupported-read-register-or-width";
        return false;
    }
    cpu = CPU(s->cpu);
    s->sbi_raw_input_last_pc = CPU_GET_CLASS(cpu)->get_pc(cpu) & ~1U;
    if (!msm5xxx_poc_sbi_raw_input_guest(s) ||
        s->sbi_raw_input_last_pc != s->sbi_raw_input_pc) {
        s->sbi_raw_input_reject_reason = "unowned-data-read";
        return false;
    }
    if (s->sbi_board_adc_phase != 9 || !s->sbi_read_full ||
        !msm5xxx_poc_sbi_raw_input_selected(s)) {
        s->sbi_raw_input_reject_reason = "unvalidated-data-read";
        return false;
    }
    return true;
}
/* split-source-end: 9be7dd3f138eba61 */
/* split-source: 69fd6d4bc1ae421a */


bool msm5xxx_poc_sbi_raw_input_write_allowed(
    MSM5xxxPOCMachineState *s, hwaddr offset, uint64_t value, unsigned size)
{
    if (s->sbi_status != MSM5XXX_POC_SBI_ACCEPTED) {
        return true;
    }
    if ((offset == 0 && size == 1 &&
         (value == 0x45 || value == 0xc5 || value == 0x4a || value == 0xca)) ||
        (offset == 4 && size == 2 &&
         (value == 0x0800 || value == 0x085f || value == 0x086a)) ||
        (offset == 0x10 && size == 1 && value <= 1)) {
        return true;
    }
    if (offset == 0x0c && size == 2 && value <= UINT16_MAX) {
        if (!(value & 0x8000)) {
            return true; /* Transmit words do not fabricate a slave response. */
        }
        if (value == 0x8b00 &&
            (s->sbi_board_adc_phase == 7 || s->sbi_board_adc_phase == 11) &&
            msm5xxx_poc_sbi_raw_input_selected(s)) {
            return true;
        }
        s->sbi_raw_input_reject_reason = "unvalidated-read-request";
        return false;
    }
    s->sbi_raw_input_reject_reason = "unsupported-write-register-width-or-mode";
    return false;
}
/* split-source-end: 69fd6d4bc1ae421a */
/* split-source: 5ae3494368ca1a0c */


bool msm5xxx_poc_sbi_raw_input_peek(MSM5xxxPOCMachineState *s,
                                          hwaddr offset, unsigned size,
                                          uint64_t *value)
{
    if (msm5xxx_poc_sbi_raw_input_guest(s)) {
        return false;
    }
    *value = msm5xxx_poc_backing_read(s->sbi_backing, offset, size);
    if (offset == 0 && size == 2 &&
        (s->sbi_status == MSM5XXX_POC_SBI_CANDIDATE ||
         s->sbi_status == MSM5XXX_POC_SBI_ACCEPTED)) {
        *value = msm5xxx_poc_sbi_status_value(s);
    }
    return true;
}
/* split-source-end: 5ae3494368ca1a0c */
/* split-source: 2ad5ab8969d14ea3 */


static uint64_t msm5xxx_poc_boot_keysense_read(void *opaque, hwaddr offset,
                                               unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t *msm = memory_region_get_ram_ptr(&s->msm);
    uint64_t value = msm5xxx_poc_backing_read(msm, 0x694 + offset, size);
    uint32_t pc;
    unsigned i;

    if (offset || size != 1 || s->boot_keysense_rejected ||
        s->boot_keysense_phase == 3 || !msm5xxx_poc_boot_storage_guest(s) ||
        !s->cpu->env.thumb) {
        return value;
    }
    pc = CPU_GET_CLASS(current_cpu)->get_pc(current_cpu) & ~1u;
    for (i = 0; i < 3; i++) {
        if (pc == s->boot_keysense_pc[i]) {
            s->boot_keysense_reads++;
            if (i != s->boot_keysense_phase) {
                s->boot_keysense_rejected = true;
                s->boot_keysense_reason = 1;
                s->boot_keysense_rejections++;
                return value;
            }
            s->boot_keysense_phase++;
            s->boot_keysense_releases++;
            return value | 0x0f;
        }
    }
    return value;
}
/* split-source-end: 2ad5ab8969d14ea3 */
/* split-source: ce315dd76252e5e2 */


static void msm5xxx_poc_boot_keysense_write(void *opaque, hwaddr offset,
                                            uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    msm5xxx_poc_backing_write(memory_region_get_ram_ptr(&s->msm),
                             0x694 + offset, value, size);
}
/* split-source-end: ce315dd76252e5e2 */
/* split-source: 3f7eef6439701d47 */


static const MemoryRegionOps msm5xxx_poc_boot_keysense_ops = {
    .read = msm5xxx_poc_boot_keysense_read,
    .write = msm5xxx_poc_boot_keysense_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 1 },
    .impl = { .min_access_size = 1, .max_access_size = 1 },
};
/* split-source-end: 3f7eef6439701d47 */
/* split-source: 737c307c9780d77f */


void msm5xxx_poc_boot_keysense_reset(MSM5xxxPOCMachineState *s)
{
    s->boot_keysense_phase = s->boot_keysense_reason = 0;
    s->boot_keysense_rejected = false;
}
/* split-source-end: 737c307c9780d77f */
/* split-source: 49e4c294811a1310 */


void msm5xxx_poc_boot_keysense_init(MachineState *machine,
                                          MSM5xxxPOCMachineState *s,
                                          Error **errp)
{
    MemoryRegionSection section;
    unsigned i;
    bool conflict;

    s->boot_keysense_realized = true;
    if (!s->boot_keysense_enabled) {
        return;
    }
    if (!s->memory_profile_enabled || s->primary_nor_size < 2) {
        error_setg(errp, "boot-keysense-release requires a memory profile");
        return;
    }
    for (i = 0; i < 3; i++) {
        if (s->boot_keysense_pc[i] > s->primary_nor_size - 2) {
            error_setg(errp, "boot-keysense-release read PC outside primary NOR");
            return;
        }
    }
    section = memory_region_find(get_system_memory(), MSM5XXX_POC_MSM_BASE + 0x694, 1);
    conflict = section.mr != &s->msm || !int128_eq(section.size, int128_make64(1));
    memory_region_unref(section.mr);
    if (conflict) {
        error_setg(errp, "boot-keysense-release requires the whole unclaimed sense byte");
        return;
    }
    memory_region_init_io(&s->boot_keysense_region, OBJECT(machine),
                          &msm5xxx_poc_boot_keysense_ops, s,
                          "msm5xxx-poc.boot-keysense", 1);
    memory_region_add_subregion_overlap(get_system_memory(),
        MSM5XXX_POC_MSM_BASE + 0x694, &s->boot_keysense_region, 1);
}
/* split-source-end: 49e4c294811a1310 */
/* split-source: ae15002dbd36a256 */


/* Diagnostic electrical input: only the explicitly selected guest load sees
 * released columns. Other readers and all writes retain the underlying RAM. */
static uint64_t msm5xxx_poc_boot_contact_read(void *opaque, hwaddr offset,
                                             unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t *msm = memory_region_get_ram_ptr(&s->msm);
    uint64_t value = msm5xxx_poc_backing_read(msm,
        s->boot_contact_address - MSM5XXX_POC_MSM_BASE + offset, size);

    if (!offset && size == s->boot_contact_width &&
        msm5xxx_poc_boot_storage_guest(s) && s->cpu->env.thumb &&
        (CPU_GET_CLASS(current_cpu)->get_pc(current_cpu) & ~1u) ==
            s->boot_contact_pc) {
        s->boot_contact_reads++;
        s->boot_contact_releases++;
        return value | s->boot_contact_mask;
    }
    return value;
}
/* split-source-end: ae15002dbd36a256 */
/* split-source: 5c143f06e02a7663 */


static void msm5xxx_poc_boot_contact_write(void *opaque, hwaddr offset,
                                          uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    msm5xxx_poc_backing_write(memory_region_get_ram_ptr(&s->msm),
        s->boot_contact_address - MSM5XXX_POC_MSM_BASE + offset, value, size);
}
/* split-source-end: 5c143f06e02a7663 */
/* split-source: f8b45554962962b6 */


static const MemoryRegionOps msm5xxx_poc_boot_contact_ops = {
    .read = msm5xxx_poc_boot_contact_read,
    .write = msm5xxx_poc_boot_contact_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};
/* split-source-end: f8b45554962962b6 */
/* split-source: da8d871fef63a999 */


void msm5xxx_poc_boot_contact_init(MachineState *machine,
                                         MSM5xxxPOCMachineState *s,
                                         Error **errp)
{
    MemoryRegionSection section;
    bool conflict;

    s->boot_contact_realized = true;
    if (!s->boot_contact_enabled) {
        return;
    }
    if (!s->memory_profile_enabled || s->primary_nor_size < 2 ||
        s->boot_contact_pc > s->primary_nor_size - 2) {
        error_setg(errp, "experimental-boot-contact requires a primary NOR load PC");
        return;
    }
    if (msm5xxx_poc_matrix_wire_boot_contact_shared(s)) {
        /* The matrix alias composes the source-bound boot read with its rows. */
        return;
    }
    section = memory_region_find(get_system_memory(), s->boot_contact_address,
                                 4);
    conflict = section.mr != &s->msm ||
        !int128_eq(section.size, int128_make64(4));
    memory_region_unref(section.mr);
    if (conflict) {
        error_setg(errp, "experimental-boot-contact requires unclaimed GPIO backing");
        return;
    }
    memory_region_init_io(&s->boot_contact_region, OBJECT(machine),
        &msm5xxx_poc_boot_contact_ops, s, "msm5xxx-poc.boot-contact",
        4);
    memory_region_add_subregion_overlap(get_system_memory(),
        s->boot_contact_address, &s->boot_contact_region, 1);
}
/* split-source-end: da8d871fef63a999 */
/* split-source: 57206bf56884b1c8 */


char *msm5xxx_poc_get_boot_contact(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    return s->boot_contact_enabled ? g_strdup_printf("%x:%x:%x:%x",
        s->boot_contact_address, s->boot_contact_pc,
        s->boot_contact_mask, s->boot_contact_width) : g_strdup("");
}
/* split-source-end: 57206bf56884b1c8 */
/* split-source: 302970a81fe8692d */


void msm5xxx_poc_set_boot_contact(Object *obj, const char *value,
                                        Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint32_t fields[4];

    if (s->boot_contact_realized || s->boot_contact_enabled ||
        !msm5xxx_poc_boot_storage_hex(value, fields, 4) || (fields[1] & 1) ||
        (fields[0] != 0x0300066c && fields[0] != 0x0300072c) ||
        !((fields[3] == 1 && (fields[2] == 2 || fields[2] == 4)) ||
          (fields[3] == 2 && (fields[2] == 8 || fields[2] == 31)))) {
        error_setg(errp, "experimental-boot-contact needs GPIO:PC:MASK:WIDTH before init");
        return;
    }
    s->boot_contact_address = fields[0];
    s->boot_contact_pc = fields[1];
    s->boot_contact_mask = fields[2];
    s->boot_contact_width = fields[3];
    s->boot_contact_enabled = true;
}
/* split-source-end: 302970a81fe8692d */
/* split-source: 71a72b347cfc9884 */


char *msm5xxx_poc_get_boot_contact_state(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    return g_strdup_printf("configured=%u reads=%" PRIu64 " releases=%" PRIu64,
        s->boot_contact_enabled, s->boot_contact_reads, s->boot_contact_releases);
}
/* split-source-end: 71a72b347cfc9884 */
/* split-source: a4867318195d1328 */


char *msm5xxx_poc_get_boot_keysense_release(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    return s->boot_keysense_enabled ?
        g_strdup_printf("%x:%x:%x", s->boot_keysense_pc[0],
                        s->boot_keysense_pc[1], s->boot_keysense_pc[2]) : g_strdup("");
}
/* split-source-end: a4867318195d1328 */
/* split-source: 00105cea8e2b2cc3 */


void msm5xxx_poc_set_boot_keysense_release(Object *obj, const char *value,
                                                 Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint32_t pc[3];

    if (s->boot_keysense_realized || s->boot_keysense_enabled ||
        !msm5xxx_poc_boot_storage_hex(value, pc, 3) ||
        ((pc[0] | pc[1] | pc[2]) & 1) || pc[0] == pc[1] ||
        pc[0] == pc[2] || pc[1] == pc[2]) {
        error_setg(errp, "boot-keysense-release requires three distinct even hex PCs before realization");
        return;
    }
    memcpy(s->boot_keysense_pc, pc, sizeof(pc));
    s->boot_keysense_enabled = true;
}
/* split-source-end: 00105cea8e2b2cc3 */
/* split-source: f8ac53db0a8a1d80 */


char *msm5xxx_poc_get_boot_keysense_state(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    return g_strdup_printf("configured=%u phase=%u rejected=%u reason=%u"
        " reads=%" PRIu64 " releases=%" PRIu64 " rejections=%" PRIu64,
        s->boot_keysense_enabled, s->boot_keysense_phase,
        s->boot_keysense_rejected, s->boot_keysense_reason,
        s->boot_keysense_reads, s->boot_keysense_releases, s->boot_keysense_rejections);
}
/* split-source-end: f8ac53db0a8a1d80 */
/* split-source: f4a16efc4ccba806 */


bool msm5xxx_poc_matrix_wires_conflict(MSM5xxxPOCMachineState *s)
{
    const uint64_t sense_start = s->matrix_input_address;
    const uint64_t sense_end = sense_start + 2;
    const unsigned sense_mask = s->matrix_input_no_key |
        (s->experimental_matrix_contact_enabled ? 0x10 : 0);
    uint64_t eeprom_start = s->eeprom_gpio_base;
    uint64_t eeprom_end = eeprom_start + MSM5XXX_POC_EEPROM_GPIO_SIZE;
    bool ready = s->ready_poll_enabled && !s->ready_poll_lcd_enabled;

    if (!s->matrix_input_wires) {
        return false;
    }
    for (unsigned i = 0; i < 6; i++) {
        uint32_t address = s->matrix_input_wire_port[i % 3];
        uint16_t mask = s->matrix_input_wire_mask[i % 3];

        if (i >= 3) {
            if (address != MSM5XXX_POC_MSM_BASE + 0x734 &&
                address != MSM5XXX_POC_MSM_BASE + 0x674) {
                continue;
            }
            address = msm5xxx_poc_matrix_wire_control_register(s, i % 3);
        }

        if (!mask) {
            continue;
        }
        if (s->eeprom_gpio_enabled && (uint64_t)address < eeprom_end &&
            (uint64_t)address + 2 > eeprom_start &&
            !((uint64_t)address >= eeprom_start &&
              (uint64_t)address + 2 <= eeprom_end)) {
            return true;
        }
        if ((s->board_revision_enabled &&
             (uint64_t)s->board_revision_address < (uint64_t)address + 2 &&
             (uint64_t)s->board_revision_address + 4 > address) ||
            (ready &&
             ((s->ready_status_address >= address &&
               s->ready_status_address < address + 2) ||
              (s->ready_pulse_address >= address &&
               s->ready_pulse_address < address + 2) ||
              (s->ready_poll_control_enabled &&
               s->ready_control_address >= address &&
               s->ready_control_address < address + 2)))) {
            return true;
        }
        if (address == MSM5XXX_POC_MSM_BASE + 0x720 &&
            ((s->experimental_contract_gpio_bit9_low && (mask & 0x200)) ||
             (s->experimental_contract_gpio_pmic_serial && (mask & 0x600)))) {
            return true;
        }
        if (s->board_status_input_enabled &&
            s->board_status_input_address >= address &&
            s->board_status_input_address < address + 2) {
            unsigned shift =
                (s->board_status_input_address - address) * 8;
            if (mask & ((uint16_t)s->board_status_input_mask << shift)) {
                return true;
            }
        }
        if (s->board_status_peer_address >= address &&
            s->board_status_peer_address < address + 2) {
            unsigned shift =
                (s->board_status_peer_address - address) * 8;
            if (mask & ((uint16_t)s->board_status_peer_mask << shift)) {
                return true;
            }
        }
        if (s->raw_nand_main_enabled &&
            s->raw_nand_ready_address >= address &&
            s->raw_nand_ready_address < address + 2) {
            unsigned shift =
                (s->raw_nand_ready_address - address) * 8;
            if (mask & ((uint16_t)s->raw_nand_ready_mask << shift)) {
                return true;
            }
        }
        if (s->small_nand_enabled &&
            s->small_nand_ready_address >= address &&
            s->small_nand_ready_address < address + 2) {
            unsigned shift = (s->small_nand_ready_address - address) * 8;
            if (mask & ((uint16_t)s->small_nand_ready_mask << shift)) {
                return true;
            }
        }
        if (s->eeprom_gpio_enabled) {
            const uint32_t eeprom_ports[] = {
                s->eeprom_gpio_base + s->eeprom_data_offset,
                s->eeprom_gpio_base + s->eeprom_direction_offset,
                s->eeprom_gpio_base + s->eeprom_clock_offset,
            };
            const uint8_t eeprom_masks[] = {
                s->eeprom_data_mask, s->eeprom_data_mask,
                s->eeprom_clock_mask,
            };
            for (unsigned pin = 0; pin < ARRAY_SIZE(eeprom_ports); pin++) {
                if (eeprom_ports[pin] >= address &&
                    eeprom_ports[pin] < address + 2) {
                    unsigned shift = (eeprom_ports[pin] - address) * 8;
                    if (mask & ((uint16_t)eeprom_masks[pin] << shift)) {
                        return true;
                    }
                }
            }
        }
    }
    if ((s->board_status_input_enabled &&
         s->board_status_input_address >= sense_start &&
         s->board_status_input_address < sense_end &&
         !msm5xxx_poc_matrix_wire_board_shared(s)) ||
        (s->board_status_peer_address >= sense_start &&
         s->board_status_peer_address < sense_end) ||
        (s->board_revision_enabled &&
         (uint64_t)s->board_revision_address < sense_end &&
         (uint64_t)s->board_revision_address + 4 > sense_start) ||
        (ready &&
         ((s->ready_status_address >= sense_start &&
           s->ready_status_address < sense_end) ||
          (s->ready_pulse_address >= sense_start &&
           s->ready_pulse_address < sense_end) ||
          (s->ready_poll_control_enabled &&
           s->ready_control_address >= sense_start &&
           s->ready_control_address < sense_end)))) {
        return true;
    }
    if (s->raw_nand_main_enabled &&
        s->raw_nand_ready_address >= sense_start &&
        s->raw_nand_ready_address < sense_end) {
        unsigned shift = (s->raw_nand_ready_address - sense_start) * 8;
        if ((uint16_t)s->raw_nand_ready_mask << shift & sense_mask) {
            return true;
        }
    }
    if (s->small_nand_enabled &&
        s->small_nand_ready_address >= sense_start &&
        s->small_nand_ready_address < sense_end) {
        unsigned shift = (s->small_nand_ready_address - sense_start) * 8;
        if ((uint16_t)s->small_nand_ready_mask << shift & sense_mask) {
            return true;
        }
    }
    if (s->eeprom_gpio_enabled && eeprom_start < sense_end &&
        eeprom_end > sense_start) {
        if (!(eeprom_start <= sense_start && eeprom_end >= sense_end)) {
            return true;
        }
        /* Direction writes update the EEPROM latch through the shared backing.
         * Matrix-qualified reads supply the separate input plane. Data and
         * clock pins remain exclusive electrical owners of their read bits. */
        const uint32_t eeprom_ports[] = {
            s->eeprom_gpio_base + s->eeprom_data_offset,
            s->eeprom_gpio_base + s->eeprom_clock_offset,
        };
        const uint8_t eeprom_masks[] = {
            s->eeprom_data_mask, s->eeprom_clock_mask,
        };
        for (unsigned pin = 0; pin < ARRAY_SIZE(eeprom_ports); pin++) {
            if (eeprom_ports[pin] >= sense_start &&
                eeprom_ports[pin] < sense_end) {
                unsigned shift = (eeprom_ports[pin] - sense_start) * 8;
                if (((uint16_t)eeprom_masks[pin] << shift) &
                    s->matrix_input_no_key) {
                    return true;
                }
            }
        }
    }
    return false;
}
/* split-source-end: f4a16efc4ccba806 */
/* split-source: 5ba25c33ab015a6d */


bool msm5xxx_poc_matrix_encoded_conflict(MSM5xxxPOCMachineState *s)
{
    const uint32_t ports[] = {
        MSM5XXX_POC_MSM_BASE + 0x728,
        MSM5XXX_POC_MSM_BASE + 0x72c,
    };
    bool ready = s->ready_poll_enabled && !s->ready_poll_lcd_enabled;

    if (!s->matrix_input_encoded) {
        return false;
    }
    for (unsigned i = 0; i < ARRAY_SIZE(ports); i++) {
        uint64_t start = ports[i], end = start + 2;
        uint32_t status_size =
            (s->gpio_ready_bit21 || s->experimental_contract_gpio_bit9_low) &&
            s->board_status_input_address == MSM5XXX_POC_MSM_BASE + 0x720 ? 4 :
            s->board_status_input_descriptor ? 2 : 1;

        if ((s->board_status_input_enabled &&
             s->board_status_input_address < end &&
             (uint64_t)s->board_status_input_address + status_size > start) ||
            (s->board_status_peer_address &&
             s->board_status_peer_address < end &&
             (uint64_t)s->board_status_peer_address + 1 > start) ||
            (s->board_revision_enabled &&
             s->board_revision_address < end &&
             (uint64_t)s->board_revision_address + 4 > start) ||
            (ready &&
             ((s->ready_status_address >= start &&
               s->ready_status_address < end) ||
              (s->ready_pulse_address >= start &&
               s->ready_pulse_address < end) ||
              (s->ready_poll_control_enabled &&
               s->ready_control_address >= start &&
               s->ready_control_address < end))) ||
            (s->raw_nand_main_enabled &&
             ((s->raw_nand_ready_address >= start &&
               s->raw_nand_ready_address < end) ||
              (s->raw_nand_data_address < end &&
               (uint64_t)s->raw_nand_data_address + s->raw_nand_data_size > start) ||
              (s->raw_nand_address_address >= start &&
               s->raw_nand_address_address < end) ||
              (s->raw_nand_command_address >= start &&
               s->raw_nand_command_address < end))) ||
            (s->small_nand_enabled &&
             s->small_nand_ready_address >= start &&
             s->small_nand_ready_address < end) ||
            (s->pause_timer_enabled &&
             (uint64_t)s->pause_timer_address < end &&
             (uint64_t)s->pause_timer_address + MSM5XXX_POC_PAUSE_TIMER_SIZE > start) ||
            ((s->watchdog_register || s->watchdog_mask) &&
             s->watchdog_register < end &&
             (uint64_t)s->watchdog_register + 4 > start) ||
            (s->uart_console_enabled &&
             s->uart_console_base < end &&
             (uint64_t)s->uart_console_base + 0x24 > start) ||
            (s->eeprom_gpio_enabled &&
             (uint64_t)s->eeprom_gpio_base < end &&
             (uint64_t)s->eeprom_gpio_base + MSM5XXX_POC_EEPROM_GPIO_SIZE > start)) {
            return true;
        }
    }
    return false;
}
/* split-source-end: 5ba25c33ab015a6d */
/* split-source: d2a2f075f366f8e9 */


char *msm5xxx_poc_get_sbi_raw_input_profile(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    return s->sbi_raw_input_enabled ?
        g_strdup_printf("%x:%x:%x", s->sbi_raw_input_pc,
                        s->sbi_raw_input_mask, s->sbi_raw_input_value) :
        g_strdup("");
}
/* split-source-end: d2a2f075f366f8e9 */
/* split-source: a577a34cd2ed9ddd */


void msm5xxx_poc_set_sbi_raw_input_profile(Object *obj, const char *value,
                                                 Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned long fields[3];
    const char *part = value, *end;
    unsigned i;

    if (s->sbi_raw_input_realized || s->sbi_raw_input_enabled) {
        error_setg(errp, "sbi-raw-input-profile is immutable after configuration or initialization");
        return;
    }
    if (!*value) {
        return;
    }
    for (i = 0; i < 3; i++) {
        if (!g_ascii_isxdigit(*part) ||
            qemu_strtoul(part, &end, 16, &fields[i]) ||
            (i < 2 ? *end != ':' : *end != '\0')) {
            goto malformed;
        }
        part = end + (i < 2);
    }
    if (fields[0] > UINT32_MAX || fields[0] & 1 ||
        fields[1] < 1 || fields[1] > 0x7f || fields[2] & ~fields[1]) {
        goto malformed;
    }
    s->sbi_raw_input_pc = fields[0];
    s->sbi_raw_input_mask = fields[1];
    s->sbi_raw_input_value = fields[2];
    s->sbi_raw_input_enabled = true;
    return;

malformed:
    error_setg(errp, "sbi-raw-input-profile requires READ_PC:MASK:VALUE, "
                     "an even 32-bit PC and mask 1..7f/value within mask");
}
/* split-source-end: a577a34cd2ed9ddd */
/* split-source: 4236927432eb5780 */


char *msm5xxx_poc_get_sbi_raw_input_status(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    return g_strdup_printf(
        "{\"configured\":%s,\"policy\":\"configured-virtual-raw-byte-uncalibrated\","
        "\"pc\":%u,\"mask\":%u,\"value\":%u,\"lastreadpc\":%u,"
        "\"rejectreason\":\"%s\",\"responsecount\":%" G_GUINT64_FORMAT "}",
        s->sbi_raw_input_enabled ? "true" : "false", s->sbi_raw_input_pc,
        s->sbi_raw_input_mask, s->sbi_raw_input_value, s->sbi_raw_input_last_pc,
        s->sbi_raw_input_reject_reason ? s->sbi_raw_input_reject_reason : "",
        s->sbi_board_adc_responses);
}
/* split-source-end: 4236927432eb5780 */
/* split-source: 5febdab8721ed401 */


char *msm5xxx_poc_get_input_chardev(Object *obj, Error **errp)
{
    return g_strdup(MSM5XXX_POC_MACHINE(obj)->input_chardev);
}
/* split-source-end: 5febdab8721ed401 */
/* split-source: 33dcefd76e3421c4 */


void msm5xxx_poc_set_input_chardev(Object *obj, const char *value,
                                           Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    g_free(s->input_chardev);
    s->input_chardev = g_strdup(value);
}
/* split-source-end: 33dcefd76e3421c4 */
/* split-source: 52a65eb5b7a06f0d */


char *msm5xxx_poc_get_matrix_row734(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    (void)errp;
    return s->matrix_input_row734 ?
        g_strdup_printf("%x:%x:%x:%x:%x:%x:%x:%x", s->matrix_input_descriptor,
            s->matrix_input_presence_site, s->matrix_input_sense_site,
            s->matrix_row734_presence2, s->matrix_row734_sense2,
            s->matrix_row734_boot_site, s->matrix_row734_row_tables[0],
            s->matrix_row734_row_tables[1]) : g_strdup("");
}
/* split-source-end: 52a65eb5b7a06f0d */
/* split-source: 480087c03464297d */


char *msm5xxx_poc_get_matrix_row734_state(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    (void)errp;
    return g_strdup_printf("{\"configured\":%s,\"boot_seen\":%s,"
        "\"boot_reads\":%" PRIu64 ",\"normal_reads\":%" PRIu64
        ",\"active_reads\":%" PRIu64 ",\"rejections\":%" PRIu64
        ",\"reason\":%u}", s->matrix_input_row734 ? "true" : "false",
        s->matrix_row734_boot_seen ? "true" : "false",
        s->matrix_row734_boot_reads, s->matrix_row734_normal_reads,
        s->matrix_input_active_reads, s->matrix_input_rejections,
        s->matrix_row734_reason);
}
/* split-source-end: 480087c03464297d */
/* split-source: f9e2b7dc849008df */


void msm5xxx_poc_set_matrix_row734(Object *obj, const char *value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint32_t v[8];
    unsigned i, j;
    if (s->cpu || s->matrix_input_enabled || s->board_status_input_enabled ||
        s->board_status_input_descriptor ||
        !msm5xxx_poc_boot_storage_hex(value, v, 8) || !v[0] || (v[0] & 3) ||
        v[0] > UINT32_MAX - 0x38) {
        goto invalid;
    }
    for (i = 1; i < 6; i++) {
        if (v[i] < 2 || (v[i] & 1) || v[i] > UINT32_MAX - 4) {
            goto invalid;
        }
        for (j = 1; j < i; j++) {
            if (v[i] == v[j]) {
                goto invalid;
            }
        }
    }
    for (i = 6; i < 8; i++) {
        if (!v[i] || (v[i] & 1) || v[i] > UINT32_MAX - 12) {
            goto invalid;
        }
    }
    s->matrix_row734_row_tables[0] = v[6];
    s->matrix_row734_row_tables[1] = v[7];
    s->matrix_input_row734 = s->matrix_input_halfword = true;
    s->matrix_input_descriptor = v[0];
    s->matrix_input_presence_site = v[1];
    s->matrix_input_sense_site = v[2];
    s->matrix_row734_presence2 = v[3];
    s->matrix_row734_sense2 = v[4];
    s->matrix_row734_boot_site = v[5];
    s->matrix_input_address = MSM5XXX_POC_MSM_BASE + 0x72c;
    s->matrix_input_no_key = 0x1f;
    s->matrix_input_rows = 6;
    s->matrix_input_sideband_mask = 0;
    s->matrix_input_sense_bitmap = (1U << 30) | (1U << 29) |
        (1U << 27) | (1U << 23) | (1U << 15);
    s->board_status_input_enabled = true;
    s->board_status_input_address = MSM5XXX_POC_MSM_BASE + 0x720;
    s->board_status_input_descriptor = v[0];
    /* Provisional released auxiliary contact; physical identity is unverified. */
    s->board_status_input_mask = s->board_status_input_default =
        s->board_status_input_level = 4;
    s->matrix_input_host_enabled = s->matrix_input_enabled = true;
    return;
invalid:
    error_setg(errp, "matrix-row734 requires exclusive aligned D:P0:R0:P1:R1:BOOT:T0:T1");
}
/* split-source-end: f9e2b7dc849008df */
/* split-source: 2155471cb6971943 */


char *msm5xxx_poc_get_matrix_input(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (!s->matrix_input_enabled || s->matrix_input_gpio ||
        s->matrix_input_external_wires) {
        return g_strdup("");
    }
    if (s->matrix_input_host_enabled) {
        return g_strdup_printf("%x:%x:%x:%x:%x:%x:%x:%x",
                               s->matrix_input_address,
                               s->matrix_input_sense_site,
                               s->matrix_input_no_key, s->matrix_input_reset,
                               s->matrix_input_row_register,
                               s->matrix_input_rows,
                               s->matrix_input_sideband_mask,
                               s->matrix_input_sense_bitmap);
    }
    return g_strdup_printf("%x:%x:%x:%x", s->matrix_input_address,
                           s->matrix_input_sense_site,
                           s->matrix_input_no_key, s->matrix_input_reset);
}
/* split-source-end: 2155471cb6971943 */
/* split-source: b2b338a6c73a631f */


void msm5xxx_poc_set_matrix_input(Object *obj, const char *value,
                                          Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned address, sense_site, no_key, reset, row_register, rows;
    unsigned sideband_mask = 0, sense_bitmap = 0;
    bool host_enabled;
    char trailing;

    if (s->matrix_input_external_wires) {
        error_setg(errp, "matrix-input conflicts with matrix-external-wires");
        return;
    }
    if (s->matrix_input_gpio) {
        error_setg(errp, "matrix-input conflicts with matrix-gpio");
        return;
    }
    if (s->matrix_input_halfword) {
        error_setg(errp, "matrix-input conflicts with matrix-halfword");
        return;
    }
    host_enabled = sscanf(value, "%x:%x:%x:%x:%x:%x:%x:%x%c", &address,
                          &sense_site, &no_key, &reset, &row_register, &rows,
                          &sideband_mask, &sense_bitmap, &trailing) == 8;
    if (!host_enabled &&
        sscanf(value, "%x:%x:%x:%x%c", &address, &sense_site, &no_key,
               &reset, &trailing) != 4) {
        error_setg(errp,
                   "matrix-input must be "
                   "ADDRESS:SENSE_SITE:NO_KEY:RESET"
                   "[:ROW_REGISTER:ROWS:SIDEBAND_MASK:SENSE_BITMAP]");
        return;
    }
    if (
            address < MSM5XXX_POC_MSM_BASE ||
            address >= MSM5XXX_POC_MSM_BASE + MSM5XXX_POC_MSM_SIZE ||
            sense_site & 1 || sense_site >= s->primary_nor_size - 2 ||
            no_key > 0x0f || reset > UINT8_MAX ||
            (host_enabled && (row_register > 7 || !rows ||
                              rows >= UINT8_MAX ||
                              !sense_bitmap || sense_bitmap > UINT16_MAX ||
                              sense_bitmap & (1U << no_key) ||
                              sideband_mask > UINT8_MAX ||
                              (sideband_mask &&
                               (sideband_mask & 0x0f ||
                                sideband_mask & (sideband_mask - 1) ||
                                (sideband_mask & reset) != sideband_mask))))) {
        error_setg(errp,
                   "matrix-input must be "
                   "ADDRESS:SENSE_SITE:NO_KEY:RESET"
                   "[:ROW_REGISTER:ROWS:SIDEBAND_MASK:SENSE_BITMAP]");
        return;
    }
    s->matrix_input_address = address;
    s->matrix_input_sense_site = sense_site;
    s->matrix_input_no_key = no_key;
    s->matrix_input_reset = reset;
    s->matrix_input_host_enabled = host_enabled;
    if (host_enabled) {
        s->matrix_input_row_register = row_register;
        s->matrix_input_rows = rows;
        s->matrix_input_sideband_mask = sideband_mask;
        s->matrix_input_sense_bitmap = sense_bitmap;
    }
    s->matrix_input_enabled = true;
}
/* split-source-end: b2b338a6c73a631f */
/* split-source: 988407ff6d6b7c25 */


char *msm5xxx_poc_get_matrix_halfword(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    (void)errp;

    if (!s->matrix_input_halfword || s->matrix_input_wires ||
        s->matrix_input_encoded ||
        s->matrix_input_low5 ||
        s->matrix_input_loop || s->matrix_input_row734) {
        return g_strdup("");
    }
    if (s->matrix_input_row_mask) {
        return g_strdup_printf("%x:%x:%x:%x", s->matrix_input_descriptor,
                               s->matrix_input_presence_site,
                               s->matrix_input_sense_site,
                               s->matrix_input_row_mask);
    }
    return g_strdup_printf("%x:%x:%x", s->matrix_input_descriptor,
                           s->matrix_input_presence_site,
                           s->matrix_input_sense_site);
}
/* split-source-end: 988407ff6d6b7c25 */
/* split-source: 39655f77ccdbb361 */


static char *msm5xxx_poc_format_matrix_halfword_wires(
    MSM5xxxPOCMachineState *s)
{
    GString *value;

    value = g_string_new(NULL);
    g_string_append_printf(value, "%x:%x:%x:%x:%x:%x:%x",
        s->matrix_input_descriptor, s->matrix_input_presence_site,
        s->matrix_input_sense_site, s->matrix_input_wire_port[0],
        (unsigned)s->matrix_input_wire_mask[0],
        s->matrix_input_wire_port[1],
        (unsigned)s->matrix_input_wire_mask[1]);
    for (unsigned i = 2; i < s->matrix_input_wire_site_count; i++) {
        g_string_append_printf(value, ":%x", s->matrix_input_wire_sites[i]);
    }
    return g_string_free(value, false);
}
/* split-source-end: 39655f77ccdbb361 */
/* split-source: a5b358b323014285 */


char *msm5xxx_poc_get_matrix_halfword_wires(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    (void)errp;
    return s->matrix_input_wires && s->matrix_input_no_key == 0xf ?
        msm5xxx_poc_format_matrix_halfword_wires(s) : g_strdup("");
}
/* split-source-end: a5b358b323014285 */
/* split-source: 87859d1c2d038bd8 */


char *msm5xxx_poc_get_matrix_halfword_five_wires(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    (void)errp;
    return s->matrix_input_wires && s->matrix_input_no_key == 0x1f ?
        msm5xxx_poc_format_matrix_halfword_wires(s) : g_strdup("");
}
/* split-source-end: 87859d1c2d038bd8 */
/* split-source: 2c945c131790243d */


void msm5xxx_poc_set_matrix_halfword(Object *obj, const char *value,
                                             Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint64_t fields[4] = {0};
    const char *field = value;
    unsigned count, rows = 0;

    if (s->matrix_input_enabled) {
        goto invalid;
    }
    for (count = 0; count < 4; count++) {
        const char *end;

        if (!field || !g_ascii_isxdigit(*field) ||
            qemu_strtou64(field, &end, 16, &fields[count]) < 0 ||
            fields[count] > UINT32_MAX) {
            goto invalid;
        }
        if (!*end) {
            count++;
            break;
        }
        if (*end != ':' || count == 3) {
            goto invalid;
        }
        field = end + 1;
    }
    if (count < 3 || fields[0] & 3 || fields[1] & 1 || fields[2] & 1 ||
        fields[1] == fields[2] || fields[1] > UINT32_MAX - 2 ||
        fields[2] > UINT32_MAX - 2 ||
        (count == 4 && (!fields[3] || fields[3] > UINT16_MAX ||
                        s->board_status_input_descriptor))) {
        goto invalid;
    }
    for (unsigned bits = fields[3]; bits; bits &= bits - 1) {
        rows++;
    }
    s->matrix_input_halfword = true;
    s->matrix_input_row_mask = fields[3];
    s->matrix_input_descriptor = fields[0];
    s->matrix_input_presence_site = fields[1];
    s->matrix_input_sense_site = fields[2];
    s->matrix_input_address = MSM5XXX_POC_MSM_BASE + 0x72c;
    s->matrix_input_no_key = 0xf;
    s->matrix_input_rows = rows ? rows : 6;
    s->matrix_input_sense_bitmap = (1U << 14) | (1U << 13) |
                                   (1U << 11) | (1U << 7);
    s->matrix_input_host_enabled = true;
    s->matrix_input_enabled = true;
    return;

invalid:
    error_setg(errp, "matrix-halfword requires exclusive "
               "DESCRIPTOR:PRESENCE_SITE:SENSE_SITE[:ROW_MASK]");
}
/* split-source-end: 2c945c131790243d */
/* split-source: ff5ddd72f41497f0 */


static void msm5xxx_poc_set_matrix_halfword_wires_common(Object *obj,
    const char *value, bool five_senses, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    g_auto(GStrv) fields = NULL;
    uint64_t parsed[13];
    uint32_t ports[2];
    uint16_t masks[2];
    uint32_t sense_register;
    unsigned field_count;
    unsigned rows = 0;
    char *base;
    Error *local_err = NULL;

    if (s->cpu || !value || !*value) {
        goto invalid;
    }
    fields = g_strsplit(value, ":", -1);
    field_count = fields ? g_strv_length(fields) : 0;
    if (!fields || field_count > ARRAY_SIZE(parsed) ||
        !(msm5xxx_poc_matrix_wire_field_count_valid(field_count) ||
          (five_senses && field_count >= 7 && field_count <= 13))) {
        goto invalid;
    }
    for (unsigned i = 0; i < field_count; i++) {
        const char *end;

        if (!fields[i][0] || !g_ascii_isxdigit(fields[i][0]) ||
            qemu_strtou64(fields[i], &end, 16, &parsed[i]) < 0 ||
            *end || parsed[i] > UINT32_MAX) {
            goto invalid;
        }
    }
    ports[0] = parsed[3];
    masks[0] = parsed[4];
    ports[1] = parsed[5];
    masks[1] = parsed[6];
    sense_register = msm5xxx_poc_matrix_wire_registers(ports[0], ports[1]);
    if (!masks[0] || parsed[4] > UINT16_MAX || parsed[6] > UINT16_MAX ||
        ((ports[1] == 0) != (masks[1] == 0)) ||
        (ports[1] && ports[1] <= ports[0]) ||
        !sense_register) {
        goto invalid;
    }
    for (unsigned port = 0; port < 2; port++) {
        if (!masks[port] && ports[port]) {
            goto invalid;
        }
        for (unsigned bits = masks[port]; bits; bits &= bits - 1) {
            rows++;
        }
    }
    for (unsigned i = 7; i < field_count; i++) {
        if ((parsed[i] & 1) || parsed[i] > UINT32_MAX - 2) {
            goto invalid;
        }
        if (parsed[i] == parsed[1] || parsed[i] == parsed[2]) {
            goto invalid;
        }
        for (unsigned j = 7; j < i; j++) {
            if (parsed[i] == parsed[j]) {
                goto invalid;
            }
        }
    }
    if (rows < 1 || rows > 8 || parsed[0] & 3) {
        goto invalid;
    }
    base = g_strdup_printf("%x:%x:%x", (unsigned)parsed[0],
                           (unsigned)parsed[1], (unsigned)parsed[2]);
    msm5xxx_poc_set_matrix_halfword(obj, base, &local_err);
    g_free(base);
    if (local_err) {
        error_propagate(errp, local_err);
        return;
    }
    s->matrix_input_wires = true;
    s->matrix_input_electrical = true;
    if (five_senses) {
        s->matrix_input_no_key = 0x1f;
        s->matrix_input_sense_bitmap = (1U << 30) | (1U << 29) |
            (1U << 27) | (1U << 23) | (1U << 15);
    }
    s->matrix_input_rows = rows;
    s->matrix_input_wire_port[0] = ports[0];
    s->matrix_input_wire_port[1] = ports[1];
    s->matrix_input_wire_mask[0] = masks[0];
    s->matrix_input_wire_mask[1] = masks[1];
    s->matrix_input_address = s->matrix_input_wire_sense_override ?
        s->matrix_input_wire_sense_override : sense_register;
    s->matrix_input_wire_site_count = 2 + field_count - 7;
    s->matrix_input_wire_sites[0] = parsed[1];
    s->matrix_input_wire_sites[1] = parsed[2];
    for (unsigned i = 7; i < field_count; i++) {
        s->matrix_input_wire_sites[2 + i - 7] = parsed[i];
    }
    return;

invalid:
    error_setg(errp, "%s requires "
               "DESCRIPTOR:PRESENCE_PC:SENSE_PC:PORT0:MASK0:PORT1:MASK1"
               "[:READ_PC ...]", five_senses ? "matrix-halfword-five-wires" :
                                             "matrix-halfword-wires");
}
/* split-source-end: ff5ddd72f41497f0 */
/* split-source: 56e9acf16300a6c5 */


char *msm5xxx_poc_get_matrix_third_port(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    (void)errp;
    return s->matrix_input_wire_mask[2] ?
        g_strdup_printf("%x:%x", s->matrix_input_wire_port[2],
                        (unsigned)s->matrix_input_wire_mask[2]) : g_strdup("");
}
/* split-source-end: 56e9acf16300a6c5 */
/* split-source: 477813e4799b606e */


void msm5xxx_poc_set_matrix_third_port(Object *obj, const char *value,
                                              Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned port, mask;
    int consumed = -1;

    if (s->cpu || s->matrix_input_wire_mask[2] ||
        sscanf(value, "%x:%x%n", &port, &mask, &consumed) != 2 ||
        consumed < 0 || value[consumed] || !mask || mask > UINT16_MAX ||
        !msm5xxx_poc_matrix_wire_register(port)) {
        error_setg(errp, "matrix-halfword-third-port requires PORT:MASK");
        return;
    }
    s->matrix_input_wire_port[2] = port;
    s->matrix_input_wire_mask[2] = mask;
}
/* split-source-end: 477813e4799b606e */
/* split-source: 4879c12b34c09f31 */


char *msm5xxx_poc_get_matrix_key_irq(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    (void)errp;
    return s->matrix_key_irq_mask ?
        g_strdup_printf("%x:%x:%x", s->matrix_key_irq_slot,
                        s->matrix_key_irq_callback,
                        (unsigned)s->matrix_key_irq_mask) : g_strdup("");
}
/* split-source-end: 4879c12b34c09f31 */
/* split-source: 63114172eb718977 */


void msm5xxx_poc_set_matrix_key_irq(Object *obj, const char *value,
                                           Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned slot, callback, mask;
    int consumed = -1;

    if (s->cpu || s->matrix_key_irq_mask ||
        sscanf(value, "%x:%x:%x%n", &slot, &callback, &mask, &consumed) != 3 ||
        consumed < 0 || value[consumed] || !slot || (slot & 3) ||
        !(callback & 1) || !mask || mask > UINT16_MAX || (mask & (mask - 1))) {
        error_setg(errp, "matrix-key-irq requires SLOT:CALLBACK:MASK");
        return;
    }
    s->matrix_key_irq_slot = slot;
    s->matrix_key_irq_callback = callback;
    s->matrix_key_irq_mask = mask;
    /* The contact outside the rows wakes the same scanner. */
    s->matrix_input_sideband_mask = 0x10;
}
/* split-source-end: 63114172eb718977 */
/* split-source: e092b600ca15c20d */


char *msm5xxx_poc_get_matrix_halfword_wire_registers(Object *obj,
                                                         Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    (void)errp;
    return s->matrix_input_wire_sense_override ?
        g_strdup_printf("%x:%x:%x", s->matrix_input_wire_sense_override,
            s->matrix_input_wire_control[0], s->matrix_input_wire_control[1]) :
        g_strdup("");
}
/* split-source-end: e092b600ca15c20d */
/* split-source: 6220b521028e5743 */


void msm5xxx_poc_set_matrix_halfword_wire_registers(Object *obj,
    const char *value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    g_auto(GStrv) fields = NULL;
    uint64_t parsed[3];

    if (s->cpu || !value || !*value) {
        goto invalid;
    }
    fields = g_strsplit(value, ":", -1);
    if (g_strv_length(fields) != ARRAY_SIZE(parsed)) {
        goto invalid;
    }
    for (unsigned i = 0; i < ARRAY_SIZE(parsed); i++) {
        const char *end;

        if (!fields[i][0] || !g_ascii_isxdigit(fields[i][0]) ||
            qemu_strtou64(fields[i], &end, 16, &parsed[i]) < 0 ||
            *end || parsed[i] > UINT32_MAX) {
            goto invalid;
        }
    }
    if ((parsed[0] != MSM5XXX_POC_MSM_BASE + 0x66c &&
         parsed[0] != MSM5XXX_POC_MSM_BASE + 0x670 &&
         parsed[0] != MSM5XXX_POC_MSM_BASE + 0x72c) ||
        !parsed[1]) {
        goto invalid;
    }
    for (unsigned i = 1; i < ARRAY_SIZE(parsed); i++) {
        if (parsed[i] && (parsed[i] < MSM5XXX_POC_MSM_BASE + 0x660 ||
                         parsed[i] > MSM5XXX_POC_MSM_BASE + 0x738 ||
                         (parsed[i] & 3))) {
            goto invalid;
        }
    }
    s->matrix_input_wire_sense_override = parsed[0];
    s->matrix_input_wire_control[0] = parsed[1];
    s->matrix_input_wire_control[1] = parsed[2];
    if (s->matrix_input_wires) {
        s->matrix_input_address = parsed[0];
    }
    return;
invalid:
    error_setg(errp, "expected matrix-halfword-wire-registers=SENSE:CONTROL_A:CONTROL_B");
}
/* split-source-end: 6220b521028e5743 */
/* split-source: d62ceb41de01b7e4 */


void msm5xxx_poc_set_matrix_halfword_wires(Object *obj,
    const char *value, Error **errp)
{
    msm5xxx_poc_set_matrix_halfword_wires_common(obj, value, false, errp);
}
/* split-source-end: d62ceb41de01b7e4 */
/* split-source: ff96961f90526cae */


void msm5xxx_poc_set_matrix_halfword_five_wires(Object *obj,
    const char *value, Error **errp)
{
    msm5xxx_poc_set_matrix_halfword_wires_common(obj, value, true, errp);
}
/* split-source-end: ff96961f90526cae */
/* split-source: 759474cd2c661361 */


char *msm5xxx_poc_get_matrix_encoded_ports(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    (void)errp;
    if (!s->matrix_input_encoded) {
        return g_strdup("");
    }
    if (s->matrix_input_encoded_aux_site && s->matrix_input_encoded_aliases) {
        return g_strdup_printf("%x:%x:%x:%x:%x:%x:%x",
            s->matrix_input_descriptor, s->matrix_input_encoded_row_site,
            s->matrix_input_encoded_col_site, s->matrix_input_encoded_idle_site,
            s->matrix_input_encoded_row_site2, s->matrix_input_encoded_col_site2,
            s->matrix_input_encoded_aux_site);
    }
    if (s->matrix_input_encoded_aux_site) {
        return g_strdup_printf("%x:%x:%x:%x:%x",
            s->matrix_input_descriptor, s->matrix_input_encoded_row_site,
            s->matrix_input_encoded_col_site, s->matrix_input_encoded_idle_site,
            s->matrix_input_encoded_aux_site);
    }
    if (s->matrix_input_encoded_aliases) {
        return g_strdup_printf("%x:%x:%x:%x:%x:%x",
            s->matrix_input_descriptor, s->matrix_input_encoded_row_site,
            s->matrix_input_encoded_col_site, s->matrix_input_encoded_idle_site,
            s->matrix_input_encoded_row_site2,
            s->matrix_input_encoded_col_site2);
    }
    return g_strdup_printf("%x:%x:%x:%x", s->matrix_input_descriptor,
        s->matrix_input_encoded_row_site, s->matrix_input_encoded_col_site,
        s->matrix_input_encoded_idle_site);
}
/* split-source-end: 759474cd2c661361 */
/* split-source: 2fec22fa12c3da62 */


void msm5xxx_poc_set_matrix_encoded_ports(Object *obj,
                                                  const char *value,
                                                  Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    g_auto(GStrv) fields = NULL;
    uint64_t parsed[7] = {0};
    unsigned count;

    if (!value || !*value || s->matrix_input_enabled ||
        s->board_status_input_enabled || s->board_status_input_descriptor) {
        goto invalid;
    }
    fields = g_strsplit(value, ":", -1);
    count = fields ? g_strv_length(fields) : 0;
    if (!fields || (count != 4 && count != 5 && count != 6 &&
                    count != ARRAY_SIZE(parsed))) {
        goto invalid;
    }
    for (unsigned i = 0; i < count; i++) {
        const char *end;

        if (!fields[i][0] || !g_ascii_isxdigit(fields[i][0]) ||
            qemu_strtou64(fields[i], &end, 16, &parsed[i]) < 0 || *end ||
            parsed[i] > UINT32_MAX) {
            goto invalid;
        }
    }
    if ((parsed[0] & 3) || parsed[0] > UINT32_MAX - 0x38) {
        goto invalid;
    }
    unsigned site_count = count - 1;
    for (unsigned i = 1; i <= site_count; i++) {
        if (!parsed[i] || (parsed[i] & 1) || parsed[i] > UINT32_MAX - 2) {
            goto invalid;
        }
        for (unsigned j = 1; j < i; j++) {
            if (parsed[i] == parsed[j]) {
                goto invalid;
            }
        }
    }

    s->matrix_input_encoded = true;
    s->matrix_input_encoded_aliases = count >= 6;
    s->matrix_input_halfword = true;
    s->matrix_input_descriptor = parsed[0];
    s->matrix_input_encoded_row_site = parsed[1];
    s->matrix_input_encoded_col_site = parsed[2];
    s->matrix_input_encoded_idle_site = parsed[3];
    s->matrix_input_encoded_row_site2 = count >= 6 ? parsed[4] : 0;
    s->matrix_input_encoded_col_site2 = count >= 6 ? parsed[5] : 0;
    s->matrix_input_encoded_aux_site = count == 5 || count == 7 ?
                                       parsed[count - 1] : 0;
    s->matrix_input_presence_site = parsed[3];
    s->matrix_input_sense_site = parsed[2];
    s->matrix_input_address = MSM5XXX_POC_MSM_BASE + 0x72c;
    s->matrix_input_no_key = 31;
    s->matrix_input_rows = 8;
    s->matrix_input_sense_bitmap = UINT32_MAX;
    s->matrix_input_sideband_mask = 0;
    s->matrix_input_host_enabled = true;
    s->matrix_input_enabled = true;
    return;

invalid:
    error_setg(errp, "matrix-encoded-ports requires "
               "DESC:ROW_PC:COL_PC:IDLE_PC[:CONTACT_PC|:ROW_PC:COL_PC[:CONTACT_PC]] "
               "with distinct even PCs");
}
/* split-source-end: 2fec22fa12c3da62 */
/* split-source: a9742da507d9a8bf */


char *msm5xxx_poc_get_experimental_matrix_contact(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    (void)errp;
    return s->experimental_matrix_contact_enabled ?
        g_strdup_printf("%x:%x", s->experimental_matrix_contact_site,
                        s->experimental_matrix_contact_level) : g_strdup("");
}
/* split-source-end: a9742da507d9a8bf */
/* split-source: dbc9fcfdb70b7be0 */


void msm5xxx_poc_set_experimental_matrix_contact(Object *obj,
                                                       const char *value,
                                                       Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint64_t fields[2];
    const char *field = value;

    if (s->experimental_matrix_contact_enabled) {
        goto invalid;
    }
    for (unsigned i = 0; i < 2; i++) {
        const char *end;

        if (!field || !g_ascii_isxdigit(*field) ||
            qemu_strtou64(field, &end, 16, &fields[i]) < 0 ||
            fields[i] > UINT32_MAX || (i == 0 ? *end != ':' : *end != '\0')) {
            goto invalid;
        }
        field = end + 1;
    }
    if ((fields[0] & 1) || fields[0] > UINT32_MAX - 2 ||
        (fields[1] != 0 && fields[1] != 0x10)) {
        goto invalid;
    }
    s->experimental_matrix_contact_site = fields[0];
    s->experimental_matrix_contact_level = fields[1];
    s->experimental_matrix_contact_enabled = true;
    return;

invalid:
    error_setg(errp, "experimental-matrix-contact requires exclusive "
               "CONTACT_PC:LEVEL (hex 0 or 10)");
}
/* split-source-end: dbc9fcfdb70b7be0 */
/* split-source: 25e56ec4e42198f9 */


char *msm5xxx_poc_get_experimental_matrix_status(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    (void)errp;
    return s->experimental_matrix_status_enabled ?
        g_strdup_printf("%x:%x", s->experimental_matrix_status_site,
                        s->experimental_matrix_status_level) : g_strdup("");
}
/* split-source-end: 25e56ec4e42198f9 */
/* split-source: 463de0ba176f4bc3 */


void msm5xxx_poc_set_experimental_matrix_status(Object *obj,
                                                       const char *value,
                                                       Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint64_t fields[2];
    const char *field = value;

    if (s->experimental_matrix_status_enabled) {
        goto invalid;
    }
    for (unsigned i = 0; i < 2; i++) {
        const char *end;

        if (!field || !g_ascii_isxdigit(*field) ||
            qemu_strtou64(field, &end, 16, &fields[i]) < 0 ||
            fields[i] > UINT32_MAX || (i == 0 ? *end != ':' : *end != '\0')) {
            goto invalid;
        }
        field = end + 1;
    }
    if ((fields[0] & 1) || fields[0] > UINT32_MAX - 2 ||
        (fields[1] != 0 && fields[1] != 0x02)) {
        goto invalid;
    }
    s->experimental_matrix_status_site = fields[0];
    s->experimental_matrix_status_level = fields[1];
    s->experimental_matrix_status_enabled = true;
    return;

invalid:
    error_setg(errp, "experimental-matrix-status requires exclusive "
               "STATUS_PC:LEVEL (hex 0 or 2)");
}
/* split-source-end: 463de0ba176f4bc3 */
/* split-source: 5a690575da75cfdb */


char *msm5xxx_poc_get_matrix_low5(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (!s->matrix_input_low5) {
        return g_strdup("");
    }
    return s->matrix_input_sense_site2 ?
        g_strdup_printf("%x:%x:%x:%x", s->matrix_input_descriptor,
                        s->matrix_input_presence_site,
                        s->matrix_input_sense_site,
                        s->matrix_input_sense_site2) :
        g_strdup_printf("%x:%x:%x", s->matrix_input_descriptor,
                        s->matrix_input_presence_site,
                        s->matrix_input_sense_site);
}
/* split-source-end: 5a690575da75cfdb */
/* split-source: 2c8d6788f7f6c139 */


void msm5xxx_poc_set_matrix_low5(Object *obj, const char *value,
                                         Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned descriptor, presence, sense, sense2 = 0, contact1 = 0, contact2 = 0, init = 0;
    char trailing;
    int fields = sscanf(value, "%x:%x:%x:%x:%x:%x%c", &descriptor, &presence,
                        &sense, &contact1, &contact2, &init, &trailing);

    if (fields == 4) {
        contact1 = 0;
    }
    if (s->matrix_input_enabled ||
        (s->board_status_input_descriptor &&
         s->board_status_input_descriptor != 0x01816618 &&
         s->board_status_input_descriptor != 0x0181661c &&
         s->board_status_input_descriptor != 0x01103684) ||
        (fields != 3 && fields != 4 && fields != 5 && fields != 6) ||
        (fields == 3 && sscanf(value, "%x:%x:%x%c", &descriptor, &presence,
                               &sense, &trailing) != 3) ||
        (fields == 4 && sscanf(value, "%x:%x:%x:%x%c", &descriptor, &presence,
                               &sense, &sense2, &trailing) != 4) ||
        (fields == 5 && sscanf(value, "%x:%x:%x:%x:%x%c", &descriptor,
                               &presence, &sense, &contact1, &contact2,
                               &trailing) != 5) ||
        !descriptor || descriptor & 3 ||
        (fields >= 5 && ((descriptor != 0x01816618 &&
                          descriptor != 0x0181661c &&
                          !(fields == 5 && (descriptor == 0x01103684 ||
                                            descriptor == 0x019462c4))) ||
                         !contact1 || !contact2 ||
                         contact1 & 1 || contact2 & 1 || contact1 == contact2 ||
                         (fields == 6 && (!init || (init & 1) ||
                          init == contact1 || init == contact2)))) ||
        descriptor > UINT32_MAX - 0x38 ||
        (s->board_status_input_descriptor &&
         descriptor != s->board_status_input_descriptor) ||
        presence & 1 || sense & 1 ||
        presence == sense || presence > UINT32_MAX - 2 ||
        sense > UINT32_MAX - 2 ||
        (fields == 4 && (!sense2 || sense2 & 1 || sense2 > UINT32_MAX - 2 ||
                         sense2 == presence || sense2 == sense))) {
        error_setg(errp, "matrix-low5 requires exclusive aligned "
                   "DESCRIPTOR:PRESENCE_SITE:SENSE_SITE[:SENSE_SITE2]");
        return;
    }
    s->matrix_input_low5 = true;
    s->matrix_input_contact_precheck[0] = contact1;
    s->matrix_input_contact_precheck[1] = contact2;
    s->matrix_input_contact_precheck[2] = init;
    s->matrix_input_halfword = true;
    s->matrix_input_descriptor = descriptor;
    s->matrix_input_presence_site = presence;
    s->matrix_input_sense_site = sense;
    s->matrix_input_sense_site2 = fields == 4 ? sense2 : 0;
    s->matrix_input_address = MSM5XXX_POC_MSM_BASE + 0x72c;
    s->matrix_input_no_key = 0x1f;
    s->matrix_input_rows = 6;
    s->matrix_input_sideband_mask =
        fields == 6 && descriptor == 0x01816618 ? 0x10 : 0;
    s->matrix_input_sense_bitmap = (1U << 30) | (1U << 29) |
        (1U << 27) | (1U << 23) | (1U << 15);
    s->matrix_input_host_enabled = true;
    s->matrix_input_enabled = true;
}
/* split-source-end: 2c8d6788f7f6c139 */
/* split-source: ba191a6252bd3a68 */


char *msm5xxx_poc_get_matrix_kp_low5(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    (void)errp;
    return s->matrix_input_kp_low5 ?
        g_strdup_printf("%x:%x:%x:%x:%x", s->matrix_input_descriptor,
                        s->matrix_input_presence_site, s->matrix_input_sense_site,
                        s->matrix_input_contact_site, s->matrix_input_kp_contact2) : g_strdup("");
}
/* split-source-end: ba191a6252bd3a68 */
/* split-source: b5884be330ce104c */


char *msm5xxx_poc_get_matrix_sv130(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    (void)errp;
    return g_strdup(s->matrix_input_sv130_low5 ? "on" : "");
}
/* split-source-end: b5884be330ce104c */
/* split-source: 07b8f70178d4057b */


void msm5xxx_poc_set_matrix_sv130(Object *obj, const char *value,
                                         Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    if (strcmp(value, "on") || s->matrix_input_enabled ||
        s->board_status_input_enabled) {
        error_setg(errp, "matrix-sv130 requires exclusive source-qualified GPIO");
        return;
    }
    msm5xxx_poc_set_matrix_low5(obj, "18383f4:82194:822ba", errp);
    if (!s->matrix_input_enabled) {
        return;
    }
    s->matrix_input_sv130_low5 = true;
    s->matrix_input_contact_site = 0x822d6;
}
/* split-source-end: 07b8f70178d4057b */
/* split-source: b1431ecab83db185 */


void msm5xxx_poc_set_matrix_kp_low5(Object *obj, const char *value,
                                           Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned descriptor, presence, sense, contact, contact2;
    char trailing;
    char base[64];

    if (s->matrix_input_enabled ||
        sscanf(value, "%x:%x:%x:%x:%x%c", &descriptor, &presence, &sense,
               &contact, &contact2, &trailing) != 5 || !contact || !contact2 ||
        ((contact | contact2) & 1) || contact == contact2 ||
        contact == presence || contact == sense || contact2 == presence ||
        contact2 == sense || s->board_status_input_enabled) {
        error_setg(errp, "matrix-kp-low5 requires exclusive descriptor and read sites");
        return;
    }
    snprintf(base, sizeof(base), "%x:%x:%x", descriptor, presence, sense);
    msm5xxx_poc_set_matrix_low5(obj, base, errp);
    if (!s->matrix_input_enabled) {
        return;
    }
    s->matrix_input_kp_low5 = true;
    s->matrix_input_contact_site = contact;
    s->matrix_input_kp_contact2 = contact2;
}
/* split-source-end: b1431ecab83db185 */
/* split-source: b315128968c86732 */


char *msm5xxx_poc_get_matrix_loop(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    (void)errp;
    return s->matrix_input_loop ?
        g_strdup_printf("%x:%x:%x:%x", s->matrix_input_descriptor,
            s->matrix_input_contact_site, s->matrix_input_presence_site,
            s->matrix_input_sense_site) : g_strdup("");
}
/* split-source-end: b315128968c86732 */
/* split-source: 3c48b41528aef459 */


void msm5xxx_poc_set_matrix_loop(Object *obj, const char *value,
                                       Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned descriptor, contact, presence, row;
    uint64_t fields[4];
    const char *field = value;

    for (unsigned i = 0; i < 4; i++) {
        const char *end;

        if (!g_ascii_isxdigit(*field) ||
            qemu_strtou64(field, &end, 16, &fields[i]) < 0 ||
            fields[i] > UINT32_MAX || (i == 3 ? *end != 0 : *end != ':')) {
            error_setg(errp, "matrix-halfword-loop requires four bounded hex fields");
            return;
        }
        field = end + 1;
    }
    descriptor = fields[0]; contact = fields[1];
    presence = fields[2]; row = fields[3];

    if (s->matrix_input_enabled ||
        (s->board_status_input_descriptor &&
         s->board_status_input_descriptor != descriptor) ||
        !descriptor || descriptor & 3 ||
        descriptor > UINT32_MAX - 0x38 || contact & 1 || presence & 1 ||
        row & 1 || contact == presence || contact == row || presence == row ||
        contact > UINT32_MAX - 2 || presence > UINT32_MAX - 2 ||
        row > UINT32_MAX - 2) {
        error_setg(errp, "matrix-halfword-loop requires exclusive aligned "
                   "DESCRIPTOR:CONTACT:PRESENCE:ROW");
        return;
    }
    s->matrix_input_loop = s->matrix_input_halfword = true;
    s->matrix_input_descriptor = descriptor;
    s->matrix_input_contact_site = contact;
    s->matrix_input_presence_site = presence;
    s->matrix_input_sense_site = row;
    s->matrix_input_address = MSM5XXX_POC_MSM_BASE + 0x72c;
    s->matrix_input_no_key = 31;
    s->matrix_input_rows = 6;
    s->matrix_input_sideband_mask = 0;
    s->matrix_input_sense_bitmap = (1U << 30) | (1U << 29) |
                                  (1U << 27) | (1U << 23);
    s->matrix_input_host_enabled = s->matrix_input_enabled = true;
}
/* split-source-end: 3c48b41528aef459 */
/* split-source: a5530630b649c0d5 */


char *msm5xxx_poc_get_matrix_external_wires(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    (void)errp;
    if (!s->matrix_input_external_wires) {
        return g_strdup("");
    }
    return g_strdup_printf("%x:%x:%x:%x:%x:%x:%x", s->matrix_input_address,
        (unsigned)s->matrix_input_no_key,
        (unsigned)s->matrix_input_external_active_high,
        s->matrix_input_wire_port[0], (unsigned)s->matrix_input_wire_mask[0],
        s->matrix_input_wire_port[1], (unsigned)s->matrix_input_wire_mask[1]);
}
/* split-source-end: a5530630b649c0d5 */
/* split-source: 8460f207bb8fdf10 */


void msm5xxx_poc_set_matrix_external_wires(Object *obj,
                                                  const char *value,
                                                  Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint64_t fields[7];
    const char *field = value;
    unsigned rows = 0;
    uint32_t senses = 0;

    if (s->cpu || s->matrix_input_enabled) {
        goto invalid;
    }
    for (unsigned index = 0; index < ARRAY_SIZE(fields); index++) {
        const char *end;

        if (!field || !g_ascii_isxdigit(*field) ||
            qemu_strtou64(field, &end, 16, &fields[index]) < 0 ||
            fields[index] > UINT32_MAX ||
            (index + 1 == ARRAY_SIZE(fields) ? *end != '\0' : *end != ':')) {
            goto invalid;
        }
        field = end + 1;
    }
    if (!msm5xxx_poc_matrix_external_word_address(fields[0]) ||
        !msm5xxx_poc_matrix_external_word_address(fields[3]) ||
        !msm5xxx_poc_matrix_external_word_address(fields[5]) ||
        fields[0] == fields[3] || fields[0] == fields[5] ||
        fields[3] == fields[5] || !fields[1] || fields[1] > 0x1f ||
        (fields[1] & (fields[1] + 1)) || fields[2] > 1 ||
        !fields[4] || fields[4] > UINT16_MAX ||
        !fields[6] || fields[6] > UINT16_MAX) {
        goto invalid;
    }
    for (unsigned port = 0; port < 2; port++) {
        unsigned bits = fields[4 + port * 2];

        while (bits) {
            rows++;
            bits &= bits - 1;
        }
    }
    if (rows > 8) {
        goto invalid;
    }
    for (unsigned bit = 1; bit <= fields[1]; bit <<= 1) {
        senses |= 1U << (fields[1] & ~bit);
    }
    s->matrix_input_external_wires = true;
    s->matrix_input_external_active_high = fields[2];
    s->matrix_input_address = fields[0];
    s->matrix_input_no_key = fields[1];
    s->matrix_input_wire_port[0] = fields[3];
    s->matrix_input_wire_mask[0] = fields[4];
    s->matrix_input_wire_port[1] = fields[5];
    s->matrix_input_wire_mask[1] = fields[6];
    s->matrix_input_rows = rows;
    s->matrix_input_sense_bitmap = senses;
    s->matrix_input_host_enabled = true;
    s->matrix_input_enabled = true;
    return;

invalid:
    error_setg(errp, "matrix-external-wires requires exclusive aligned "
               "SENSE:LOW_MASK:ACTIVE_LEVEL:PORT0:MASK0:PORT1:MASK1 within CS09");
}
/* split-source-end: 8460f207bb8fdf10 */
/* split-source: d8244d2dfae0b21a */


bool msm5xxx_poc_get_matrix_electrical(Object *obj, Error **errp)
{
    return MSM5XXX_POC_MACHINE(obj)->matrix_input_electrical;
}
/* split-source-end: d8244d2dfae0b21a */
/* split-source: dca92ac357d755d5 */


void msm5xxx_poc_set_matrix_electrical(Object *obj, bool value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    if (s->cpu) {
        error_setg(errp, "matrix-halfword-electrical must be set before realization");
        return;
    }
    s->matrix_input_electrical = value;
}
/* split-source-end: dca92ac357d755d5 */
/* split-source: aa5aafa118a4dc7c */


char *msm5xxx_poc_get_sbi_battery_input(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    return s->sbi_battery_input_enabled ?
        g_strdup_printf("%s%02x:%02x", s->sbi_battery_a00 ? "a00:" : "",
                        s->sbi_battery_selector,
                        s->sbi_battery_value) : g_strdup("");
}
/* split-source-end: aa5aafa118a4dc7c */
/* split-source: 41949bd37e557683 */


void msm5xxx_poc_set_sbi_battery_input(Object *obj, const char *value,
                                            Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned selector, raw;
    size_t length;
    bool a00 = g_str_has_prefix(value, "a00:");
    if (a00) {
        value += 4;
    }
    length = strlen(value);
    if (!length && !a00) {
        s->sbi_battery_input_enabled = false;
        return;
    }
    if (length != 5 || value[2] != ':' ||
        !g_ascii_isxdigit(value[0]) || !g_ascii_isxdigit(value[1]) ||
        !g_ascii_isxdigit(value[3]) || !g_ascii_isxdigit(value[4]) ||
        sscanf(value, "%2x:%2x", &selector, &raw) != 2 ||
        (a00 ? (selector & ~0x7e) != 0 :
         selector != 0x20 && selector != 0x40 && selector != 0x60)) {
        error_setg(errp, "sbi-battery-input requires legacy mux 20/40/60 or a00 mux 00..7e, and an ADC byte");
        return;
    }
    s->sbi_battery_a00 = a00;
    s->sbi_battery_selector = selector;
    s->sbi_battery_value = raw;
    s->sbi_battery_input_enabled = true;
}
/* split-source-end: 41949bd37e557683 */
/* split-source: 355f119df1ec95a1 */


char *msm5xxx_poc_get_sd810_fold_irq(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    (void)errp;
    return s->sd810_fold_irq_enabled ?
        g_strdup_printf("%x:%x:%x:%x:%x", s->sd810_fold_group,
                        s->sd810_fold_vector, s->sd810_fold_callback,
                        s->sd810_fold_parent_slot, s->sd810_fold_parent_handler) :
        g_strdup("");
}
/* split-source-end: 355f119df1ec95a1 */
/* split-source: 7798d9b4e3c5fc14 */


void msm5xxx_poc_set_sd810_fold_irq(Object *obj, const char *value,
                                           Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned group, vector, callback, slot, handler;
    int consumed = -1;

    if (s->sd810_fold_irq_enabled ||
        sscanf(value, "%x:%x:%x:%x:%x%n", &group, &vector, &callback,
               &slot, &handler, &consumed) != 5 || consumed < 0 ||
        value[consumed] || !group || !vector || !callback || !slot ||
        !handler || ((group | vector | slot) & 3) || !(callback & 1) ||
        !(handler & 1) || group < 0x54 || slot != group - 0x54) {
        error_setg(errp, "sd810-fold-irq requires GROUP:VECTOR:CALLBACK:SLOT:HANDLER");
        return;
    }
    s->sd810_fold_group = group;
    s->sd810_fold_vector = vector;
    s->sd810_fold_callback = callback;
    s->sd810_fold_parent_slot = slot;
    s->sd810_fold_parent_handler = handler;
    s->sd810_fold_irq_enabled = true;
}
/* split-source-end: 7798d9b4e3c5fc14 */

