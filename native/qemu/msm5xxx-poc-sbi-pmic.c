#include "msm5xxx-poc-internal.h"

/* split-source: f17561f5a92e0c54 */


static uint16_t msm5xxx_poc_sbi_status_value(MSM5xxxPOCMachineState *s)
{
    return ((s->sbi_control & 0x00c0) << 8) |
           ((s->sbi_control & 0x003f) << 8) |
           ((s->sbi_control & 0x0600) >> 3) |
           ((s->sbi_control & 0x0800) >> 6) |
           (s->sbi_read_full ? 0x02 : 0);
}
/* split-source-end: f17561f5a92e0c54 */
/* split-source: f340f344c201461c */


static void msm5xxx_poc_sbi_reject(MSM5xxxPOCMachineState *s)
{
    s->sbi_status = MSM5XXX_POC_SBI_REJECTED;
    s->sbi_read_pending = false;
    s->sbi_read_full = false;
}
/* split-source-end: f340f344c201461c */
/* split-source: 4b4a53338d5ce28f */


static uint64_t msm5xxx_poc_sbi_read(void *opaque, hwaddr offset,
                                     unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint64_t backing;

    if (offset + size > MSM5XXX_POC_SBI_SIZE) {
        return 0;
    }
    s->sbi_reads++;
    backing = msm5xxx_poc_backing_read(s->sbi_backing, offset, size);

    if (s->sbi_status == MSM5XXX_POC_SBI_CANDIDATE) {
        if (offset != 0 || size != 2) {
            msm5xxx_poc_sbi_reject(s);
            return backing;
        }
        if (s->sbi_validation_phase == 0) {
            s->sbi_validation_phase = 1;
        } else if (s->sbi_validation_phase == 2) {
            s->sbi_status = MSM5XXX_POC_SBI_ACCEPTED;
            s->sbi_validation_phase = 3;
        } else {
            msm5xxx_poc_sbi_reject(s);
            return backing;
        }
    }

    if (offset == 0 && size == 2 &&
        (s->sbi_status == MSM5XXX_POC_SBI_CANDIDATE ||
         s->sbi_status == MSM5XXX_POC_SBI_ACCEPTED)) {
        if (s->sbi_status == MSM5XXX_POC_SBI_ACCEPTED) {
            if (s->sbi_board_adc_phase == 4 ||
                s->sbi_board_adc_phase == 6 ||
                s->sbi_board_adc_phase == 8 ||
                s->sbi_board_adc_phase == 10) {
                s->sbi_board_adc_phase++;
            } else if (s->sbi_board_adc_phase != 5 &&
                       s->sbi_board_adc_phase != 7 &&
                       s->sbi_board_adc_phase != 9 &&
                       s->sbi_board_adc_phase != 11) {
                s->sbi_board_adc_phase = 0;
            }
        }
        return msm5xxx_poc_sbi_status_value(s);
    }
    if (offset == 0x0c && size == 2 &&
        s->sbi_status == MSM5XXX_POC_SBI_ACCEPTED) {
        if (s->sbi_board_adc_phase == 9 && s->board_adc_value <= UINT8_MAX) {
            uint8_t raw = s->board_adc_value;
            if (s->sbi_battery_input_enabled && !s->sbi_battery_a00 &&
                (s->sbi_board_adc_selector & 0x60) == s->sbi_battery_selector) {
                raw = s->sbi_battery_value;
            }
            backing = (backing & 0xff00) | raw;
            s->sbi_board_adc_responses++;
        }
        s->sbi_board_adc_phase = 0;
        s->sbi_board_adc_selector = 0;
        s->sbi_read_full = false;
    }
    return backing;
}
/* split-source-end: 4b4a53338d5ce28f */
/* split-source: ee37a4dc6f2c2ad1 */


static void msm5xxx_poc_sbi_write(void *opaque, hwaddr offset,
                                  uint64_t value, unsigned size)
{
    static const hwaddr bootstrap_offsets[] = { 0, 0, 4, 0x0c, 0x10, 0x10 };
    static const unsigned bootstrap_sizes[] = { 1, 1, 2, 2, 1, 1 };
    static const uint16_t bootstrap_values[] = {
        0x45, 0xc5, 0x085f, 0x041f, 0, 1,
    };
    MSM5xxxPOCMachineState *s = opaque;
    bool became_candidate = false;
    bool first_event;

    if (offset + size > MSM5XXX_POC_SBI_SIZE) {
        return;
    }
    s->sbi_writes++;
    first_event = offset == bootstrap_offsets[0] &&
                  size == bootstrap_sizes[0] &&
                  value == bootstrap_values[0];
    if (s->sbi_status == MSM5XXX_POC_SBI_OBSERVING) {
        unsigned phase = s->sbi_bootstrap_phase;

        if (offset == bootstrap_offsets[phase] &&
            size == bootstrap_sizes[phase] &&
            value == bootstrap_values[phase]) {
            if (++s->sbi_bootstrap_phase == G_N_ELEMENTS(bootstrap_offsets)) {
                s->sbi_status = MSM5XXX_POC_SBI_CANDIDATE;
                became_candidate = true;
            }
        } else {
            s->sbi_bootstrap_phase = first_event;
        }
    }

    if (s->sbi_status == MSM5XXX_POC_SBI_CANDIDATE && !became_candidate) {
        if (s->sbi_validation_phase == 1 &&
            offset == 0x0c && size == 2 && value == 0x0900) {
            s->sbi_validation_phase = 2;
        } else {
            msm5xxx_poc_sbi_reject(s);
        }
    }

    msm5xxx_poc_backing_write(s->sbi_backing, offset, value, size);
    if (offset == 4 && size == 2) {
        s->sbi_control = value & 0x0fff;
        s->sbi_board_adc_selector = 0;
        s->sbi_board_adc_phase =
            s->sbi_status == MSM5XXX_POC_SBI_ACCEPTED && value == 0x086a;
    } else if (offset == 0x0c && size == 2 &&
               s->sbi_status == MSM5XXX_POC_SBI_ACCEPTED) {
        if (s->sbi_board_adc_phase == 1 &&
            (value & 0xff80) == 0x0a80) {
            s->sbi_board_adc_selector = value;
            s->sbi_board_adc_phase++;
        } else if ((s->sbi_board_adc_phase == 5 &&
                    value == (s->sbi_board_adc_selector & ~0x0080)) ||
                   (s->sbi_board_adc_phase == 7 && value == 0x8b00)) {
            s->sbi_board_adc_phase++;
        } else if (s->sbi_board_adc_phase == 7 && value == 0x0c80) {
            /* Optional setup write must complete its own status poll. */
            s->sbi_board_adc_phase = 10;
        } else if (s->sbi_board_adc_phase == 11 && value == 0x8b00) {
            s->sbi_board_adc_phase = 8;
        } else {
            s->sbi_board_adc_phase = 0;
        }
        s->sbi_read_pending = value & 0x8000;
        if (s->sbi_read_pending && s->sbi_started) {
            s->sbi_read_pending = false;
            s->sbi_read_full = true;
        }
    } else if (offset == 0x10 && size == 1) {
        if ((s->sbi_board_adc_phase == 2 && value == 0) ||
            (s->sbi_board_adc_phase == 3 && value == 1)) {
            s->sbi_board_adc_phase++;
        } else {
            s->sbi_board_adc_phase = 0;
        }
        s->sbi_started = value & 1;
        if (s->sbi_status == MSM5XXX_POC_SBI_ACCEPTED &&
            s->sbi_started && s->sbi_read_pending) {
            s->sbi_read_pending = false;
            s->sbi_read_full = true;
        }
    }
}
/* split-source-end: ee37a4dc6f2c2ad1 */
/* split-source: 92e273b806a5d66f */


const MemoryRegionOps msm5xxx_poc_sbi_ops = {
    .read = msm5xxx_poc_sbi_read,
    .write = msm5xxx_poc_sbi_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 2,
    .impl.min_access_size = 1,
    .impl.max_access_size = 2,
};
/* split-source-end: 92e273b806a5d66f */
/* split-source: aa901fd12fb9c657 */


void msm5xxx_poc_sbi_a00_reset(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;

    memset(s->sbi_a00_backing, 0, sizeof(s->sbi_a00_backing));
    memset(s->sbi_a00_pmic, 0, sizeof(s->sbi_a00_pmic));
    s->sbi_a00_count = 0;
    s->sbi_a00_completion = 0;
}
/* split-source-end: aa901fd12fb9c657 */
/* split-source: b689843549c6810e */


static void msm5xxx_poc_sbi_a00_transfer(MSM5xxxPOCMachineState *s)
{
    unsigned i;
    uint32_t slave = msm5xxx_poc_backing_read(s->sbi_a00_backing, 4, 4) & 0x3f;

    if (slave != 0x22 || !s->sbi_a00_count ||
        s->sbi_a00_count > G_N_ELEMENTS(s->sbi_a00_queue)) {
        s->sbi_a00_count = 0;
        return;
    }
    for (i = 0; i < s->sbi_a00_count; i++) {
        uint16_t command = s->sbi_a00_queue[i];
        unsigned reg = (command >> 8) & 0x7f;
        uint8_t value;

        if (command & 0x8000) {
            value = s->sbi_a00_pmic[reg];
            msm5xxx_poc_backing_write(s->sbi_a00_backing, 0x0c + i * 4,
                                      value, 2);
        } else {
            s->sbi_a00_pmic[reg] = command;
            if (reg == 0x32) {
                s->sbi_a00_pmic[0x33] =
                    s->sbi_battery_input_enabled && s->sbi_battery_a00 &&
                    (s->sbi_a00_pmic[0x30] & 0x7e) == s->sbi_battery_selector ?
                    s->sbi_battery_value : s->board_adc_value;
                s->sbi_a00_pmic[0x34] = 1;
            }
        }
    }
    s->sbi_a00_count = 0;
    s->sbi_a00_completion |= 0x10000;
}
/* split-source-end: b689843549c6810e */
/* split-source: 8aa3d5005885408f */


static uint64_t msm5xxx_poc_sbi_a00_read(void *opaque, hwaddr offset,
                                        unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (offset + size > sizeof(s->sbi_a00_backing)) {
        return 0;
    }
    return msm5xxx_poc_backing_read(s->sbi_a00_backing, offset, size);
}
/* split-source-end: 8aa3d5005885408f */
/* split-source: 2fada48b38fcd940 */


static void msm5xxx_poc_sbi_a00_write(void *opaque, hwaddr offset,
                                     uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t old_start = s->sbi_a00_backing[0x10];

    if (offset + size > sizeof(s->sbi_a00_backing)) {
        return;
    }
    if (offset == 0x0c && size != 2) {
        s->sbi_a00_count = G_N_ELEMENTS(s->sbi_a00_queue) + 1;
        return;
    }
    if (offset == 0x0c && size == 2) {
        if (s->sbi_a00_count < G_N_ELEMENTS(s->sbi_a00_queue)) {
            s->sbi_a00_queue[s->sbi_a00_count++] = value;
        } else {
            /* Reject an overflowing transaction, never acknowledge it. */
            s->sbi_a00_count = G_N_ELEMENTS(s->sbi_a00_queue) + 1;
        }
        return;
    }
    msm5xxx_poc_backing_write(s->sbi_a00_backing, offset, value, size);
    if (offset == 0x10 && size == 1 && old_start == 0 && value == 1) {
        msm5xxx_poc_sbi_a00_transfer(s);
    }
}
/* split-source-end: 2fada48b38fcd940 */
/* split-source: b468fbafef1aefb2 */


uint64_t msm5xxx_poc_sbi_a80_read(void *opaque, hwaddr offset,
                                        unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (!size || size > 4 || offset >= 4 || size > 4 - offset) {
        return 0;
    }
    return (s->sbi_a00_completion >> (offset * 8)) &
           (UINT32_MAX >> ((4 - size) * 8));
}
/* split-source-end: b468fbafef1aefb2 */
/* split-source: d5c797ed09fc87ee */


void msm5xxx_poc_sbi_a80_write(void *opaque, hwaddr offset,
                                     uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (!size || size > 4 || offset >= 4 || size > 4 - offset) {
        return;
    }
    s->sbi_a00_completion &= ~(value << (offset * 8));
}
/* split-source-end: d5c797ed09fc87ee */
/* split-source: afd84e9777331045 */


const MemoryRegionOps msm5xxx_poc_sbi_a00_ops = {
    .read = msm5xxx_poc_sbi_a00_read,
    .write = msm5xxx_poc_sbi_a00_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1, .valid.max_access_size = 4,
    .impl.min_access_size = 1, .impl.max_access_size = 4,
};
/* split-source-end: afd84e9777331045 */
/* split-source: 98d7e446c1e1f8a7 */


const MemoryRegionOps msm5xxx_poc_sbi_a80_ops = {
    .read = msm5xxx_poc_sbi_a80_read,
    .write = msm5xxx_poc_sbi_a80_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1, .valid.max_access_size = 4,
    .impl.min_access_size = 1, .impl.max_access_size = 4,
};
/* split-source-end: 98d7e446c1e1f8a7 */
/* split-source: 8f4b756a79f98b12 */


typedef struct PmicPins {
    uint16_t output, input, direction, select_port;
    uint8_t width, data, clock, select;
} PmicPins;
/* split-source-end: 8f4b756a79f98b12 */
/* split-source: f68ae399f5a2fc57 */


/* Separate select uses an active-high strobe and paired R/W bits. */
static const PmicPins pmic_pins[] = {
    { 0x6e8, 0x720, 0x6f4, 0x6e8, 4, 9, 10, 16 },
    { 0x668, 0x668, 0x678, 0x668, 2, 3, 4, 1 },
    { 0x668, 0x668, 0x678, 0x668, 2, 3, 4, 2 },
    { 0x6e8, 0x720, 0x6f4, 0x6e8, 4, 18, 19, 16 },
    { 0x724, 0x724, 0x730, 0x728, 2, 14, 8, 9 },
};
/* split-source-end: f68ae399f5a2fc57 */
/* split-source: 732d8ff162d5885a */



static uint32_t msm5xxx_poc_pmic_offset(MSM5xxxPOCMachineState *s, unsigned n)
{
    const PmicPins *pins = &pmic_pins[s->pmic_control_variant];
    const uint16_t ports[] = { pins->output, pins->input == pins->output ?
                               pins->select_port : pins->input, pins->direction };

    return ports[n];
}
/* split-source-end: 732d8ff162d5885a */
/* split-source: ccf1f8222c329022 */


static void msm5xxx_poc_pmic_control_reset(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;
    const PmicPins *pins = &pmic_pins[s->pmic_control_variant];

    if (pins->select_port != pins->output) {
        msm5xxx_pmic_serial_reset(&s->pmic_serial, NULL);
        s->pmic_serial.paired_command = true;
        /* shortcut: only the power status is known until more readers are traced. */
        s->pmic_serial.registers[0x20] = s->pmic_control_defaults[0];
    } else {
        msm5xxx_pmic_serial_reset(&s->pmic_serial, s->pmic_control_defaults);
    }
}
/* split-source-end: ccf1f8222c329022 */
/* split-source: b242e54d5202410d */


static uint64_t msm5xxx_poc_pmic_control_read(void *opaque, hwaddr offset,
                                             unsigned size)
{
    typeof(((MSM5xxxPOCMachineState *)0)->pmic_control_context[0]) *context = opaque;
    MSM5xxxPOCMachineState *s = context->machine;
    uint8_t *msm = memory_region_get_ram_ptr(&s->msm);
    uint32_t address = context->offset + offset;
    const PmicPins *pins = &pmic_pins[s->pmic_control_variant];
    unsigned data_bit = pins->data;
    bool output = msm5xxx_poc_backing_read(msm, pins->direction, pins->width) &
                  (1u << data_bit);
    bool high;
    uint64_t value;
    uint32_t byte = pins->input + data_bit / 8;

    if (context->offset == 0x720) {
        value = msm5xxx_poc_gpio_bank_read(s, offset, size);
    } else {
        value = msm5xxx_poc_backing_read(msm, address, size);
        value = msm5xxx_poc_gpio_input_merge(s, MSM5XXX_POC_MSM_BASE + address,
                                             value, size);
    }

    if (!output && address <= byte && byte < address + size &&
        msm5xxx_pmic_serial_input(&s->pmic_serial, &high)) {
        uint64_t mask = UINT64_C(1) << ((byte - address) * 8 + data_bit % 8);
        value = high ? value | mask : value & ~mask;
    }
    return value;
}
/* split-source-end: b242e54d5202410d */
/* split-source: 9b2d0c8106c03289 */


static void msm5xxx_poc_pmic_control_write(void *opaque, hwaddr offset,
                                          uint64_t value, unsigned size)
{
    typeof(((MSM5xxxPOCMachineState *)0)->pmic_control_context[0]) *context = opaque;
    MSM5xxxPOCMachineState *s = context->machine;
    uint8_t *msm = memory_region_get_ram_ptr(&s->msm);
    const PmicPins *pins = &pmic_pins[s->pmic_control_variant];
    unsigned width = pins->width;
    uint32_t port = pins->output;
    uint32_t direction = pins->direction;
    unsigned data = pins->data;
    unsigned clock = pins->clock;
    bool selected;
    uint32_t old_lines = msm5xxx_poc_backing_read(msm, port, width);
    uint32_t old_direction = msm5xxx_poc_backing_read(msm, direction, width);
    uint64_t reads = s->pmic_serial.reads, writes = s->pmic_serial.writes;
    uint32_t lines, dirs;

    if (context->offset == 0x720) {
        msm5xxx_poc_gpio_bank_write(s, offset, value, size);
        return;
    }
    msm5xxx_poc_backing_write(msm, context->offset + offset, value, size);
    lines = msm5xxx_poc_backing_read(msm, port, width);
    dirs = msm5xxx_poc_backing_read(msm, direction, width);
    selected = pins->select_port == port ?
        !(lines & (1u << pins->select)) :
        (msm5xxx_poc_backing_read(msm, pins->select_port, width) & (1u << pins->select));
    msm5xxx_pmic_serial_step(&s->pmic_serial,
        old_lines & (1u << clock), lines & (1u << clock),
        old_direction & (1u << data), dirs & (1u << data),
        lines & (1u << data), selected);
    if (s->pmic_serial.reads != reads || s->pmic_serial.writes != writes) {
        qemu_log_mask(LOG_UNIMP, "pmic-serial variant=%u %s reg=%02x value=%02x\n",
                      s->pmic_control_variant,
                      s->pmic_serial.writes != writes ? "write" : "read",
                      s->pmic_serial.address,
                      s->pmic_serial.registers[s->pmic_serial.address]);
    }
}
/* split-source-end: 9b2d0c8106c03289 */
/* split-source: 8b004ec086203764 */


static const MemoryRegionOps msm5xxx_poc_pmic_control_ops = {
    .read = msm5xxx_poc_pmic_control_read,
    .write = msm5xxx_poc_pmic_control_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};
/* split-source-end: 8b004ec086203764 */
/* split-source: 55903d035af0db85 */


void msm5xxx_poc_pmic_control_init(MachineState *machine,
                                         MSM5xxxPOCMachineState *s)
{
    const PmicPins *pins = &pmic_pins[s->pmic_control_variant];
    unsigned width = pins->width;

    if (!s->pmic_control_enabled) {
        return;
    }
    if (s->experimental_contract_gpio_pmic_serial) {
        error_report("pmic-control conflicts with the legacy serial contract");
        exit(EXIT_FAILURE);
    }
    for (unsigned n = 0; n < 3; n++) {
        uint32_t offset = msm5xxx_poc_pmic_offset(s, n);
        if (n == 1 && offset == pins->output) {
            continue;
        }
        for (unsigned i = 0; i < width; i++) {
            MemoryRegionSection section = memory_region_find(get_system_memory(),
                MSM5XXX_POC_MSM_BASE + offset + i, 1);
            bool conflict = section.mr != &s->msm &&
                !(offset == 0x720 && n == 1 &&
                  section.mr == &s->gpio_bank_region);
            memory_region_unref(section.mr);
            if (conflict) {
                error_report("pmic-control GPIO conflicts with the final memory map");
                exit(EXIT_FAILURE);
            }
        }
        s->pmic_control_context[n].machine = s;
        s->pmic_control_context[n].offset = offset;
        memory_region_init_io(&s->pmic_control_regions[n], OBJECT(machine),
            &msm5xxx_poc_pmic_control_ops, &s->pmic_control_context[n],
            "msm5xxx-poc.pmic-control", width);
        memory_region_add_subregion_overlap(get_system_memory(),
            MSM5XXX_POC_MSM_BASE + offset, &s->pmic_control_regions[n], 3);
    }
    s->pmic_control_realized = true;
    qemu_register_reset(msm5xxx_poc_pmic_control_reset, s);
    msm5xxx_poc_pmic_control_reset(s);
}
/* split-source-end: 55903d035af0db85 */
/* split-source: a116bdfd5c813412 */


char *msm5xxx_poc_get_pmic_control(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    GString *value = g_string_new(NULL);
    if (s->pmic_control_enabled) {
        g_string_append_printf(value, "%u:", s->pmic_control_variant);
        for (unsigned i = 0; i < 8; i++) {
            g_string_append_printf(value, "%02x", s->pmic_control_defaults[i]);
        }
    }
    return g_string_free(value, false);
}
/* split-source-end: a116bdfd5c813412 */
/* split-source: fee269635560631d */


void msm5xxx_poc_set_pmic_control(Object *obj, const char *value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint8_t defaults[8];
    if (s->pmic_control_realized) {
        error_setg(errp, "pmic-control must be selected before realization");
        return;
    }
    if (!value || strlen(value) != 18 || value[0] < '0' || value[0] > '4' || value[1] != ':') {
        error_setg(errp, "pmic-control requires variant 0..4 and eight reset bytes");
        return;
    }
    for (unsigned i = 0; i < 8; i++) {
        int high = g_ascii_xdigit_value(value[2 + 2 * i]);
        int low = g_ascii_xdigit_value(value[3 + 2 * i]);
        if (high < 0 || low < 0 || high * 16 + low > 31) {
            error_setg(errp, "pmic-control reset low-five bits must be 00..1f");
            return;
        }
        defaults[i] = high * 16 + low;
        if (value[0] == '4' && i && defaults[i]) {
            error_setg(errp, "paired PMIC only accepts one power status byte");
            return;
        }
    }
    memcpy(s->pmic_control_defaults, defaults, 8);
    s->pmic_control_variant = value[0] - '0';
    s->pmic_control_enabled = true;
}
/* split-source-end: fee269635560631d */
/* split-source: 2c7862f283cfb179 */


char *msm5xxx_poc_get_pmic_control_state(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    return g_strdup_printf("{\"reads\":%" PRIu64 ",\"writes\":%" PRIu64 "}",
        s->pmic_serial.reads, s->pmic_serial.writes);
}
/* split-source-end: 2c7862f283cfb179 */
/* split-source: b7eb3411ee0ac95d */

bool msm5xxx_poc_get_sbi(Object *obj, Error **errp)
{
    return MSM5XXX_POC_MACHINE(obj)->sbi_enabled;
}
/* split-source-end: b7eb3411ee0ac95d */
/* split-source: 4f60c3076d93849f */


bool msm5xxx_poc_get_sbi_a00(Object *obj, Error **errp)
{
    return MSM5XXX_POC_MACHINE(obj)->sbi_a00_enabled;
}
/* split-source-end: 4f60c3076d93849f */
/* split-source: 6dece4190be89a78 */


void msm5xxx_poc_set_sbi_a00(Object *obj, bool value, Error **errp)
{
    MSM5XXX_POC_MACHINE(obj)->sbi_a00_enabled = value;
}
/* split-source-end: 6dece4190be89a78 */
/* split-source: 8879abddb8bcddfb */


void msm5xxx_poc_set_sbi(Object *obj, bool value, Error **errp)
{
    (void)errp;
    MSM5XXX_POC_MACHINE(obj)->sbi_enabled = value;
}
/* split-source-end: 8879abddb8bcddfb */
/* split-source: 188515a70e4e5f66 */


void msm5xxx_poc_get_board_adc_value(Object *obj, Visitor *v,
                                             const char *name, void *opaque,
                                             Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint32_t value = s->board_adc_value;

    visit_type_uint32(v, name, &value, errp);
}
/* split-source-end: 188515a70e4e5f66 */
/* split-source: 7267462a2dd793d8 */


void msm5xxx_poc_set_board_adc_value(Object *obj, Visitor *v,
                                             const char *name, void *opaque,
                                             Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint32_t value;

    if (!visit_type_uint32(v, name, &value, errp)) {
        return;
    }
    if (value > UINT8_MAX) {
        error_setg(errp, "board-adc-value must be between 0 and 255");
        return;
    }
    s->board_adc_value = value;
}
/* split-source-end: 7267462a2dd793d8 */
