#include "msm5xxx-poc-internal.h"

static void msm5xxx_poc_sbi_reject(MSM5xxxPOCMachineState *s);
static uint64_t msm5xxx_poc_sbi_read(void *opaque, hwaddr offset,
                                     unsigned size);
static void msm5xxx_poc_sbi_write(void *opaque, hwaddr offset,
                                  uint64_t value, unsigned size);
static void msm5xxx_poc_sbi_a00_transfer(MSM5xxxPOCMachineState *s);
static uint64_t msm5xxx_poc_sbi_a00_read(void *opaque, hwaddr offset,
                                        unsigned size);
static void msm5xxx_poc_sbi_a00_write(void *opaque, hwaddr offset,
                                     uint64_t value, unsigned size);
static uint32_t msm5xxx_poc_pmic_offset(MSM5xxxPOCMachineState *s, unsigned n);
static void msm5xxx_poc_pmic_control_reset(void *opaque);
static uint64_t msm5xxx_poc_pmic_control_read(void *opaque, hwaddr offset,
                                             unsigned size);
static void msm5xxx_poc_pmic_control_write(void *opaque, hwaddr offset,
                                          uint64_t value, unsigned size);
/* split-source: 3f52c2f050ac66d4 */


uint16_t msm5xxx_poc_sbi_status_value(MSM5xxxPOCMachineState *s)
{
    return ((s->sbi_control & 0x00c0) << 8) |
           ((s->sbi_control & 0x003f) << 8) |
           ((s->sbi_control & 0x0600) >> 3) |
           ((s->sbi_control & 0x0800) >> 6) |
           (s->sbi_read_full ? 0x02 : 0);
}
/* split-source-end: 3f52c2f050ac66d4 */
/* split-source: 672ebaf85644b726 */


static void msm5xxx_poc_sbi_reject(MSM5xxxPOCMachineState *s)
{
    if (s->sbi_raw_input_enabled && !s->sbi_raw_input_reject_reason) {
        s->sbi_raw_input_reject_reason = "controller-validation-rejected";
    }
    s->sbi_status = MSM5XXX_POC_SBI_REJECTED;
    s->sbi_read_pending = false;
    s->sbi_read_full = false;
}
/* split-source-end: 672ebaf85644b726 */
/* split-source: 34435ca238613d98 */


static uint64_t msm5xxx_poc_sbi_read(void *opaque, hwaddr offset,
                                     unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint64_t backing;
    bool became_accepted = false;

    if (offset + size > MSM5XXX_POC_SBI_SIZE) {
        return 0;
    }
    if (s->sbi_raw_input_enabled &&
        msm5xxx_poc_sbi_raw_input_peek(s, offset, size, &backing)) {
        return backing;
    }
    s->sbi_reads++;
    backing = msm5xxx_poc_backing_read(s->sbi_backing, offset, size);
    if (s->sbi_raw_input_enabled &&
        !msm5xxx_poc_sbi_raw_input_read_allowed(s, offset, size)) {
        msm5xxx_poc_sbi_reject(s);
        return backing;
    }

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
            became_accepted = true;
        } else {
            msm5xxx_poc_sbi_reject(s);
            return backing;
        }
    }

    if (s->sbi_bootstrap_only &&
        s->sbi_status == MSM5XXX_POC_SBI_ACCEPTED && !became_accepted &&
        (offset != 0 || size != 2)) {
        msm5xxx_poc_sbi_reject(s);
        return backing;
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
/* split-source-end: 34435ca238613d98 */
/* split-source: 2a18d09012d94107 */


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
    if (s->sbi_raw_input_enabled &&
        !msm5xxx_poc_sbi_raw_input_write_allowed(s, offset, value, size)) {
        msm5xxx_poc_backing_write(s->sbi_backing, offset, value, size);
        msm5xxx_poc_sbi_reject(s);
        return;
    }
    first_event = offset == bootstrap_offsets[0] &&
                  size == bootstrap_sizes[0] &&
                  value == bootstrap_values[0];
    if (s->sbi_bootstrap_only && first_event &&
        s->sbi_status == MSM5XXX_POC_SBI_ACCEPTED) {
        /* An already established controller can replay the same supported
         * initialization from any caller. Full typed replay and validation
         * remain mandatory; this does not admit other slave transactions. */
        s->sbi_status = MSM5XXX_POC_SBI_OBSERVING;
        s->sbi_bootstrap_phase = s->sbi_validation_phase = 0;
        s->sbi_control = 0;
        s->sbi_started = false;
        s->sbi_read_pending = s->sbi_read_full = false;
        s->sbi_board_adc_phase = 0;
        s->sbi_board_adc_selector = 0;
    }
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
    if (s->sbi_bootstrap_only &&
        s->sbi_status == MSM5XXX_POC_SBI_ACCEPTED) {
        msm5xxx_poc_sbi_reject(s);
        return;
    }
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
/* split-source-end: 2a18d09012d94107 */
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
/* split-source: 10b8518346e75603 */


static uint32_t msm5xxx_poc_pmic_offset(MSM5xxxPOCMachineState *s, unsigned n)
{
    static const uint32_t offsets[2][3] = {
        { 0x6e8, 0x720, 0x6f4 }, { 0x668, 0x668, 0x678 }
    };
    return offsets[s->pmic_control_variant == 1 || s->pmic_control_variant == 2][n];
}
/* split-source-end: 10b8518346e75603 */
/* split-source: 6ac4e374b1f31d1d */


static void msm5xxx_poc_pmic_control_reset(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;
    msm5xxx_pmic_serial_reset(&s->pmic_serial, s->pmic_control_defaults);
}
/* split-source-end: 6ac4e374b1f31d1d */
/* split-source: 333b5321dc4fb64c */


static uint64_t msm5xxx_poc_pmic_control_read(void *opaque, hwaddr offset,
                                             unsigned size)
{
    typeof(((MSM5xxxPOCMachineState *)0)->pmic_control_context[0]) *context = opaque;
    MSM5xxxPOCMachineState *s = context->machine;
    uint8_t *msm = memory_region_get_ram_ptr(&s->msm);
    uint32_t address = context->offset + offset;
    uint32_t input = msm5xxx_poc_pmic_offset(s, 1);
    bool halfword = s->pmic_control_variant == 1 || s->pmic_control_variant == 2;
    unsigned data_bit = s->pmic_control_variant == 3 ? 18 : halfword ? 3 : 9;
    bool output = msm5xxx_poc_backing_read(msm,
        msm5xxx_poc_pmic_offset(s, 2), halfword ? 2 : 4) & (1u << data_bit);
    bool high;
    uint64_t value;
    uint32_t byte = input + data_bit / 8;

    if (!halfword && context->offset == 0x720) {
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
/* split-source-end: 333b5321dc4fb64c */
/* split-source: 7e8b24ba8f60908b */


static void msm5xxx_poc_pmic_control_write(void *opaque, hwaddr offset,
                                          uint64_t value, unsigned size)
{
    typeof(((MSM5xxxPOCMachineState *)0)->pmic_control_context[0]) *context = opaque;
    MSM5xxxPOCMachineState *s = context->machine;
    uint8_t *msm = memory_region_get_ram_ptr(&s->msm);
    bool halfword = s->pmic_control_variant == 1 || s->pmic_control_variant == 2;
    unsigned width = halfword ? 2 : 4;
    uint32_t port = msm5xxx_poc_pmic_offset(s, 0);
    uint32_t direction = msm5xxx_poc_pmic_offset(s, 2);
    unsigned data = s->pmic_control_variant == 3 ? 18 : halfword ? 3 : 9;
    unsigned clock = s->pmic_control_variant == 3 ? 19 : halfword ? 4 : 10;
    unsigned select = halfword ? s->pmic_control_variant : 16;
    uint32_t old_lines = msm5xxx_poc_backing_read(msm, port, width);
    uint32_t old_direction = msm5xxx_poc_backing_read(msm, direction, width);
    uint64_t reads = s->pmic_serial.reads, writes = s->pmic_serial.writes;
    uint32_t lines, dirs;

    if (!halfword && context->offset == 0x720) {
        msm5xxx_poc_gpio_bank_write(s, offset, value, size);
        return;
    }
    msm5xxx_poc_backing_write(msm, context->offset + offset, value, size);
    lines = msm5xxx_poc_backing_read(msm, port, width);
    dirs = msm5xxx_poc_backing_read(msm, direction, width);
    msm5xxx_pmic_serial_step(&s->pmic_serial,
        old_lines & (1u << clock), lines & (1u << clock),
        old_direction & (1u << data), dirs & (1u << data),
        lines & (1u << data), !(lines & (1u << select)));
    if (s->pmic_serial.reads != reads || s->pmic_serial.writes != writes) {
        qemu_log_mask(LOG_UNIMP, "pmic-serial variant=%u %s reg=%02x value=%02x\n",
                      s->pmic_control_variant,
                      s->pmic_serial.writes != writes ? "write" : "read",
                      s->pmic_serial.address,
                      s->pmic_serial.registers[s->pmic_serial.address]);
    }
}
/* split-source-end: 7e8b24ba8f60908b */
/* split-source: 8b004ec086203764 */


static const MemoryRegionOps msm5xxx_poc_pmic_control_ops = {
    .read = msm5xxx_poc_pmic_control_read,
    .write = msm5xxx_poc_pmic_control_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};
/* split-source-end: 8b004ec086203764 */
/* split-source: 86aaf068275ab96c */


void msm5xxx_poc_pmic_control_init(MachineState *machine,
                                         MSM5xxxPOCMachineState *s)
{
    bool halfword = s->pmic_control_variant == 1 || s->pmic_control_variant == 2;
    unsigned width = halfword ? 2 : 4;
    if (!s->pmic_control_enabled) {
        return;
    }
    if (s->experimental_contract_gpio_pmic_serial) {
        error_report("pmic-control conflicts with the legacy serial contract");
        exit(EXIT_FAILURE);
    }
    for (unsigned n = 0; n < 3; n++) {
        uint32_t offset = msm5xxx_poc_pmic_offset(s, n);
        if (n == 1 && halfword) {
            continue;
        }
        for (unsigned i = 0; i < width; i++) {
            MemoryRegionSection section = memory_region_find(get_system_memory(),
                MSM5XXX_POC_MSM_BASE + offset + i, 1);
            bool conflict = section.mr != &s->msm &&
                !(!halfword && n == 1 &&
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
/* split-source-end: 86aaf068275ab96c */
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
/* split-source: 2dfc0ad8bc697477 */


void msm5xxx_poc_set_pmic_control(Object *obj, const char *value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint8_t defaults[8];
    if (s->pmic_control_realized) {
        error_setg(errp, "pmic-control must be selected before realization");
        return;
    }
    if (!value || strlen(value) != 18 || value[0] < '0' || value[0] > '3' || value[1] != ':') {
        error_setg(errp, "pmic-control requires variant 0..3 and eight reset bytes");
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
    }
    memcpy(s->pmic_control_defaults, defaults, 8);
    s->pmic_control_variant = value[0] - '0';
    s->pmic_control_enabled = true;
}
/* split-source-end: 2dfc0ad8bc697477 */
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
/* split-source: 43bcab1d7263197c */


void msm5xxx_poc_set_sbi(Object *obj, bool value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (s->sbi_raw_input_enabled && !value) {
        error_setg(errp, "sbi-raw-input-profile requires sbi=on");
        return;
    }
    s->sbi_enabled = value;
}
/* split-source-end: 43bcab1d7263197c */
/* split-source: 2621fc44948d30bc */


bool msm5xxx_poc_get_sbi_bootstrap_only(Object *obj, Error **errp)
{
    return MSM5XXX_POC_MACHINE(obj)->sbi_bootstrap_only;
}
/* split-source-end: 2621fc44948d30bc */
/* split-source: a21dceff23a88c27 */


void msm5xxx_poc_set_sbi_bootstrap_only(Object *obj, bool value,
                                                Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (s->sbi_raw_input_enabled && value) {
        error_setg(errp, "sbi-raw-input-profile excludes bootstrap-only mode");
        return;
    }
    s->sbi_bootstrap_only = value;
}
/* split-source-end: a21dceff23a88c27 */
/* split-source: e8352619b035d880 */


char *msm5xxx_poc_get_sbi_bootstrap_repeat(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    return s->sbi_bootstrap_repeat ?
        g_strdup_printf("%x", s->sbi_bootstrap_repeat_pc) : g_strdup("");
}
/* split-source-end: e8352619b035d880 */
/* split-source: ff0452e41171a563 */


void msm5xxx_poc_set_sbi_bootstrap_repeat(Object *obj, const char *value,
                                               Error **errp)
{
    /* Retained for cached machine-property compatibility and provenance.
     * The supported repeated protocol is revalidated without a PC gate. */
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned long pc;
    const char *end;

    if (qemu_strtoul(value, &end, 16, &pc) < 0 || *end || !pc ||
        pc > UINT32_MAX || (pc & 1) ||
        s->primary_nor_size < 2 || pc > s->primary_nor_size - 2) {
        error_setg(errp, "sbi-bootstrap-repeat must be a closed even write PC");
        return;
    }
    s->sbi_bootstrap_repeat_pc = pc;
    s->sbi_bootstrap_repeat = true;
}
/* split-source-end: ff0452e41171a563 */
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

