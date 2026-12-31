#include "msm5xxx-poc-internal.h"

/* split-source: 89d8ffd645d81313 */
/* The page-program part answers its ID at the chip base as well as in the
 * file system window, which has its own pflash device.
 */
static uint64_t msm5xxx_poc_page_nor_read(void *opaque, hwaddr offset, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (size == 2 && offset < 4) {
        return offset ? s->primary_x16_nor_id1 : s->primary_x16_nor_id0;
    }
    return msm5xxx_poc_backing_read(memory_region_get_ram_ptr(&s->nor), offset, size);
}
/* split-source-end: 89d8ffd645d81313 */
/* split-source: 56eab1af4e0719ce */


static void msm5xxx_poc_page_nor_write(void *opaque, hwaddr offset, uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (!offset && size == 2 && (value == 0x90 || value == 0xff)) {
        memory_region_rom_device_set_romd(&s->nor, value == 0xff);
    }
}
/* split-source-end: 56eab1af4e0719ce */
/* split-source: a4eb631ca988d7e4 */


const MemoryRegionOps msm5xxx_poc_page_nor_ops = {
    .read = msm5xxx_poc_page_nor_read,
    .write = msm5xxx_poc_page_nor_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 2 },
};
/* split-source-end: a4eb631ca988d7e4 */
/* split-source: a8f533040c2f05d1 */


void msm5xxx_poc_page_nor_reset(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;

    memory_region_rom_device_set_romd(&s->nor, true);
}
/* split-source-end: a8f533040c2f05d1 */
#include "msm5xxx-poc-internal.h"

/* split-source: edc8f8e8255671fe */


void msm5xxx_poc_raw_nand_controller_reset(
    MSM5xxxPOCMachineState *s)
{
    s->raw_nand_mode = MSM5XXX_POC_RAW_NAND_IDLE;
    s->raw_nand_status = MSM5XXX_POC_RAW_NAND_STATUS_READY;
    s->raw_nand_address_count = 0;
    s->raw_nand_cursor = 0;
    s->raw_nand_page_base = 0;
    s->raw_nand_cursor_valid = false;
    s->raw_nand_spare_selected = false;
    if (s->raw_nand_program) {
        memset(s->raw_nand_program, UINT8_MAX, s->raw_nand_page_size);
    }
}
/* split-source-end: edc8f8e8255671fe */
/* split-source: f8250e3d904ccfbb */


static void msm5xxx_poc_raw_nand_reject(MSM5xxxPOCMachineState *s)
{
    s->raw_nand_mode = MSM5XXX_POC_RAW_NAND_STATUS;
    s->raw_nand_status = MSM5XXX_POC_RAW_NAND_STATUS_FAILED;
    s->raw_nand_address_count = 0;
    s->raw_nand_cursor_valid = false;
    s->raw_nand_rejections++;
}
/* split-source-end: f8250e3d904ccfbb */
/* split-source: 1b87ce257c98751b */


static bool msm5xxx_poc_raw_nand_latch_cursor(
    MSM5xxxPOCMachineState *s)
{
    uint32_t page;
    uint32_t column;

    if (s->raw_nand_address_count != 3) {
        return false;
    }
    page = s->raw_nand_address_bytes[1] |
           s->raw_nand_address_bytes[2] << 8;
    if (page >= s->raw_nand_data_size / s->raw_nand_page_size) {
        return false;
    }
    if (s->raw_nand_spare_selected) {
        /* Valid word offsets; READ_SPARE returns fixed erased OOB. */
        if (s->raw_nand_address_bytes[0] >= 16 / s->raw_nand_bus_width) {
            return false;
        }
        s->raw_nand_page_base = page * s->raw_nand_page_size;
        s->raw_nand_cursor = s->raw_nand_page_base;
    } else {
        column = s->raw_nand_address_bytes[0] * s->raw_nand_bus_width;
        if (column >= s->raw_nand_page_size) {
            return false;
        }
        s->raw_nand_page_base = page * s->raw_nand_page_size;
        s->raw_nand_cursor = s->raw_nand_page_base + column;
    }
    s->raw_nand_cursor_valid = true;
    return true;
}
/* split-source-end: 1b87ce257c98751b */
/* split-source: 8f6400b115d9d361 */


static bool msm5xxx_poc_raw_nand_program_page(
    MSM5xxxPOCMachineState *s)
{
    unsigned index;
    int ret;

    if (!s->raw_nand_cursor_valid || s->raw_nand_spare_selected) {
        return false;
    }
    for (index = 0; index < s->raw_nand_page_size; index++) {
        s->raw_nand_program[index] &=
            s->raw_nand_backing[s->raw_nand_page_base + index];
    }
    ret = blk_pwrite(s->raw_nand_blk, s->raw_nand_page_base,
                     s->raw_nand_page_size, s->raw_nand_program, 0);
    if (ret < 0) {
        error_report("raw NAND program failed: %s", strerror(-ret));
        return false;
    }
    memcpy(s->raw_nand_backing + s->raw_nand_page_base,
           s->raw_nand_program, s->raw_nand_page_size);
    s->raw_nand_writes += s->raw_nand_page_size;
    return true;
}
/* split-source-end: 8f6400b115d9d361 */
/* split-source: 2f0070b8eb304187 */


static bool msm5xxx_poc_raw_nand_erase_block(
    MSM5xxxPOCMachineState *s)
{
    g_autofree uint8_t *erased = NULL;
    uint32_t page;
    uint32_t block_size =
        s->raw_nand_page_size * s->raw_nand_pages_per_block;
    uint32_t start;
    int ret;

    if (s->raw_nand_address_count != 2) {
        return false;
    }
    page = s->raw_nand_address_bytes[0] |
           s->raw_nand_address_bytes[1] << 8;
    start = page / s->raw_nand_pages_per_block * block_size;
    if (start > s->raw_nand_data_size - block_size) {
        return false;
    }
    erased = g_malloc(block_size);
    memset(erased, UINT8_MAX, block_size);
    ret = blk_pwrite(s->raw_nand_blk, start, block_size, erased, 0);
    if (ret < 0) {
        error_report("raw NAND erase failed: %s", strerror(-ret));
        return false;
    }
    memcpy(s->raw_nand_backing + start, erased, block_size);
    s->raw_nand_writes += block_size;
    return true;
}
/* split-source-end: 2f0070b8eb304187 */
/* split-source: ee7c81c98e5c1a25 */


static uint64_t msm5xxx_poc_raw_nand_control_read(
    void *opaque, hwaddr offset, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    msm5xxx_poc_raw_nand_reject(s);
    return UINT8_MAX;
}
/* split-source-end: ee7c81c98e5c1a25 */
/* split-source: d6aa65af387a1b8a */


uint64_t msm5xxx_poc_raw_nand_ready_read(
    void *opaque, hwaddr offset, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t *msm = memory_region_get_ram_ptr(&s->msm);

    uint64_t value = msm5xxx_poc_backing_read(msm,
        s->raw_nand_ready_address - MSM5XXX_POC_MSM_BASE + offset, size);
    uint32_t mask = s->raw_nand_ready_mask >> (offset * 8);

    value = (value & ~mask) | ((s->raw_nand_status & 0x40) ? mask : 0);
    return msm5xxx_poc_gpio_input_merge(s,
        s->raw_nand_ready_address + offset, value, size);
}
/* split-source-end: d6aa65af387a1b8a */
/* split-source: 1a85b67a5be79854 */


void msm5xxx_poc_raw_nand_ready_write(
    void *opaque, hwaddr offset, uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t *msm = memory_region_get_ram_ptr(&s->msm);
    hwaddr address = s->raw_nand_ready_address + offset;
    uint64_t writable = size >= 8 ? UINT64_MAX :
                        (UINT64_C(1) << (size * 8)) - 1;
    uint64_t current;

    if (s->gpio_ready_bit21) {
        const hwaddr ready_bit = MSM5XXX_POC_MSM_BASE + 0x722;
        if (address <= ready_bit && address + size > ready_bit) {
            writable &= ~(UINT64_C(1) << ((ready_bit - address) * 8 + 5));
        }
    }
    current = msm5xxx_poc_backing_read(msm,
        s->raw_nand_ready_address - MSM5XXX_POC_MSM_BASE + offset, size);

    msm5xxx_poc_backing_write(msm,
        s->raw_nand_ready_address - MSM5XXX_POC_MSM_BASE + offset,
        (current & ~writable) | (value & writable), size);
}
/* split-source-end: 1a85b67a5be79854 */
/* split-source: 56aa36e885e83a7b */


static const MemoryRegionOps msm5xxx_poc_raw_nand_ready_ops = {
    .read = msm5xxx_poc_raw_nand_ready_read,
    .write = msm5xxx_poc_raw_nand_ready_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 2,
    .impl.min_access_size = 1,
    .impl.max_access_size = 2,
};
/* split-source-end: 56aa36e885e83a7b */
/* split-source: 02fa9198226d953a */


const MemoryRegionOps *msm5xxx_poc_raw_nand_ready_ops_for(
    const MSM5xxxPOCMachineState *s)
{
    return s->gpio_ready_bit21 &&
           s->raw_nand_ready_address == 0x03000720 ?
           &msm5xxx_poc_raw_nand_ready_gpio_ops :
           &msm5xxx_poc_raw_nand_ready_ops;
}
/* split-source-end: 02fa9198226d953a */
/* split-source: 74597e59e839180b */


static void msm5xxx_poc_raw_nand_command_write(
    void *opaque, hwaddr offset, uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t command = value;

    if (offset || size != 1) {
        msm5xxx_poc_raw_nand_reject(s);
        return;
    }
    switch (command) {
    case 0xff:
        msm5xxx_poc_raw_nand_controller_reset(s);
        break;
    case 0x70:
        s->raw_nand_mode = MSM5XXX_POC_RAW_NAND_STATUS;
        break;
    case 0x00:
    case 0x50:
        s->raw_nand_mode = command == 0x50 ?
            MSM5XXX_POC_RAW_NAND_READ_SPARE :
            MSM5XXX_POC_RAW_NAND_READ_MAIN;
        s->raw_nand_status = MSM5XXX_POC_RAW_NAND_STATUS_READY;
        s->raw_nand_spare_selected = command == 0x50;
        s->raw_nand_address_count = 0;
        s->raw_nand_cursor_valid = false;
        break;
    case 0x80:
        if (s->raw_nand_mode != MSM5XXX_POC_RAW_NAND_READ_MAIN &&
            s->raw_nand_mode != MSM5XXX_POC_RAW_NAND_READ_SPARE) {
            msm5xxx_poc_raw_nand_reject(s);
            break;
        }
        s->raw_nand_mode = s->raw_nand_spare_selected ?
            MSM5XXX_POC_RAW_NAND_PROGRAM_SPARE :
            MSM5XXX_POC_RAW_NAND_PROGRAM_MAIN;
        s->raw_nand_address_count = 0;
        s->raw_nand_cursor_valid = false;
        memset(s->raw_nand_program, UINT8_MAX, s->raw_nand_page_size);
        break;
    case 0x10:
        if ((s->raw_nand_mode != MSM5XXX_POC_RAW_NAND_PROGRAM_MAIN &&
             s->raw_nand_mode != MSM5XXX_POC_RAW_NAND_PROGRAM_SPARE) ||
            !msm5xxx_poc_raw_nand_program_page(s)) {
            msm5xxx_poc_raw_nand_reject(s);
            break;
        }
        s->raw_nand_mode = MSM5XXX_POC_RAW_NAND_STATUS;
        s->raw_nand_status = MSM5XXX_POC_RAW_NAND_STATUS_READY;
        break;
    case 0x60:
        s->raw_nand_mode = MSM5XXX_POC_RAW_NAND_ERASE;
        s->raw_nand_status = MSM5XXX_POC_RAW_NAND_STATUS_READY;
        s->raw_nand_spare_selected = false;
        s->raw_nand_address_count = 0;
        s->raw_nand_cursor_valid = false;
        break;
    case 0xd0:
        if (s->raw_nand_mode != MSM5XXX_POC_RAW_NAND_ERASE ||
            !msm5xxx_poc_raw_nand_erase_block(s)) {
            msm5xxx_poc_raw_nand_reject(s);
            break;
        }
        s->raw_nand_mode = MSM5XXX_POC_RAW_NAND_STATUS;
        s->raw_nand_status = MSM5XXX_POC_RAW_NAND_STATUS_READY;
        break;
    default:
        msm5xxx_poc_raw_nand_reject(s);
        break;
    }
}
/* split-source-end: 74597e59e839180b */
/* split-source: 90fda908c7169059 */


static void msm5xxx_poc_raw_nand_address_write(
    void *opaque, hwaddr offset, uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    unsigned expected = s->raw_nand_mode == MSM5XXX_POC_RAW_NAND_ERASE ? 2 : 3;

    if (offset || size != 1 ||
        (s->raw_nand_mode != MSM5XXX_POC_RAW_NAND_READ_MAIN &&
         s->raw_nand_mode != MSM5XXX_POC_RAW_NAND_READ_SPARE &&
         s->raw_nand_mode != MSM5XXX_POC_RAW_NAND_PROGRAM_MAIN &&
         s->raw_nand_mode != MSM5XXX_POC_RAW_NAND_PROGRAM_SPARE &&
         s->raw_nand_mode != MSM5XXX_POC_RAW_NAND_ERASE) ||
        s->raw_nand_address_count >= expected) {
        msm5xxx_poc_raw_nand_reject(s);
        return;
    }
    s->raw_nand_address_bytes[s->raw_nand_address_count++] = value;
    if (expected == 3 && s->raw_nand_address_count == expected) {
        if (!msm5xxx_poc_raw_nand_latch_cursor(s)) {
            msm5xxx_poc_raw_nand_reject(s);
        } else if (s->raw_nand_mode == MSM5XXX_POC_RAW_NAND_READ_MAIN ||
                   s->raw_nand_mode == MSM5XXX_POC_RAW_NAND_READ_SPARE) {
        }
    }
}
/* split-source-end: 90fda908c7169059 */
/* split-source: 1310566bf3e43141 */


static uint64_t msm5xxx_poc_raw_nand_data_read(
    void *opaque, hwaddr offset, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint64_t value;

    if (offset || (s->raw_nand_mode == MSM5XXX_POC_RAW_NAND_STATUS &&
                   size != 1)) {
        msm5xxx_poc_raw_nand_reject(s);
        return size == 1 ? UINT8_MAX : UINT16_MAX;
    }
    if (s->raw_nand_mode == MSM5XXX_POC_RAW_NAND_STATUS) {
        return s->raw_nand_status;
    }
    if ((s->raw_nand_mode != MSM5XXX_POC_RAW_NAND_READ_MAIN &&
         s->raw_nand_mode != MSM5XXX_POC_RAW_NAND_READ_SPARE) ||
        size != 2 || !s->raw_nand_cursor_valid) {
        msm5xxx_poc_raw_nand_reject(s);
        return UINT16_MAX;
    }
    if (s->raw_nand_mode == MSM5XXX_POC_RAW_NAND_READ_SPARE) {
        s->raw_nand_reads += size;
        return UINT16_MAX;
    }
    if (s->raw_nand_cursor >
        s->raw_nand_page_base + s->raw_nand_page_size - size) {
        msm5xxx_poc_raw_nand_reject(s);
        return UINT16_MAX;
    }
    value = s->raw_nand_backing[s->raw_nand_cursor] |
            s->raw_nand_backing[s->raw_nand_cursor + 1] << 8;
    s->raw_nand_cursor += size;
    s->raw_nand_reads += size;
    return value;
}
/* split-source-end: 1310566bf3e43141 */
/* split-source: 895e9b52abb65d3e */


static void msm5xxx_poc_raw_nand_data_write(
    void *opaque, hwaddr offset, uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint32_t column;

    if (offset || size != 2 ||
        s->raw_nand_mode != MSM5XXX_POC_RAW_NAND_PROGRAM_MAIN ||
        !s->raw_nand_cursor_valid ||
        s->raw_nand_cursor >
            s->raw_nand_page_base + s->raw_nand_page_size - size) {
        msm5xxx_poc_raw_nand_reject(s);
        return;
    }
    column = s->raw_nand_cursor - s->raw_nand_page_base;
    s->raw_nand_program[column] &= value;
    s->raw_nand_program[column + 1] &= value >> 8;
    s->raw_nand_cursor += size;
}
/* split-source-end: 895e9b52abb65d3e */
/* split-source: ed42d364e6c81adc */


const MemoryRegionOps msm5xxx_poc_raw_nand_command_ops = {
    .read = msm5xxx_poc_raw_nand_control_read,
    .write = msm5xxx_poc_raw_nand_command_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 1,
    .impl.min_access_size = 1,
    .impl.max_access_size = 1,
};
/* split-source-end: ed42d364e6c81adc */
/* split-source: b1d3c0f307872f12 */


const MemoryRegionOps msm5xxx_poc_raw_nand_address_ops = {
    .read = msm5xxx_poc_raw_nand_control_read,
    .write = msm5xxx_poc_raw_nand_address_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 1,
    .impl.min_access_size = 1,
    .impl.max_access_size = 1,
};
/* split-source-end: b1d3c0f307872f12 */
/* split-source: a4cd6f108c3cddf8 */


const MemoryRegionOps msm5xxx_poc_raw_nand_data_ops = {
    .read = msm5xxx_poc_raw_nand_data_read,
    .write = msm5xxx_poc_raw_nand_data_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 2,
    .impl.min_access_size = 1,
    .impl.max_access_size = 2,
};
/* split-source-end: a4cd6f108c3cddf8 */
/* split-source: 5fd53ecf85d738e8 */


/* Explicit adjacent NV mode retains the primary ROM and RAM boundaries.
 * It cannot consume the LCD/MMIO aperture or another storage/audio owner. */
/* Explicit compatible Intel experiment: two x8 status lanes, one x16 bus.
 * Geometry/part identity must be qualified by the caller, not inferred here. */
bool msm5xxx_poc_intel_adjacent_valid(const MSM5xxxPOCMachineState *s)
{
    uint64_t base = s->intel_x16_nor_base;
    uint64_t end = base + (uint64_t)s->intel_x16_nor_size;
    uint64_t audio_end = (uint64_t)s->audio_base + s->audio_data_offset + 1;
    return s->intel_adjacent_nv && s->intel_x16_nor_enabled &&
           s->memory_profile_enabled && s->intel_x16_nor_size &&
           base == s->primary_nor_size && end <= s->ram_base &&
           end <= MSM5XXX_POC_LCD_APERTURE_BASE &&
           !s->amd_x16_nor_enabled && !s->amd_adjacent_nv &&
           !s->fujitsu_x16_nor_enabled && !s->primary_x16_nor_enabled &&
           !s->record_x16_nor_enabled && !s->mapped_primary_x16_nor_enabled &&
           !s->whole_primary_x16_enabled && !s->protected_nor_enabled &&
           !s->upper_x8_nor_enabled && !s->upper_x16_nor_enabled &&
           !s->raw_nand_main_enabled && !s->small_nand_enabled &&
           (!s->audio_enabled || !(s->audio_base < end && audio_end > base));
}
/* split-source-end: 5fd53ecf85d738e8 */
/* split-source: f57ad0f7354fee92 */


/* Explicit writable Sharp NV partition inside the primary ROM envelope.
 * The caller supplies its extent/geometry and preserves every supplied byte. */
bool msm5xxx_poc_sharp_primary_valid(const MSM5xxxPOCMachineState *s)
{
    uint64_t base = s->intel_x16_nor_base;
    uint64_t end = base + (uint64_t)s->intel_x16_nor_size;
    uint64_t audio_end = (uint64_t)s->audio_base + s->audio_data_offset + 1;
    return s->sharp_primary_nv && !s->intel_adjacent_nv && s->intel_x16_nor_enabled &&
           s->memory_profile_enabled && s->intel_x16_nor_size &&
           base >= (msm5xxx_poc_sharp_boot_block(s) ? 0x00200000 : 0x00400000) &&
           base < end && end <= s->primary_nor_size &&
           s->primary_nor_size <= s->ram_base &&
           end <= MSM5XXX_POC_LCD_APERTURE_BASE &&
           !s->amd_x16_nor_enabled && !s->amd_adjacent_nv &&
           !s->fujitsu_x16_nor_enabled && !s->primary_x16_nor_enabled &&
           !s->record_x16_nor_enabled && !s->mapped_primary_x16_nor_enabled &&
           !s->whole_primary_x16_enabled && !s->protected_nor_enabled &&
           !s->upper_x8_nor_enabled && !s->upper_x16_nor_enabled &&
           !s->raw_nand_main_enabled && !s->small_nand_enabled &&
           (!s->audio_enabled || !(s->audio_base < end && audio_end > base));
}
/* split-source-end: f57ad0f7354fee92 */
/* split-source: 39b0771c893177c1 */


bool msm5xxx_poc_amd_mapping_valid(const MSM5xxxPOCMachineState *s,
                                         uint64_t ram_size)
{
    uint64_t base = s->intel_x16_nor_base;
    uint64_t end = base + (uint64_t)s->intel_x16_nor_size;
    uint64_t audio_end = (uint64_t)s->audio_base + s->audio_data_offset + 1;
    if (!s->amd_x16_nor_enabled) {
        return !s->amd_adjacent_nv;
    }
    if (!s->amd_adjacent_nv) {
        return base >= s->ram_base && end <= (uint64_t)s->ram_base + ram_size;
    }
    return s->memory_profile_enabled && s->intel_x16_nor_size &&
           base == s->primary_nor_size && end <= s->ram_base &&
           end <= MSM5XXX_POC_LCD_APERTURE_BASE &&
           !s->intel_x16_nor_enabled && !s->fujitsu_x16_nor_enabled &&
           !s->primary_x16_nor_enabled && !s->record_x16_nor_enabled &&
           !s->mapped_primary_x16_nor_enabled && !s->whole_primary_x16_enabled &&
           !s->protected_nor_enabled && !s->upper_x8_nor_enabled &&
           !s->upper_x16_nor_enabled && !s->raw_nand_main_enabled &&
           !s->small_nand_enabled &&
           (!s->audio_enabled || !(s->audio_base < end && audio_end > base));
}
/* split-source-end: 39b0771c893177c1 */
/* split-source: 79617eca0a11a4c3 */

/* Trace only actual requests/completions, never READY poll transactions. */
static void msm5xxx_poc_small_nand_trace(MSM5xxxPOCMachineState *s,
                                         const char *operation, uint64_t now,
                                         hwaddr address, uint64_t value,
                                         unsigned width, bool ok)
{
    const MSM5xxxSmallPageNand *dev = &s->small_nand;
    CPUState *cpu = s->cpu ? CPU(s->cpu) : NULL;
    bool guest = cpu && qemu_in_vcpu_thread() && current_cpu == cpu &&
                 cpu->running && cpu->neg.can_do_io;
    uint32_t pc = guest ? CPU_GET_CLASS(cpu)->get_pc(cpu) & ~1U : 0;
    uint32_t lr = guest ? s->cpu->env.regs[14] : 0;
    unsigned thumb = guest ? s->cpu->env.thumb : 0;

    if (s->small_nand_trace_count >= 16384) {
        if (s->small_nand_trace_count == 16384) {
            qemu_log_mask(LOG_GUEST_ERROR,
                          "small-page NAND trace limit reached: cap=16384\n");
            s->small_nand_trace_count++;
        }
        return;
    }
    s->small_nand_trace_count++;
    qemu_log_mask(LOG_GUEST_ERROR,
                  "small-page NAND op=%s n=%" PRIu64 " t=%" PRIu64
                  " address=%" PRIx64 " value=%" PRIx64
                  " width=%u ok=%u reason=%u row=%u cursor=%u"
                  " pending=%u deadline=%" PRIu64 " generation=%" PRIu64
                  " persisted=%" PRIu64 " dirty_offset=%zu dirty_length=%zu"
                  " guest=%u pc=%08x lr=%08x thumb=%u\n",
                  operation, s->small_nand_trace_count, now, (uint64_t)address,
                  value, width, ok ? 1u : 0u, dev->reason, dev->row,
                  (unsigned)dev->cursor, dev->pending, dev->deadline_ns,
                  dev->mutation_generation, s->small_nand_persisted,
                  dev->last_mutation_offset, dev->last_mutation_length,
                  guest ? 1u : 0u, pc, lr, thumb);
}
/* split-source-end: 79617eca0a11a4c3 */
/* split-source: 75d5abe1b1907c7d */


static void msm5xxx_poc_small_nand_log(MSM5xxxPOCMachineState *s,
                                       const char *operation)
{
    if (s->small_nand_errors++ < 16) {
        warn_report("experimental small-page NAND %s: reason=%u generation=%" PRIu64,
                    operation, s->small_nand.reason,
                    s->small_nand.mutation_generation);
    }
}
/* split-source-end: 75d5abe1b1907c7d */
/* split-source: a897b07947bfa905 */


void msm5xxx_poc_small_nand_poison(MSM5xxxPOCMachineState *s,
                                          const char *operation)
{
    msm5xxx_poc_small_nand_log(s, operation);
    msm5xxx_nand_invalidate(&s->small_nand);
    if (s->small_nand_timer) {
        timer_del(s->small_nand_timer);
    }
}
/* split-source-end: a897b07947bfa905 */
/* split-source: 945f9de6a28b8ed6 */


bool msm5xxx_poc_small_nand_sync(MSM5xxxPOCMachineState *s,
                                       uint64_t now)
{
    MSM5xxxSmallPageNand *dev = &s->small_nand;
    uint64_t generation;
    int ret;

    if (!msm5xxx_nand_advance(dev, now)) {
        msm5xxx_poc_small_nand_log(s, "advance rejected");
        return false;
    }
    generation = dev->mutation_generation;
    if (generation == s->small_nand_persisted) {
        return true;
    }
    if (!s->small_nand_blk) {
        s->small_nand_persisted = generation;
        return true;
    }
    if (generation < s->small_nand_persisted ||
        generation - s->small_nand_persisted != 1 ||
        !dev->last_mutation_length ||
        dev->last_mutation_offset > dev->raw_size ||
        dev->last_mutation_length >
            dev->raw_size - dev->last_mutation_offset) {
        msm5xxx_poc_small_nand_poison(s, "persistence generation/range mismatch");
        return false;
    }
    ret = blk_pwrite(s->small_nand_blk, dev->last_mutation_offset,
                     dev->last_mutation_length,
                     s->small_nand_raw + dev->last_mutation_offset,
                     BDRV_REQ_FUA);
    if (ret < 0) {
        if (s->small_nand_errors < 16) {
            warn_report("experimental small-page NAND backend FUA write failed: %s",
                        strerror(-ret));
        }
        msm5xxx_poc_small_nand_poison(s, "backend FUA write failed");
        return false;
    }
    s->small_nand_persisted = generation;
    s->small_nand_persists++;
    msm5xxx_poc_small_nand_trace(s, "complete-persist", now,
                                 s->small_nand_data, 0, 0, true);
    return true;
}
/* split-source-end: 945f9de6a28b8ed6 */
/* split-source: 7d55b585197a2a18 */


void msm5xxx_poc_small_nand_arm(MSM5xxxPOCMachineState *s)
{
    if (!msm5xxx_nand_trusted(&s->small_nand) ||
        s->small_nand.pending == MSM5XXX_NAND_PENDING_NONE) {
        timer_del(s->small_nand_timer);
        return;
    }
    if (s->small_nand.deadline_ns > INT64_MAX) {
        msm5xxx_poc_small_nand_poison(s, "unrepresentable virtual deadline");
        return;
    }
    timer_mod(s->small_nand_timer, s->small_nand.deadline_ns);
}
/* split-source-end: 7d55b585197a2a18 */
/* split-source: 6d9f2708b7def756 */


static void msm5xxx_poc_small_nand_tick(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);

    msm5xxx_poc_small_nand_sync(s, now);
    msm5xxx_poc_small_nand_arm(s);
}
/* split-source-end: 6d9f2708b7def756 */
/* split-source: 38a57436f5d4fa62 */


static MemTxResult msm5xxx_poc_small_nand_port_read(
    MSM5xxxPOCMachineState *s, hwaddr base_addr, unsigned port_kind,
    hwaddr offset, uint64_t *value, unsigned size)
{
    uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    uint16_t result = 0;
    bool ok;

    if (!msm5xxx_poc_small_nand_sync(s, now)) {
        msm5xxx_poc_small_nand_trace(s, "data-read", now,
                                     (uint64_t)base_addr + offset,
                                     0, size, false);
        msm5xxx_poc_small_nand_arm(s);
        return MEMTX_ERROR;
    }
    if (port_kind != 0 || offset != 0) {
        msm5xxx_poc_small_nand_trace(s, "unmapped-read", now,
                                     (uint64_t)base_addr + offset,
                                     0, size, false);
        msm5xxx_poc_small_nand_log(s, "unmapped read offset");
        msm5xxx_poc_small_nand_arm(s);
        return MEMTX_ERROR;
    }
    ok = msm5xxx_nand_read(&s->small_nand, size, now, &result);
    msm5xxx_poc_small_nand_trace(s, "data-read", now,
                                 base_addr, result, size, ok);
    if (!ok) {
        msm5xxx_poc_small_nand_log(s, "read rejected");
    }
    /* No second advance: it would clear the just-rejected request's reason. */
    msm5xxx_poc_small_nand_arm(s);
    if (ok) {
        *value = result;
    }
    return ok ? MEMTX_OK : MEMTX_ERROR;
}
/* split-source-end: 38a57436f5d4fa62 */
/* split-source: c89af1734e984457 */


static MemTxResult msm5xxx_poc_small_nand_read(
    void *opaque, hwaddr offset, uint64_t *value, unsigned size,
    MemTxAttrs attrs)
{
    MSM5xxxPOCMachineState *s = opaque;

    (void)attrs;
    return msm5xxx_poc_small_nand_port_read(s, s->small_nand_data,
                                            offset == 0 ? 0 : 3, offset,
                                            value, size);
}
/* split-source-end: c89af1734e984457 */
/* split-source: f10768135d6cd86e */


static MemTxResult msm5xxx_poc_small_nand_port_write(
    MSM5xxxPOCMachineState *s, hwaddr base_addr, unsigned port_kind,
    hwaddr offset, uint64_t value, unsigned size)
{
    uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    const char *operation = port_kind == 0 ? "data-write" :
        port_kind == 1 ? "address" :
        port_kind == 2 ? "command" : "unmapped-write";
    bool ok;

    if (!msm5xxx_poc_small_nand_sync(s, now)) {
        msm5xxx_poc_small_nand_trace(s, operation, now,
                                     (uint64_t)base_addr + offset,
                                     value, size, false);
        msm5xxx_poc_small_nand_arm(s);
        return MEMTX_ERROR;
    }
    if (offset == 0 && port_kind == 0) {
        ok = msm5xxx_nand_write(&s->small_nand, value, size, now);
    } else if (offset == 0 && port_kind == 1) {
        ok = msm5xxx_nand_address(&s->small_nand, value, size, now);
    } else if (offset == 0 && port_kind == 2) {
        ok = msm5xxx_nand_command(&s->small_nand, value, size, now);
    } else {
        msm5xxx_poc_small_nand_trace(s, operation, now,
                                     (uint64_t)base_addr + offset,
                                     value, size, false);
        msm5xxx_poc_small_nand_log(s, "unmapped write offset");
        msm5xxx_poc_small_nand_arm(s);
        return MEMTX_ERROR;
    }
    msm5xxx_poc_small_nand_trace(s, operation, now,
                                 (uint64_t)base_addr + offset,
                                 value, size, ok);
    if (!ok) {
        msm5xxx_poc_small_nand_log(s, "write rejected");
    }
    msm5xxx_poc_small_nand_arm(s);
    return ok ? MEMTX_OK : MEMTX_ERROR;
}
/* split-source-end: f10768135d6cd86e */
/* split-source: cd43c4e1c204d3b5 */


static MemTxResult msm5xxx_poc_small_nand_write(
    void *opaque, hwaddr offset, uint64_t value, unsigned size,
    MemTxAttrs attrs)
{
    MSM5xxxPOCMachineState *s = opaque;
    unsigned kind = offset == 0 ? 0 :
                    offset == 0x80000 ? 1 :
                    offset == 0x100000 ? 2 : 3;
    hwaddr sub_off = kind <= 2 ? 0 : offset;

    (void)attrs;
    return msm5xxx_poc_small_nand_port_write(s, s->small_nand_data, kind,
                                             sub_off, value, size);
}
/* split-source-end: cd43c4e1c204d3b5 */
/* split-source: 05e4c22ce8abcc9b */


static const MemoryRegionOps msm5xxx_poc_small_nand_ops = {
    .read_with_attrs = msm5xxx_poc_small_nand_read,
    .write_with_attrs = msm5xxx_poc_small_nand_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
};
/* split-source-end: 05e4c22ce8abcc9b */
/* split-source: 87ea2d2290183ea8 */


static MemTxResult msm5xxx_poc_small_nand_ready_read(
    void *opaque, hwaddr offset, uint64_t *value, unsigned size,
    MemTxAttrs attrs)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t *backing = memory_region_get_ram_ptr(&s->msm);
    uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    uint32_t word;

    (void)attrs;
    if (!size || size > 4 || offset > 4 - size) {
        return MEMTX_ERROR;
    }
    msm5xxx_poc_small_nand_sync(s, now);
    msm5xxx_poc_small_nand_arm(s);
    word = msm5xxx_poc_backing_read(backing,
        s->small_nand_ready_address - MSM5XXX_POC_MSM_BASE, 4);
    word = (word & ~s->small_nand_ready_mask) |
           (msm5xxx_nand_ready(&s->small_nand) ? s->small_nand_ready_mask : 0);
    *value = (word >> (offset * 8)) & (size == 4 ? UINT32_MAX :
        ((UINT32_C(1) << (size * 8)) - 1));
    *value = msm5xxx_poc_gpio_input_merge(s,
        s->small_nand_ready_address + offset, *value, size);
    if (s->small_nand_ready_trace_count < 64) {
        s->small_nand_ready_trace_count++;
        msm5xxx_poc_small_nand_trace(s, "ready-read", now,
            s->small_nand_ready_address + offset, *value, size, true);
    }
    return MEMTX_OK;
}
/* split-source-end: 87ea2d2290183ea8 */
/* split-source: c8564219cd5da405 */


static MemTxResult msm5xxx_poc_small_nand_ready_write(
    void *opaque, hwaddr offset, uint64_t value, unsigned size,
    MemTxAttrs attrs)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t *backing = memory_region_get_ram_ptr(&s->msm);
    uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    uint32_t word, writable;
    hwaddr address = s->small_nand_ready_address - MSM5XXX_POC_MSM_BASE;

    (void)attrs;
    if (!size || size > 4 || offset > 4 - size) {
        return MEMTX_ERROR;
    }
    msm5xxx_poc_small_nand_sync(s, now);
    msm5xxx_poc_small_nand_arm(s);
    word = msm5xxx_poc_backing_read(backing, address, 4);
    writable = ((size == 4 ? UINT32_MAX :
                 (UINT32_C(1) << (size * 8)) - 1) << (offset * 8)) &
               ~s->small_nand_ready_mask;
    if (s->gpio_ready_bit21) {
        writable &= ~(UINT32_C(1) << 21);
    }
    word = (word & ~writable) | ((value << (offset * 8)) & writable);
    msm5xxx_poc_backing_write(backing, address, word, 4);
    return MEMTX_OK;
}
/* split-source-end: c8564219cd5da405 */
/* split-source: 112c687e203a3b35 */


static const MemoryRegionOps msm5xxx_poc_small_nand_ready_ops = {
    .read_with_attrs = msm5xxx_poc_small_nand_ready_read,
    .write_with_attrs = msm5xxx_poc_small_nand_ready_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
};
/* split-source-end: 112c687e203a3b35 */
/* split-source: 70f5d27adc011934 */


static MemTxResult msm5xxx_poc_small_nand_data_read(
    void *opaque, hwaddr offset, uint64_t *value, unsigned size, MemTxAttrs attrs)
{
    MSM5xxxPOCMachineState *s = opaque;
    (void)attrs;
    return msm5xxx_poc_small_nand_port_read(s, s->small_nand_data, 0, offset,
                                            value, size);
}
/* split-source-end: 70f5d27adc011934 */
/* split-source: 216f6f6229b01616 */


static MemTxResult msm5xxx_poc_small_nand_data_write(
    void *opaque, hwaddr offset, uint64_t value, unsigned size, MemTxAttrs attrs)
{
    MSM5xxxPOCMachineState *s = opaque;
    (void)attrs;
    return msm5xxx_poc_small_nand_port_write(s, s->small_nand_data, 0, offset,
                                             value, size);
}
/* split-source-end: 216f6f6229b01616 */
/* split-source: 79290a06f60ad38d */


static MemTxResult msm5xxx_poc_small_nand_ale_read(
    void *opaque, hwaddr offset, uint64_t *value, unsigned size, MemTxAttrs attrs)
{
    MSM5xxxPOCMachineState *s = opaque;
    (void)attrs;
    return msm5xxx_poc_small_nand_port_read(s, s->small_nand_ale, 1, offset,
                                            value, size);
}
/* split-source-end: 79290a06f60ad38d */
/* split-source: 7bfec5e504f00edc */


static MemTxResult msm5xxx_poc_small_nand_ale_write(
    void *opaque, hwaddr offset, uint64_t value, unsigned size, MemTxAttrs attrs)
{
    MSM5xxxPOCMachineState *s = opaque;
    (void)attrs;
    return msm5xxx_poc_small_nand_port_write(s, s->small_nand_ale, 1, offset,
                                             value, size);
}
/* split-source-end: 7bfec5e504f00edc */
/* split-source: a0235d681eb0acf1 */


static MemTxResult msm5xxx_poc_small_nand_cle_read(
    void *opaque, hwaddr offset, uint64_t *value, unsigned size, MemTxAttrs attrs)
{
    MSM5xxxPOCMachineState *s = opaque;
    (void)attrs;
    return msm5xxx_poc_small_nand_port_read(s, s->small_nand_cle, 2, offset,
                                            value, size);
}
/* split-source-end: a0235d681eb0acf1 */
/* split-source: e290418daea60854 */


static MemTxResult msm5xxx_poc_small_nand_cle_write(
    void *opaque, hwaddr offset, uint64_t value, unsigned size, MemTxAttrs attrs)
{
    MSM5xxxPOCMachineState *s = opaque;
    (void)attrs;
    return msm5xxx_poc_small_nand_port_write(s, s->small_nand_cle, 2, offset,
                                             value, size);
}
/* split-source-end: e290418daea60854 */
/* split-source: 87274c67750a1347 */


static const MemoryRegionOps msm5xxx_poc_small_nand_data_ops = {
    .read_with_attrs = msm5xxx_poc_small_nand_data_read,
    .write_with_attrs = msm5xxx_poc_small_nand_data_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
};
/* split-source-end: 87274c67750a1347 */
/* split-source: ee6eea2d45577dee */


static const MemoryRegionOps msm5xxx_poc_small_nand_ale_ops = {
    .read_with_attrs = msm5xxx_poc_small_nand_ale_read,
    .write_with_attrs = msm5xxx_poc_small_nand_ale_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
};
/* split-source-end: ee6eea2d45577dee */
/* split-source: ba1ee6f5bb2a8d0b */


static const MemoryRegionOps msm5xxx_poc_small_nand_cle_ops = {
    .read_with_attrs = msm5xxx_poc_small_nand_cle_read,
    .write_with_attrs = msm5xxx_poc_small_nand_cle_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
};
/* split-source-end: ba1ee6f5bb2a8d0b */
/* split-source: abaefe34c8ea42fc */


static bool msm5xxx_poc_addr_in_lcd_port(hwaddr address, hwaddr base)
{
    return address >= base && address < base + MSM5XXX_POC_LCD_SIZE;
}
/* split-source-end: abaefe34c8ea42fc */
/* split-source: f4f58240eb3f9490 */


static bool msm5xxx_poc_lcd_claimed_by_small_nand(
    const MSM5xxxPOCMachineState *s, unsigned port_index)
{
    hwaddr base = msm5xxx_poc_lcd_bases[port_index];
    bool has_nand_port;

    if (!s->small_nand_enabled || !s->small_nand_split_ports) {
        return false;
    }
    has_nand_port = msm5xxx_poc_addr_in_lcd_port(s->small_nand_data, base) ||
                    msm5xxx_poc_addr_in_lcd_port(s->small_nand_ale, base) ||
                    msm5xxx_poc_addr_in_lcd_port(s->small_nand_cle, base);
    if (!has_nand_port) {
        return false;
    }
    if (s->companion_base &&
        msm5xxx_poc_addr_in_lcd_port(s->companion_base + MSM5XXX_COMPANION_LANE,
                                     base)) {
        return false;
    }
    if (msm5xxx_poc_ma5_shared_lcd_port(s) == (int)port_index) {
        return false;
    }
    return true;
}
/* split-source-end: f4f58240eb3f9490 */
/* split-source: 066a66fc92899df9 */


static bool msm5xxx_poc_small_nand_conflict(MSM5xxxPOCMachineState *s)
{
    if (s->raw_nand_main_enabled) {
        return true;
    }
    if (s->small_nand_split_ports) {
        hwaddr ports[3] = {
            s->small_nand_data, s->small_nand_ale, s->small_nand_cle
        };
        unsigned i, j;
        for (i = 0; i < 3; i++) {
            MemoryRegionSection sec = memory_region_find(
                get_system_memory(), ports[i], 4);
            bool busy = sec.mr != NULL;
            for (j = 0; busy && j < MSM5XXX_POC_LCD_PORTS; j++) {
                if (sec.mr == &s->lcd[j] &&
                    msm5xxx_poc_lcd_claimed_by_small_nand(s, j)) {
                    busy = false;
                }
            }
            if (sec.mr) {
                memory_region_unref(sec.mr);
            }
            if (busy) {
                return true;
            }
        }
        return false;
    }
    MemoryRegionSection data = memory_region_find(
        get_system_memory(), s->small_nand_data, MSM5XXX_SMALL_NAND_WINDOW);
    MemoryRegionSection ready = memory_region_find(
        get_system_memory(), s->small_nand_ready_address, 2);
    bool gpio_bank_owner = s->gpio_ready_bit21 ||
                           s->experimental_contract_gpio_bit9_low;
    bool shared_board_input = gpio_bank_owner &&
        s->board_status_input_enabled && !s->board_status_input_descriptor &&
        s->board_status_input_address == 0x03000720 &&
        s->small_nand_ready_address == 0x03000720;
    bool conflict = !s->ram_reserved_size ||
        s->small_nand_data < s->ram_reserved_base ||
        (uint64_t)s->small_nand_data + MSM5XXX_SMALL_NAND_WINDOW >
            (uint64_t)s->ram_reserved_base + s->ram_reserved_size ||
        data.mr ||
        (shared_board_input ?
            (ready.mr != &s->board_status_input ||
             !int128_eq(ready.size, int128_make64(2))) :
            (ready.mr != &s->msm ||
             !int128_eq(ready.size, int128_make64(2))));

    /* The data aperture must be a real reserved hole; ready may share the
     * existing GPIO bank only when its selected input bits are disjoint. */
    memory_region_unref(data.mr);
    memory_region_unref(ready.mr);
    return conflict;
}
/* split-source-end: 066a66fc92899df9 */
/* split-source: 17a595bcfb5b0442 */


void msm5xxx_poc_small_nand_reset(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    bool ok;

    if (!s->small_nand.initialized) {
        return;
    }
    ok = msm5xxx_poc_small_nand_sync(s, now) &&
         msm5xxx_nand_command(&s->small_nand, 0xff, 1, now);
    msm5xxx_poc_small_nand_trace(s, "reset-hook", now,
                                 s->small_nand_cle, 0xff, 1, ok);
    if (!ok) {
        msm5xxx_poc_small_nand_poison(s, "reset rejected; state not reinitialized");
    }
    msm5xxx_poc_small_nand_arm(s);
}
/* split-source-end: 17a595bcfb5b0442 */
/* split-source: 6f724f5d6491e1e4 */


static void msm5xxx_poc_small_nand_pad_sync(void *opaque, uint64_t now_ns)
{
    MSM5xxxPOCMachineState *s = opaque;
    msm5xxx_poc_small_nand_sync(s, now_ns);
    msm5xxx_poc_small_nand_arm(s);
}
/* split-source-end: 6f724f5d6491e1e4 */
/* split-source: f4d276b6713d5fd6 */


static bool msm5xxx_poc_small_nand_pad_read(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;
    return msm5xxx_nand_ready(&s->small_nand);
}
/* split-source-end: f4d276b6713d5fd6 */
/* split-source: 2aaeda971d58388a */


void msm5xxx_poc_small_nand_init(MachineState *machine,
                                       MSM5xxxPOCMachineState *s, Error **errp)
{
    const MSM5xxxNandTimings timings = {
        .read_ns = 10000,
        .program_ns = 200000,
        .erase_ns = 2000000,
        .reset_ns = 5000,
        .idle_reset_ns = s->small_nand_idle_reset_ns,
    };
    size_t raw_bytes;
    uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    int ret;

    if (!s->small_nand_enabled) {
        return;
    }
    if (msm5xxx_poc_small_nand_conflict(s)) {
        error_setg(errp, "experimental small-page NAND overlaps an existing route");
        return;
    }
    raw_bytes = s->small_nand_split_ports ?
        (size_t)s->small_nand_part_cfg.pages *
            (s->small_nand_part_cfg.page_size + s->small_nand_part_cfg.spare_size) :
        MSM5XXX_NAND_RAW_BYTES;
    s->small_nand_blk = blk_by_name("msm5xxx-small-page-nand");
    if (!s->small_nand_blk) {
        if (!s->small_nand_split_ports) {
            error_setg(errp, "experimental small-page NAND requires a named raw backend");
            return;
        }
        s->small_nand_raw = g_malloc(raw_bytes);
        memset(s->small_nand_raw, 0xff, raw_bytes);
    } else {
        blk_ref(s->small_nand_blk);
        ret = blk_set_perm(s->small_nand_blk,
                           BLK_PERM_CONSISTENT_READ | BLK_PERM_WRITE, 0, errp);
        if (ret < 0) {
            return;
        }
        if (blk_getlength(s->small_nand_blk) != (int64_t)raw_bytes) {
            error_setg(errp, "small-page NAND backend size mismatch (expected %zu bytes)",
                       raw_bytes);
            return;
        }
        s->small_nand_raw = g_malloc(raw_bytes);
        ret = blk_pread(s->small_nand_blk, 0, raw_bytes, s->small_nand_raw, 0);
        if (ret < 0) {
            error_setg_errno(errp, -ret, "experimental small-page NAND initial read failed");
            return;
        }
    }
    if (s->small_nand_split_ports) {
        if (!msm5xxx_nand_init_part(&s->small_nand, s->small_nand_raw, raw_bytes,
                                    &s->small_nand_part_cfg, now)) {
            error_setg(errp, "generic small-page NAND core initialization rejected");
            return;
        }
    } else if (!msm5xxx_nand_init(&s->small_nand, s->small_nand_raw,
                                  raw_bytes, &timings, true, now)) {
        error_setg(errp, "experimental small-page NAND core initialization rejected");
        return;
    }
    s->small_nand_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL,
                                      msm5xxx_poc_small_nand_tick, s);
    if (s->small_nand_split_ports) {
        unsigned j;
        for (j = 0; j < MSM5XXX_POC_LCD_PORTS; j++) {
            if (msm5xxx_poc_lcd_claimed_by_small_nand(s, j)) {
                MemoryRegionSection sec = memory_region_find(
                    get_system_memory(), msm5xxx_poc_lcd_bases[j], 4);
                bool has_unowned_lcd = sec.mr == &s->lcd[j];
                if (sec.mr) {
                    memory_region_unref(sec.mr);
                }
                if (has_unowned_lcd) {
                    memory_region_del_subregion(get_system_memory(), &s->lcd[j]);
                }
            }
        }
        memory_region_init_io(&s->small_nand_io, OBJECT(machine),
                              &msm5xxx_poc_small_nand_data_ops, s,
                              "msm5xxx-poc.nand-part-data", 4);
        memory_region_add_subregion_overlap(get_system_memory(),
                                            s->small_nand_data,
                                            &s->small_nand_io, 2);
        memory_region_init_io(&s->small_nand_ale_io, OBJECT(machine),
                              &msm5xxx_poc_small_nand_ale_ops, s,
                              "msm5xxx-poc.nand-part-ale", 4);
        memory_region_add_subregion_overlap(get_system_memory(),
                                            s->small_nand_ale,
                                            &s->small_nand_ale_io, 2);
        memory_region_init_io(&s->small_nand_cle_io, OBJECT(machine),
                              &msm5xxx_poc_small_nand_cle_ops, s,
                              "msm5xxx-poc.nand-part-cle", 4);
        memory_region_add_subregion_overlap(get_system_memory(),
                                            s->small_nand_cle,
                                            &s->small_nand_cle_io, 2);
        if (s->small_nand_ready_address) {
            msm5xxx_poc_gpio_pad_attach_pin(s, s->small_nand_ready_address,
                                            s->small_nand_ready_mask,
                                            s->small_nand_ready_active_high,
                                            msm5xxx_poc_small_nand_pad_sync,
                                            msm5xxx_poc_small_nand_pad_read,
                                            s, errp);
        }
    } else {
        memory_region_init_io(&s->small_nand_io, OBJECT(machine),
                              &msm5xxx_poc_small_nand_ops, s,
                              "msm5xxx-poc.experimental-small-page-nand",
                              MSM5XXX_SMALL_NAND_WINDOW);
        memory_region_add_subregion_overlap(get_system_memory(),
                                            s->small_nand_data,
                                            &s->small_nand_io, 2);
        if (!((s->gpio_ready_bit21 ||
               s->experimental_contract_gpio_bit9_low) &&
              s->board_status_input_enabled &&
              !s->board_status_input_descriptor &&
              s->board_status_input_address == 0x03000720 &&
              s->small_nand_ready_address == 0x03000720)) {
            memory_region_init_io(&s->small_nand_ready_io, OBJECT(machine),
                                  &msm5xxx_poc_small_nand_ready_ops, s,
                                  "msm5xxx-poc.experimental-small-page-nand-ready",
                                  s->gpio_ready_bit21 &&
                                      s->small_nand_ready_address == 0x03000720 ? 4 : 2);
            memory_region_add_subregion_overlap(get_system_memory(),
                                                s->small_nand_ready_address,
                                                &s->small_nand_ready_io, 2);
        }
    }
    /* Initial VM reset owns the first FF; avoid a second FF while reset is busy. */
    qemu_register_reset(msm5xxx_poc_small_nand_reset, s);
    if (!s->small_nand_split_ports) {
        warn_report("experimental small-page NAND: virtual x16 512+16-byte pages, "
                    "32 pages/block, 65536 rows; unknown ID is unsupported; "
                    "use a disposable full main/OOB backing, not original phone data");
        if (s->small_nand_idle_reset_ns) {
            warn_report("experimental small-page NAND idle-reset override=%u ns: "
                        "inferred virtual timing hypothesis, not silicon calibration; "
                        "read-abort reset remains 5000 ns",
                        s->small_nand_idle_reset_ns);
        }
    }
}
/* split-source-end: 2aaeda971d58388a */
/* split-source: eb76b2b0d21f2447 */


/* Observation only: never advances a clock or completes a transaction. */
char *msm5xxx_poc_get_small_nand_state(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    MSM5xxxSmallPageNand *dev = &s->small_nand;

    return g_strdup_printf(
        "{\"enabled\":%d,\"initialized\":%d,\"trusted\":%d,\"ready\":%d,"
        "\"safe_to_save\":%d,\"pending\":%u,\"mode\":%u,\"reason\":%u,\"row\":%u,\"cursor\":%u,"
        "\"now_ns\":%" PRIu64 ",\"deadline_ns\":%" PRIu64
        ",\"generation\":%" PRIu64 ",\"persisted\":%" PRIu64 "}",
        s->small_nand_enabled, dev->initialized, msm5xxx_nand_trusted(dev),
        msm5xxx_nand_ready(dev),
        msm5xxx_nand_trusted(dev) &&
            dev->mutation_generation == s->small_nand_persisted &&
            dev->pending != MSM5XXX_NAND_PENDING_PROGRAM &&
            dev->pending != MSM5XXX_NAND_PENDING_ERASE,
        dev->pending, dev->mode, dev->reason,
        dev->row, (unsigned)dev->cursor, dev->now_ns, dev->deadline_ns,
        dev->mutation_generation, s->small_nand_persisted);
}
/* split-source-end: eb76b2b0d21f2447 */
/* split-source: 5b9bad84f49d144c */


char *msm5xxx_poc_get_small_nand(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (!s->small_nand_enabled) {
        return g_strdup("");
    }
    if (s->small_nand_idle_reset_ns) {
        return g_strdup_printf("%x:%x:%x:%x:%x:%x", s->small_nand_data,
                               s->small_nand_ale, s->small_nand_cle,
                               s->small_nand_ready_address, s->small_nand_ready_mask,
                               s->small_nand_idle_reset_ns);
    }
    return g_strdup_printf("%x:%x:%x:%x:%x", s->small_nand_data,
                           s->small_nand_ale, s->small_nand_cle,
                           s->small_nand_ready_address, s->small_nand_ready_mask);
}
/* split-source-end: 5b9bad84f49d144c */
/* split-source: 5e446c7fc8a535c0 */


void msm5xxx_poc_set_small_nand(Object *obj, const char *value,
                                       Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint32_t fields[5];
    uint32_t idle_reset_ns = 0;
    const char *cursor = value, *end;
    uint64_t parsed;
    unsigned i;

    if (s->cpu) {
        error_setg(errp, "experimental small-page NAND is immutable after initialization");
        return;
    }
    if (!cursor || !*cursor) {
        s->small_nand_enabled = false;
        s->small_nand_split_ports = false;
        return;
    }
    if (s->small_nand_enabled && s->small_nand_split_ports) {
        error_setg(errp, "small-page NAND already configured via nand-part");
        return;
    }
    for (i = 0; i < 5; i++) {
        if (!g_ascii_isxdigit(*cursor) ||
            qemu_strtou64(cursor, &end, 16, &parsed) < 0 ||
            parsed > UINT32_MAX ||
            (i < 4 ? *end != ':' : (*end != '\0' && *end != ':'))) {
            error_setg(errp, "experimental-small-page-nand requires five or six hex32 fields");
            return;
        }
        fields[i] = parsed;
        cursor = end + (i != 4);
    }
    if (*cursor == ':') {
        cursor++;
        if (!g_ascii_isxdigit(*cursor) ||
            qemu_strtou64(cursor, &end, 16, &parsed) < 0 || *end ||
            !parsed || parsed > 5000) {
            error_setg(errp, "experimental NAND idle-reset override must be 1..1388 hex ns");
            return;
        }
        idle_reset_ns = parsed;
    }
    if (fields[0] < 0x01000000 || fields[0] > 0x01e00000 ||
        (fields[0] & (MSM5XXX_SMALL_NAND_WINDOW - 1)) ||
        (uint64_t)fields[0] + 0x80000 != fields[1] ||
        (uint64_t)fields[0] + 0x100000 != fields[2] ||
        (fields[3] & 1) || fields[3] < 0x03000700 || fields[3] > 0x0300077e ||
        !fields[4] || fields[4] > UINT16_MAX ||
        (fields[4] & (fields[4] - 1))) {
        error_setg(errp, "experimental small-page NAND has an invalid declared aperture");
        return;
    }
    s->small_nand_data = fields[0];
    s->small_nand_ale = fields[1];
    s->small_nand_cle = fields[2];
    s->small_nand_ready_address = fields[3];
    s->small_nand_ready_mask = fields[4];
    s->small_nand_idle_reset_ns = idle_reset_ns;
    s->small_nand_split_ports = false;
    s->small_nand_ready_active_high = true;
    s->small_nand_enabled = true;
}
/* split-source-end: 5e446c7fc8a535c0 */
/* split-source: 3c5f194b9e837da4 */


char *msm5xxx_poc_get_nand_part(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    const MSM5xxxNandPartConfig *c = &s->small_nand_part_cfg;
    uint32_t blocks;
    if (!s->small_nand_enabled || !s->small_nand_split_ports) {
        return g_strdup("");
    }
    blocks = c->pages_per_block ? (c->pages / c->pages_per_block) : 0;
    return g_strdup_printf(
        "%x:%x:%x:%x:%x:%x:%x:%x:%x:%x:%x",
        s->small_nand_data, s->small_nand_ale, s->small_nand_cle,
        s->small_nand_ready_address, s->small_nand_ready_mask,
        s->small_nand_ready_active_high ? 1U : 0U,
        blocks, c->page_size, c->spare_size, c->pages_per_block, c->bus_width);
}
/* split-source-end: 3c5f194b9e837da4 */
/* split-source: 0e11d7a3175812a5 */


static uint8_t msm5xxx_poc_nand_default_dev_id(uint64_t data_bytes,
                                               unsigned bus_width)
{
    if (bus_width == 2) {
        if (data_bytes <= 16ULL * MiB) { return 0x43; }
        if (data_bytes <= 32ULL * MiB) { return 0x55; }
        if (data_bytes <= 64ULL * MiB) { return 0x56; }
        return 0x59;
    }
    if (data_bytes <= 16ULL * MiB) { return 0x73; }
    if (data_bytes <= 32ULL * MiB) { return 0x75; }
    if (data_bytes <= 64ULL * MiB) { return 0x76; }
    return 0x79;
}
/* split-source-end: 0e11d7a3175812a5 */
/* split-source: 02b3d91263aca1bf */


void msm5xxx_poc_set_nand_part(Object *obj, const char *value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint32_t f[11];
    const char *cursor = value, *end;
    uint64_t parsed, total_pages;
    unsigned i, id_len = 0;
    uint8_t id[MSM5XXX_NAND_MAX_ID_BYTES] = {0};
    MSM5xxxNandPartConfig cfg;

    if (s->cpu) {
        error_setg(errp, "nand-part is immutable after initialization");
        return;
    }
    if (!cursor || !*cursor) {
        if (s->small_nand_split_ports) {
            s->small_nand_enabled = false;
            s->small_nand_split_ports = false;
        }
        return;
    }
    if (s->small_nand_enabled) {
        error_setg(errp, "small-page NAND already configured");
        return;
    }
    for (i = 0; i < 11; i++) {
        if (!g_ascii_isxdigit(*cursor) ||
            qemu_strtou64(cursor, &end, 16, &parsed) < 0 ||
            parsed > UINT32_MAX ||
            (i < 10 ? *end != ':' : (*end != '\0' && *end != ':'))) {
            error_setg(errp, "nand-part requires 11 (or 12 with ID) hex fields");
            return;
        }
        f[i] = parsed;
        cursor = end + (i != 10);
    }
    if (*cursor == ':') {
        size_t hex_len;
        cursor++;
        hex_len = strlen(cursor);
        if (hex_len == 0 || (hex_len & 1) ||
            hex_len > MSM5XXX_NAND_MAX_ID_BYTES * 2) {
            error_setg(errp, "nand-part optional ID must be 2..16 hex digits");
            return;
        }
        for (i = 0; i < hex_len; i += 2) {
            int hi = g_ascii_xdigit_value(cursor[i]);
            int lo = g_ascii_xdigit_value(cursor[i + 1]);
            if (hi < 0 || lo < 0) {
                error_setg(errp, "nand-part optional ID contains non-hex characters");
                return;
            }
            id[id_len++] = (uint8_t)((hi << 4) | lo);
        }
    }
    /* f: 0=data,1=ale,2=cle,3=rdy_addr,4=rdy_mask,5=rdy_hi,
     *    6=blocks,7=page,8=spare,9=ppb,10=width */
    if ((f[0] & 3) || (f[1] & 3) || (f[2] & 3) ||
        f[0] == f[1] || f[0] == f[2] || f[1] == f[2] ||
        (f[3] != 0 && ((f[3] & 1) || f[3] < MSM5XXX_POC_MSM_BASE + 0x660 ||
                       f[3] > MSM5XXX_POC_MSM_BASE + 0x77e || !f[4] ||
                       f[4] > UINT16_MAX || (f[4] & (f[4] - 1)))) ||
        (f[3] == 0 && f[4] != 0) || f[5] > 1 ||
        !f[6] || !f[7] || !f[8] || !f[9] || (f[10] != 1 && f[10] != 2)) {
        error_setg(errp, "nand-part has invalid port or geometry arguments");
        return;
    }
    total_pages = (uint64_t)f[6] * f[9];
    if (total_pages == 0 || total_pages > UINT32_MAX ||
        total_pages > (UINT64_C(1) << 24)) {
        error_setg(errp, "nand-part total page count exceeds 3 row cycles");
        return;
    }
    memset(&cfg, 0, sizeof(cfg));
    cfg.page_size = f[7];
    cfg.spare_size = f[8];
    cfg.pages_per_block = f[9];
    cfg.pages = (uint32_t)total_pages;
    cfg.bus_width = f[10];
    cfg.row_cycles = total_pages > UINT32_C(65536) ? 3U : 2U;
    cfg.timings = (MSM5xxxNandTimings){
        .read_ns = 10000,
        .program_ns = 200000,
        .erase_ns = 2000000,
        .reset_ns = 5000,
        .idle_reset_ns = 0,
    };
    cfg.writable = true;
    cfg.allow_area_b = (cfg.bus_width == 1);
    cfg.allow_implicit_pointer = true;
    cfg.idle_reset_ready = true;
    if (id_len > 0) {
        memcpy(cfg.id, id, id_len);
        cfg.id_len = id_len;
    } else {
        cfg.id[0] = 0xec;
        cfg.id[1] = msm5xxx_poc_nand_default_dev_id(total_pages * cfg.page_size,
                                                    cfg.bus_width);
        cfg.id[2] = 0x00;
        cfg.id[3] = 0x15;
        cfg.id_len = 4;
    }
    s->small_nand_data = f[0];
    s->small_nand_ale = f[1];
    s->small_nand_cle = f[2];
    s->small_nand_ready_address = f[3];
    s->small_nand_ready_mask = f[4];
    s->small_nand_ready_active_high = (f[5] != 0);
    s->small_nand_idle_reset_ns = 0;
    s->small_nand_part_cfg = cfg;
    s->small_nand_split_ports = true;
    s->small_nand_enabled = true;
}
/* split-source-end: 02b3d91263aca1bf */
/* split-source: 1e933fa36ac98b79 */

/* These overlays observe only source-bound guest reads, never debugger peeks. */
bool msm5xxx_poc_boot_storage_guest(MSM5xxxPOCMachineState *s)
{
    CPUState *cpu = current_cpu;

    return cpu && qemu_in_vcpu_thread() && cpu == CPU(s->cpu) &&
           cpu->running && cpu->neg.can_do_io;
}
/* split-source-end: 1e933fa36ac98b79 */
/* split-source: 8228c8e1e92aea6a */


bool msm5xxx_poc_boot_storage_hex(const char *value, uint32_t *out,
                                         unsigned count)
{
    const char *cursor = value;
    unsigned i;

    if (!cursor) {
        return false;
    }
    for (i = 0; i < count; i++) {
        const char *end;
        uint64_t parsed;

        if (!g_ascii_isxdigit(*cursor) ||
            qemu_strtou64(cursor, &end, 16, &parsed) || parsed > UINT32_MAX ||
            (i + 1 < count ? *end != ':' : *end != '\0')) {
            return false;
        }
        out[i] = parsed;
        cursor = end + (i + 1 < count);
    }
    return true;
}
/* split-source-end: 8228c8e1e92aea6a */
/* split-source: 890463d723b7afb3 */


static bool msm5xxx_poc_spi_nv_geometry_bounds(MSM5xxxPOCMachineState *s)
{
    uint64_t address = s->spi_nv_source_geometry;
    uint64_t end = address + 6;
    uint64_t ram_end = (uint64_t)s->ram_base + MACHINE(s)->ram_size;
    uint64_t reserved_end = (uint64_t)s->ram_reserved_base + s->ram_reserved_size;

    return !(address & 3) && address >= s->ram_base && end <= ram_end &&
           end <= UINT64_C(0x100000000) &&
           (!s->ram_reserved_size || end <= s->ram_reserved_base ||
            address >= reserved_end);
}
/* split-source-end: 890463d723b7afb3 */
/* split-source: 1d12ea48694d01ed */


static bool msm5xxx_poc_spi_nv_geometry_valid(MSM5xxxPOCMachineState *s)
{
    const uint8_t *descriptor = memory_region_get_ram_ptr(MACHINE(s)->ram) +
                                (s->spi_nv_source_geometry - s->ram_base);

    return descriptor[2] == 0 && descriptor[3] == 0x40 && descriptor[4] == 1;
}
/* split-source-end: 1d12ea48694d01ed */
/* split-source: fb456f0dd544ff43 */


char *msm5xxx_poc_get_spi_nv_source_geometry(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    return s->spi_nv_source_geometry ? g_strdup_printf("%x", s->spi_nv_source_geometry) : g_strdup("");
}
/* split-source-end: fb456f0dd544ff43 */
/* split-source: 0b4a1e48835ebc76 */


void msm5xxx_poc_set_spi_nv_source_geometry(Object *obj, const char *value,
                                                  Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint32_t descriptor;

    if (s->spi_nv_realized || s->spi_nv_source_geometry ||
        !msm5xxx_poc_boot_storage_hex(value, &descriptor, 1) ||
        !descriptor || (descriptor & 3)) {
        error_setg(errp, "spi-nv-source-geometry requires an aligned hex descriptor before realization");
        return;
    }
    s->spi_nv_source_geometry = descriptor;
}
/* split-source-end: 0b4a1e48835ebc76 */
/* split-source: ca14633085f4c967 */


static void msm5xxx_poc_spi_nv_persist(MSM5xxxPOCMachineState *s, bool committed)
{
    int ret;

    if (!committed) {
        return;
    }
    ret = blk_pwrite(s->spi_nv_blk, s->spi_nv.last_commit_page,
                     MSM5XXX_SPI_NV_PAGE_SIZE,
                     s->spi_nv.image + s->spi_nv.last_commit_page, BDRV_REQ_FUA);
    if (ret < 0) {
        error_report("SPI NVM state update failed: %s", strerror(-ret));
        exit(EXIT_FAILURE); /* Never return ready after a lost persistent write. */
    }
}
/* split-source-end: ca14633085f4c967 */
/* split-source: 03f5417bd0e2ac6c */


void msm5xxx_poc_spi_nv_sync(MSM5xxxPOCMachineState *s)
{
    msm5xxx_poc_spi_nv_persist(s, msm5xxx_spi_nv_advance(
        &s->spi_nv, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL)));
    if (s->spi_nv.wip) {
        if (s->spi_nv.deadline_ns > INT64_MAX) {
            error_report("SPI NVM virtual deadline is unrepresentable");
            exit(EXIT_FAILURE);
        }
        timer_mod(s->spi_nv_timer, s->spi_nv.deadline_ns);
    } else {
        timer_del(s->spi_nv_timer);
    }
}
/* split-source-end: 03f5417bd0e2ac6c */
/* split-source: dcb852c5d398d180 */


static void msm5xxx_poc_spi_nv_tick(void *opaque)
{
    msm5xxx_poc_spi_nv_sync(opaque);
}
/* split-source-end: dcb852c5d398d180 */
/* split-source: ce6b07e116ae9ee3 */


static void msm5xxx_poc_spi_nv_step(MSM5xxxPOCMachineState *s, bool cs,
                                    bool clk, bool data)
{
    msm5xxx_poc_spi_nv_persist(s, msm5xxx_spi_nv_step(
        &s->spi_nv, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL), cs, clk, data));
    msm5xxx_poc_spi_nv_sync(s);
}
/* split-source-end: ce6b07e116ae9ee3 */
/* split-source: dd6de3fda7798fe2 */


static bool msm5xxx_poc_spi_nv_geometry_gate(MSM5xxxPOCMachineState *s)
{
    const uint8_t *gpio = memory_region_get_ram_ptr(&s->msm) + 0x660;

    if (!s->spi_nv_source_geometry) {
        return true;
    }
    if (!msm5xxx_poc_spi_nv_geometry_valid(s)) {
        if (s->spi_nv_geometry_ready) {
            s->spi_nv_geometry_mismatches++;
            s->spi_nv_geometry_reason = 1;
            msm5xxx_spi_nv_abort_frame(&s->spi_nv);
            msm5xxx_poc_spi_nv_step(s, true, false, false);
        }
        s->spi_nv_geometry_ready = s->spi_nv_qualified = false;
        return false;
    }
    if (!s->spi_nv_geometry_ready) {
        if (!(gpio[4] & 0x40)) {
            return false;
        }
        s->spi_nv_geometry_ready = true;
    }
    return true;
}
/* split-source-end: dd6de3fda7798fe2 */
/* split-source: 7b57f748e26e527a */


static uint64_t msm5xxx_poc_spi_nv_read(void *opaque, hwaddr offset,
                                       unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    const uint8_t *gpio = memory_region_get_ram_ptr(&s->msm) + 0x660;
    uint64_t value = msm5xxx_poc_backing_read(gpio, offset, size);
    bool level;

    if (s->spi_nv_source_geometry && !msm5xxx_poc_boot_storage_guest(s)) {
        return value;
    }
    msm5xxx_poc_spi_nv_sync(s);
    if (!msm5xxx_poc_spi_nv_geometry_gate(s)) {
        return value;
    }
    if (!s->spi_nv_revoked && s->spi_nv_qualified && offset <= 4 &&
        offset + size > 4 && msm5xxx_spi_nv_miso(&s->spi_nv, &level)) {
        unsigned shift = (4 - offset) * 8;

        value = (value & ~((uint64_t)0x80 << shift)) |
                ((uint64_t)(level ? 0x80 : 0) << shift);
    }
    return value;
}
/* split-source-end: 7b57f748e26e527a */
/* split-source: b9ce24d471869370 */


static void msm5xxx_poc_spi_nv_revoke(MSM5xxxPOCMachineState *s,
                                      unsigned reason, hwaddr offset,
                                      uint64_t value, unsigned size)
{
    s->spi_nv_route_reason = reason;
    s->spi_nv_reject_pc = qemu_in_vcpu_thread() && current_cpu == CPU(s->cpu) ?
        CPU_GET_CLASS(current_cpu)->get_pc(current_cpu) : 0;
    s->spi_nv_reject_address = MSM5XXX_SPI_NV_BASE + offset;
    s->spi_nv_reject_width = size;
    s->spi_nv_reject_value = value;
    s->spi_nv_revoked = true;
    msm5xxx_spi_nv_abort_frame(&s->spi_nv);
    msm5xxx_poc_spi_nv_step(s, true, false, false);
}
/* split-source-end: b9ce24d471869370 */
/* split-source: 98a668ccc34c0be4 */


static void msm5xxx_poc_spi_nv_write(void *opaque, hwaddr offset,
                                    uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t *gpio = memory_region_get_ram_ptr(&s->msm) + 0x660;
    bool touches_pins = (offset <= 4 && offset + size > 4) ||
                        (offset <= 8 && offset + size > 8) ||
                        (offset <= 0x18 && offset + size > 0x18) ||
                        (offset <= 0x1c && offset + size > 0x1c);
    bool outputs;

    msm5xxx_poc_spi_nv_sync(s);
    msm5xxx_poc_backing_write(gpio, offset, value, size);
    if (s->spi_nv_revoked || !touches_pins ||
        (s->spi_nv_source_geometry && !msm5xxx_poc_boot_storage_guest(s))) {
        return;
    }
    if (!msm5xxx_poc_spi_nv_geometry_gate(s)) {
        return;
    }
    if (size != 1) {
        msm5xxx_poc_spi_nv_revoke(s, 1, offset, value, size);
        return;
    }
    if (gpio[0x18] & 0x80) {
        msm5xxx_poc_spi_nv_revoke(s, 2, offset, value, size);
        return;
    }
    outputs = (gpio[0x18] & 0x40) && (gpio[0x1c] & 3) == 3;
    if (!outputs) {
        s->spi_nv_qualified = false;
        msm5xxx_poc_spi_nv_step(s, true, false, false);
        return;
    }
    if (!s->spi_nv_qualified) {
        if (!(gpio[4] & 0x40)) {
            return; /* Require an inactive CS before admitting the first frame. */
        }
        s->spi_nv_qualified = true;
    }
    msm5xxx_poc_spi_nv_step(s, gpio[4] & 0x40, gpio[8] & 2, gpio[8] & 1);
}
/* split-source-end: 98a668ccc34c0be4 */
/* split-source: 1435c421a28e3f48 */


static const MemoryRegionOps msm5xxx_poc_spi_nv_ops = {
    .read = msm5xxx_poc_spi_nv_read,
    .write = msm5xxx_poc_spi_nv_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
};
/* split-source-end: 1435c421a28e3f48 */
/* split-source: 1666ea50368533c8 */


void msm5xxx_poc_spi_nv_reset(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;

    /* SoC reset is not an EEPROM power cycle; pending writes/WEL survive. */
    msm5xxx_poc_spi_nv_step(s, true, false, false);
    s->spi_nv_qualified = s->spi_nv_revoked = s->spi_nv_geometry_ready = false;
    s->spi_nv_geometry_reason = 0;
    s->spi_nv_route_reason = s->spi_nv_reject_pc = s->spi_nv_reject_address = 0;
    s->spi_nv_reject_width = 0;
    s->spi_nv_reject_value = 0;
}
/* split-source-end: 1666ea50368533c8 */
/* split-source: 7866a4360b85d69e */


void msm5xxx_poc_spi_nv_init(MachineState *machine,
                                   MSM5xxxPOCMachineState *s, Error **errp)
{
    MemoryRegionSection section;
    bool conflict;
    int ret;

    s->spi_nv_realized = true;
    if (s->spi_nv_source_geometry) {
        if (!s->spi_nv_write_ns || !s->memory_profile_enabled ||
            !msm5xxx_poc_spi_nv_geometry_bounds(s)) {
            error_setg(errp, "SPI NVM geometry requires enabled SPI and a full nonreserved RAM descriptor");
            return;
        }
        section = memory_region_find(get_system_memory(), s->spi_nv_source_geometry, 6);
        conflict = section.mr != machine->ram ||
                   !int128_eq(section.size, int128_make64(6));
        memory_region_unref(section.mr);
        if (conflict) {
            error_setg(errp, "SPI NVM geometry descriptor must occupy actual unclaimed RAM");
            return;
        }
    }
    if (!s->spi_nv_write_ns) {
        return;
    }
    section = memory_region_find(get_system_memory(), MSM5XXX_SPI_NV_BASE,
                                  MSM5XXX_SPI_NV_WINDOW);
    conflict = section.mr != &s->msm ||
               !int128_eq(section.size, int128_make64(MSM5XXX_SPI_NV_WINDOW));
    memory_region_unref(section.mr);
    if (conflict || !s->memory_profile_enabled) {
        error_setg(errp, "SPI NVM requires the whole unclaimed GPIO aperture and memory profile");
        return;
    }
    s->spi_nv_blk = blk_by_name("msm5xxx-spi-nv-state");
    if (!s->spi_nv_blk) {
        error_setg(errp, "SPI NVM requires named raw backend msm5xxx-spi-nv-state");
        return;
    }
    blk_ref(s->spi_nv_blk);
    if (blk_set_perm(s->spi_nv_blk,
                     BLK_PERM_CONSISTENT_READ | BLK_PERM_WRITE, 0, errp) < 0) {
        return;
    }
    if (blk_getlength(s->spi_nv_blk) != MSM5XXX_SPI_NV_CAPACITY) {
        error_setg(errp, "SPI NVM virtual backend must be 16384 bytes");
        return;
    }
    s->spi_nv.image = g_malloc(MSM5XXX_SPI_NV_CAPACITY);
    ret = blk_pread(s->spi_nv_blk, 0, MSM5XXX_SPI_NV_CAPACITY, s->spi_nv.image, 0);
    if (ret < 0) {
        error_setg_errno(errp, -ret, "SPI NVM initial state read failed");
        return;
    }
    msm5xxx_spi_nv_init(&s->spi_nv, s->spi_nv.image, MSM5XXX_SPI_NV_CAPACITY,
                         s->spi_nv_write_ns);
    s->spi_nv_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, msm5xxx_poc_spi_nv_tick, s);
    memory_region_init_io(&s->spi_nv_gpio, OBJECT(machine), &msm5xxx_poc_spi_nv_ops,
                          s, "msm5xxx-poc.spi-nv-gpio", MSM5XXX_SPI_NV_WINDOW);
    memory_region_add_subregion_overlap(get_system_memory(), MSM5XXX_SPI_NV_BASE,
                                        &s->spi_nv_gpio, 1);
}
/* split-source-end: 7866a4360b85d69e */
/* split-source: 2cd8bc661ec1cdca */


char *msm5xxx_poc_get_spi_nv_write_ns(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    return g_strdup_printf("%" PRIu64, s->spi_nv_write_ns);
}
/* split-source-end: 2cd8bc661ec1cdca */
/* split-source: fe1c93ff9d6bbd2a */


void msm5xxx_poc_set_spi_nv_write_ns(Object *obj, const char *value,
                                          Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint64_t ns;
    const char *end;

    if (s->spi_nv_realized) {
        error_setg(errp, "SPI NVM write period is immutable after realization");
        return;
    }
    if (!*value || !g_ascii_isdigit(*value) ||
        qemu_strtou64(value, &end, 10, &ns) || *end || !ns || ns > INT64_MAX) {
        error_setg(errp, "experimental-spi-nv-write-ns requires positive decimal nanoseconds");
        return;
    }
    s->spi_nv_write_ns = ns;
}
/* split-source-end: fe1c93ff9d6bbd2a */
/* split-source: 11ecd91bbedd61c7 */


char *msm5xxx_poc_get_spi_nv_state(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    return g_strdup_printf("qualified=%u revoked=%u status=%u commits=%" PRIu64
                           " rejections=%" PRIu64 " reason=%u route_reason=%u"
                           " pc=%u address=%u width=%u value=%" PRIu64
                           " geometry=%u geometry_ready=%u geometry_mismatches=%" PRIu64
                           " geometry_reason=%u",
                           s->spi_nv_qualified, s->spi_nv_revoked,
                           msm5xxx_spi_nv_status(&s->spi_nv), s->spi_nv.commits,
                           s->spi_nv.rejections, s->spi_nv.last_reject,
                           s->spi_nv_route_reason, s->spi_nv_reject_pc,
                           s->spi_nv_reject_address, s->spi_nv_reject_width,
                           s->spi_nv_reject_value, s->spi_nv_source_geometry,
                           s->spi_nv_geometry_ready, s->spi_nv_geometry_mismatches,
                           s->spi_nv_geometry_reason);
}
/* split-source-end: 11ecd91bbedd61c7 */
/* split-source: cf706cf98d44f20b */


/* Source guards read only full-span RAM/immutable-ROM owners, never MMIO. */
static bool msm5xxx_poc_protected_owned_read(MSM5xxxPOCMachineState *s,
        uint32_t address, void *data, unsigned length, bool rom)
{
    MemoryRegionSection section = memory_region_find(get_system_memory(), address, length);
    bool valid = section.mr && memory_region_is_ram(section.mr) &&
        (rom ? section.mr == &s->nor && memory_region_is_rom(section.mr) :
               !memory_region_is_rom(section.mr)) &&
        int128_eq(section.size, int128_make64(length));
    if (valid) {
        memcpy(data, (uint8_t *)memory_region_get_ram_ptr(section.mr) +
               section.offset_within_region, length);
    }
    if (section.mr) {
        memory_region_unref(section.mr);
    }
    return valid;
}
/* split-source-end: cf706cf98d44f20b */
/* split-source: fb20d158093b7c73 */


static bool msm5xxx_poc_protected_source_bounds(MSM5xxxPOCMachineState *s)
{
    const uint32_t *v = s->protected_nor_source;
    const unsigned fields[] = {0, 2, 3, 4}, spans[] = {4, 4, 12, 20};
    uint64_t ram_end = (uint64_t)s->ram_base + MACHINE(s)->ram_size;
    uint64_t nv_end = (uint64_t)s->protected_nor_base + s->protected_nor_length;
    unsigned i;
    if (!s->protected_nor_enabled || !s->memory_profile_enabled) {
        return false;
    }
    for (i = 0; i < ARRAY_SIZE(fields); i++) {
        if (v[fields[i]] < s->ram_base ||
            (uint64_t)v[fields[i]] + spans[i] > ram_end) {
            return false;
        }
    }
    for (i = 1; i < 6; i += 4) {
        unsigned length = i == 1 ? 0xd0 : 20;
        if ((uint64_t)v[i] + length > s->primary_nor_size ||
            ((uint64_t)v[i] < nv_end &&
             s->protected_nor_base < (uint64_t)v[i] + length)) {
            return false;
        }
    }
    return true;
}
/* split-source-end: fb20d158093b7c73 */
/* split-source: c6207e81ad473dd7 */


static bool msm5xxx_poc_protected_source_check(MSM5xxxPOCMachineState *s)
{
    const uint32_t *v = s->protected_nor_source;
    MSM5xxxProtectedNOR *p = &s->protected_nor;
    uint8_t object[0xd0], state[12], ram_probe[20], rom_probe[20], bytes[4];
    uint32_t count, first_sector = 0;
    unsigned i, reason = 0;
    if (!s->protected_nor_source_enabled) {
        return true;
    }
    s->protected_nor_source_checks++;
    if (!msm5xxx_poc_protected_owned_read(s, v[0], bytes, 4, false) ||
        ldl_le_p(bytes) != v[1] ||
        !msm5xxx_poc_protected_owned_read(s, v[2], bytes, 4, false) ||
        ldl_le_p(bytes) != v[1]) {
        reason = 1;
    } else if (!msm5xxx_poc_protected_owned_read(s, v[3], state, 12, false) ||
               ldl_le_p(state) != 0 || state[4] > 2) {
        reason = 2;
    } else if (!msm5xxx_poc_protected_owned_read(s, v[4], ram_probe, 20, false) ||
               !msm5xxx_poc_protected_owned_read(s, v[5], rom_probe, 20, true) ||
               memcmp(ram_probe, rom_probe, 20)) {
        reason = 3;
    } else if (!msm5xxx_poc_protected_owned_read(s, v[1], object, sizeof(object), true)) {
        reason = 4;
    } else {
        count = ldl_le_p(object + 4);
        uint64_t begin = (uint64_t)ldl_le_p(object + 0xb0) * 2;
        if (s->protected_nor_bank_base && begin >= p->base) {
            while (first_sector < p->sector_count &&
                   (uint64_t)p->base + p->starts[first_sector] < begin) {
                first_sector++;
            }
        }
        if (!count || count > (0xb0 - 8) / 4 ||
            first_sector + count > p->sector_count ||
            begin != (uint64_t)p->base + p->starts[first_sector] ||
            (!s->protected_nor_bank_base && count != p->sector_count) ||
            (s->protected_nor_bank_base ?
             (uint64_t)ldl_le_p(object + 0xb4) * 2 <
                 p->starts[first_sector + count] - p->starts[first_sector] :
             (uint64_t)ldl_le_p(object + 0xb4) * 2 != p->length)) {
            reason = 4;
        }
        for (i = 0; !reason && i < count; i++) {
            if (ldl_le_p(object + 8 + 4 * i) !=
                p->starts[first_sector + i + 1] - p->starts[first_sector + i]) {
                reason = 4;
            }
        }
    }
    s->protected_nor_source_reason = reason;
    if (reason) {
        s->protected_nor_source_rejections++;
        return false;
    }
    return true;
}
/* split-source-end: c6207e81ad473dd7 */
/* split-source: c89c7de6f38add1d */


/* Persist completed array operations to the private backing file. */
static void msm5xxx_poc_protected_persist(MSM5xxxPOCMachineState *s,
                                          uint64_t programs, uint64_t erases)
{
    MSM5xxxProtectedNOR *p = &s->protected_nor;
    uint32_t start, length;
    uint8_t previous[256];
    int sector, ret;

    /* The external bank's disposable backing supplies only the initial array.
     * Completed operations live in p->image, including across guest reset. */
    if (s->protected_nor_bank_base) {
        return;
    }
    if (p->programs != programs) {
        start = p->target - p->base;
        length = p->staged_length;
    } else if (p->erases != erases) {
        sector = msm5xxx_protected_nor_sector(p, p->erase_target);
        assert(sector >= 0);
        start = p->starts[sector];
        length = p->starts[sector + 1] - start;
    } else {
        return;
    }
    /* Identical backend bytes need no new durable mutation. */
    if (length <= sizeof(previous)) {
        ret = blk_pread(s->protected_nor_blk, start, length, previous, 0);
        if (ret < 0) {
            error_report("protected NOR persistence read failed: %s", strerror(-ret));
            exit(EXIT_FAILURE);
        }
        if (!memcmp(previous, p->image + start, length)) {
            s->protected_nor_persist_skips++;
            return;
        }
    }
    ret = blk_pwrite(s->protected_nor_blk, start, length, p->image + start,
                     BDRV_REQ_FUA);
    if (ret < 0) {
        error_report("protected NOR state update failed: %s", strerror(-ret));
        exit(EXIT_FAILURE);
    }
    s->protected_nor_persist_writes++;
}
/* split-source-end: c89c7de6f38add1d */
/* split-source: 74b56f3512dc4df2 */


static void msm5xxx_poc_protected_sync(MSM5xxxPOCMachineState *s)
{
    MSM5xxxProtectedNOR *p = &s->protected_nor;
    uint64_t programs = p->programs, erases = p->erases;
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    assert(now >= s->protected_nor_clock);
    msm5xxx_protected_nor_advance(p, now - s->protected_nor_clock);
    s->protected_nor_clock = now;
    msm5xxx_poc_protected_persist(s, programs, erases);
}
/* split-source-end: 74b56f3512dc4df2 */
/* split-source: 351279fcfb42fd2a */


static MemTxResult msm5xxx_poc_protected_read(void *opaque, hwaddr offset,
        uint64_t *value, unsigned size, MemTxAttrs attrs)
{
    MSM5xxxPOCMachineState *s = opaque;
    MSM5xxxProtectedNOR *p = &s->protected_nor;
    uint16_t half;
    unsigned i;
    (void)attrs;
    if (size > 8 || offset > p->length || size > p->length - offset) {
        return MEMTX_ERROR;
    }
    /* QTest exemption is private test routing, never automatic admission. */
    if (!qtest_enabled() && !msm5xxx_poc_boot_storage_guest(s)) {
        *value = 0;
        for (i = 0; i < size; i++) {
            *value |= (uint64_t)p->image[offset + i] << (8 * i);
        }
        return MEMTX_OK;
    }
    msm5xxx_poc_protected_sync(s);
    if (s->protected_nor_bank_base && s->protected_nor_bank_identify) {
        *value = 0;
        for (i = 0; i < size; i++) {
            unsigned lane = (p->base + offset + i) & 0xffff;
            uint8_t byte = lane < 4 ? s->protected_nor_bank_id >> (lane * 8) : 0xff;

            *value |= (uint64_t)byte << (i * 8);
        }
        return MEMTX_OK;
    }
    if (p->phase == MSM5XXX_PROTECTED_NOR_ARRAY ||
        (p->phase == MSM5XXX_PROTECTED_NOR_STATUS && p->suspended && p->array_selected)) {
        /* Array bus reads are not command/status width violations. */
        *value = 0;
        for (i = 0; i < size; i++) {
            *value |= (uint64_t)p->image[offset + i] << (8 * i);
        }
        return MEMTX_OK;
    }
    if (msm5xxx_protected_nor_read(p, p->base + offset, size, &half)) {
        *value = half;
    } else {
        /* Unowned reads retain actual array data; no synthetic ready/ID. */
        *value = 0;
        for (i = 0; i < size; i++) {
            *value |= (uint64_t)p->image[offset + i] << (8 * i);
        }
    }
    return MEMTX_OK;
}
/* split-source-end: 351279fcfb42fd2a */
/* split-source: afe27a68a7d36a76 */


static MemTxResult msm5xxx_poc_protected_write(void *opaque, hwaddr offset,
        uint64_t value, unsigned size, MemTxAttrs attrs)
{
    MSM5xxxPOCMachineState *s = opaque;
    MSM5xxxProtectedNOR *p = &s->protected_nor;
    uint64_t programs, erases;
    (void)attrs;
    if (!qtest_enabled() && !msm5xxx_poc_boot_storage_guest(s)) {
        return MEMTX_OK;
    }
    msm5xxx_poc_protected_sync(s);
    if (size > 8 || offset > p->length || size > p->length - offset) {
        return MEMTX_ERROR;
    }
    if (s->protected_nor_bank_base && size == 2 && !(offset & 1)) {
        if (s->protected_nor_bank_identify && (value == 0xff || value == 0xf3)) {
            s->protected_nor_bank_identify = false;
            msm5xxx_protected_nor_reset(p);
            return MEMTX_OK;
        }
        if (p->phase == MSM5XXX_PROTECTED_NOR_ARRAY) {
            if (value == 0x90) {
                s->protected_nor_bank_identify = true;
                return MEMTX_OK;
            }
            if (value == 0xff || value == 0xf3) {
                msm5xxx_protected_nor_reset(p);
                return MEMTX_OK;
            }
        }
    }
    programs = p->programs;
    erases = p->erases;
    /* One-operation admission lease: accepted erase/status work is not
     * retroactively revoked when firmware updates its software globals. */
    if (size == 2 && !(offset & 1) &&
        ((p->phase == MSM5XXX_PROTECTED_NOR_ARRAY && value == 0x60) ||
         (p->phase == MSM5XXX_PROTECTED_NOR_PROGRAM_BARRIER && value == 0x70) ||
         (p->phase == MSM5XXX_PROTECTED_NOR_GRANT && (value == 0x20 || value == 0x77)) ||
         ((p->phase == MSM5XXX_PROTECTED_NOR_ERASE_CONFIRM ||
           p->phase == MSM5XXX_PROTECTED_NOR_VERIFY_CONFIRM) && value == 0xd0)) &&
        !msm5xxx_poc_protected_source_check(s)) {
        msm5xxx_protected_nor_reject(p, MSM5XXX_PROTECTED_NOR_REJECT_PROTOCOL);
        return MEMTX_OK;
    }
    if (value > UINT32_MAX) {
        msm5xxx_protected_nor_reject(p, MSM5XXX_PROTECTED_NOR_REJECT_WIDTH);
    } else {
        /* Unsupported writes preserve the native immutable-ROM behavior. */
        msm5xxx_protected_nor_write(p, p->base + offset, size, value);
    }
    msm5xxx_poc_protected_persist(s, programs, erases);
    return MEMTX_OK;
}
/* split-source-end: afe27a68a7d36a76 */
/* split-source: bc32b19d6b427313 */


static const MemoryRegionOps msm5xxx_poc_protected_ops = {
    .read_with_attrs = msm5xxx_poc_protected_read,
    .write_with_attrs = msm5xxx_poc_protected_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 8, .unaligned = true },
};
/* split-source-end: bc32b19d6b427313 */
/* split-source: 0417a99e25b57aec */


void msm5xxx_poc_protected_reset(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;
    /* Explicit virtual power reset: uncommitted operation is aborted. */
    msm5xxx_protected_nor_reset(&s->protected_nor);
    s->protected_nor_bank_identify = false;
    s->protected_nor_source_checks = s->protected_nor_source_rejections = 0;
    s->protected_nor_source_reason = 0;
    s->protected_nor_clock = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
}
/* split-source-end: 0417a99e25b57aec */
/* split-source: f00e3a7570af9b27 */


char *msm5xxx_poc_get_protected(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    return s->protected_nor_enabled ?
        g_strdup_printf("%x:%x:%x:%x", s->protected_nor_base,
            s->protected_nor_length, s->msm5xxx_protected_nor_sector,
            s->protected_nor_ticks) : g_strdup("");
}
/* split-source-end: f00e3a7570af9b27 */
/* split-source: 6ab6829b364afb5b */


char *msm5xxx_poc_get_protected_stats(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    MSM5xxxProtectedNOR *p = &s->protected_nor;
    (void)errp;
    return g_strdup_printf("enabled=%u,phase=%u,programs=%" PRIu64
        ",erases=%" PRIu64 ",verifies=%" PRIu64 ",rejections=%" PRIu64
        ",reason=%u,persist_writes=%" PRIu64 ",persist_noops=%" PRIu64
        ",source_enabled=%u,source_checks=%" PRIu64 ",source_rejections=%" PRIu64
        ",source_reason=%u",
        s->protected_nor_enabled, p->phase, p->programs,
        p->erases, p->verifies, p->rejections, p->reason,
        s->protected_nor_persist_writes, s->protected_nor_persist_skips,
        s->protected_nor_source_enabled, s->protected_nor_source_checks,
        s->protected_nor_source_rejections, s->protected_nor_source_reason);
}
/* split-source-end: 6ab6829b364afb5b */
/* split-source: 72696dbce4d4870e */


void msm5xxx_poc_set_protected(Object *obj, const char *value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint32_t v[4];
    if (s->protected_nor_realized || s->protected_nor_enabled ||
        !msm5xxx_poc_boot_storage_hex(value, v, 4) || !v[1] ||
        (v[0] & 255) || (v[1] & 255) || !v[2] || (v[2] & 255) ||
        v[1] % v[2] || v[1] / v[2] > MSM5XXX_PROTECTED_NOR_MAX_SECTORS || !v[3] ||
        (uint64_t)v[0] + v[1] > UINT32_MAX) {
        error_setg(errp, "protected NOR requires BASE:LENGTH:SECTOR:ERASE_NS before realization");
        return;
    }
    s->protected_nor_base = v[0];
    s->protected_nor_length = v[1];
    s->msm5xxx_protected_nor_sector = v[2];
    s->protected_nor_ticks = v[3];
    s->protected_nor_enabled = true;
}
/* split-source-end: 72696dbce4d4870e */
/* split-source: a45c31a377fd1ce2 */


char *msm5xxx_poc_get_protected_source(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    const uint32_t *v = s->protected_nor_source;
    (void)errp;
    return s->protected_nor_source_enabled ?
        g_strdup_printf("%x:%x:%x:%x:%x:%x", v[0], v[1], v[2], v[3], v[4], v[5]) :
        g_strdup("");
}
/* split-source-end: a45c31a377fd1ce2 */
/* split-source: 7ad498122335970d */


void msm5xxx_poc_set_protected_source(Object *obj, const char *value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    const unsigned spans[] = {4, 0xd0, 4, 12, 20, 20};
    uint32_t v[6];
    unsigned i;
    if (s->protected_nor_realized || s->protected_nor_source_enabled ||
        !msm5xxx_poc_boot_storage_hex(value, v, ARRAY_SIZE(v)) ||
        ((v[0] | v[1] | v[2] | v[3]) & 3) || ((v[4] | v[5]) & 1)) {
        goto invalid;
    }
    for (i = 0; i < ARRAY_SIZE(v); i++) {
        if ((uint64_t)v[i] + spans[i] > UINT64_C(0x100000000)) {
            goto invalid;
        }
    }
    memcpy(s->protected_nor_source, v, sizeof(v));
    s->protected_nor_source_enabled = true;
    return;
invalid:
    error_setg(errp, "protected-nor-source requires six aligned, nonoverflowing hex fields before realization");
}
/* split-source-end: 7ad498122335970d */
/* split-source: 0987d24bba549565 */


char *msm5xxx_poc_get_protected_bank(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    (void)errp;
    return s->protected_nor_bank_base ?
        g_strdup_printf("%x:%x", s->protected_nor_bank_base,
                         s->protected_nor_bank_id) : g_strdup("");
}
/* split-source-end: 0987d24bba549565 */
/* split-source: b590c2a91a23fa1b */


void msm5xxx_poc_set_protected_bank(Object *obj, const char *value,
                                           Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint32_t fields[2];

    if (s->protected_nor_realized || s->protected_nor_bank_base ||
        !msm5xxx_poc_boot_storage_hex(value, fields, 2) ||
        fields[0] < 0x10000000 || (fields[0] & 0xffff) ||
        fields[0] > UINT32_MAX - 4) {
        error_setg(errp, "protected-nor-bank requires aligned BASE:PACKED_ID before realization");
        return;
    }
    s->protected_nor_bank_base = fields[0];
    s->protected_nor_bank_id = fields[1];
}
/* split-source-end: b590c2a91a23fa1b */
/* split-source: a64096f7369043a3 */


static bool msm5xxx_poc_protected_bank_needs_overlay(MSM5xxxPOCMachineState *s)
{
    return s->protected_nor_bank_base &&
        (s->protected_nor_bank_base < s->protected_nor_base ||
         (uint64_t)s->protected_nor_bank_base + 4 >
         (uint64_t)s->protected_nor_base + s->protected_nor_length);
}
/* split-source-end: a64096f7369043a3 */
/* split-source: af6406639557671f */


static uint64_t msm5xxx_poc_protected_bank_read(void *opaque, hwaddr offset,
                                               unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint64_t value;

    if (!s->protected_nor_bank_identify) {
        return size == 2 ? 0xffff : 0xff;
    }
    value = s->protected_nor_bank_id >> (8 * offset);
    return value & (size == 2 ? 0xffff : 0xff);
}
/* split-source-end: af6406639557671f */
/* split-source: 2f041099a49da47d */


static void msm5xxx_poc_protected_bank_write(void *opaque, hwaddr offset,
                                             uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (offset || size != 2) {
        return;
    }
    if (value == 0x90) {
        s->protected_nor_bank_identify = true;
    } else if (value == 0xff || value == 0xf3) {
        s->protected_nor_bank_identify = false;
        msm5xxx_protected_nor_reset(&s->protected_nor);
    }
}
/* split-source-end: 2f041099a49da47d */
/* split-source: 41d2522e7abfe1b4 */


static const MemoryRegionOps msm5xxx_poc_protected_bank_ops = {
    .read = msm5xxx_poc_protected_bank_read,
    .write = msm5xxx_poc_protected_bank_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2 },
    .impl = { .min_access_size = 1, .max_access_size = 2 },
};
/* split-source-end: 41d2522e7abfe1b4 */
/* split-source: 82fae317afb7280e */


static bool msm5xxx_poc_protected_bank_available(MSM5xxxPOCMachineState *s)
{
    uint64_t base = s->protected_nor_base;
    uint64_t end = base + s->protected_nor_length;
    MemoryRegionSection section = memory_region_find(
        get_system_memory(), base, s->protected_nor_length);
    bool conflict = section.mr != NULL;

    if (section.mr) {
        memory_region_unref(section.mr);
    }
    return !conflict && base >= s->primary_nor_size &&
        !(base < (uint64_t)s->ram_base + MACHINE(s)->ram_size &&
          s->ram_base < end) &&
        !(s->external_ram_size &&
          base < (uint64_t)s->external_ram_base + s->external_ram_size &&
          s->external_ram_base < end);
}
/* split-source-end: 82fae317afb7280e */
/* split-source: 1c0d5620d1a87885 */


void msm5xxx_poc_protected_realize(MSM5xxxPOCMachineState *s)
{
    uint32_t sectors[MSM5XXX_PROTECTED_NOR_MAX_SECTORS], count, i;
    g_autofree uint8_t *seed = NULL;
    int ret;
    s->protected_nor_realized = true;
    if (s->protected_nor_source_enabled && !msm5xxx_poc_protected_source_bounds(s)) {
        error_report("protected NOR source requires bounded RAM/immutable primary ROM and an enabled model");
        exit(EXIT_FAILURE);
    }
    if (!s->protected_nor_enabled) {
        if (s->protected_nor_bank_base) {
            error_report("external protected NOR control requires an array aperture");
            exit(EXIT_FAILURE);
        }
        return;
    }
    if (!s->memory_profile_enabled ||
        (s->protected_nor_bank_base &&
         !msm5xxx_poc_protected_bank_available(s)) ||
        (s->protected_nor_bank_base ?
         s->protected_nor_base < s->protected_nor_bank_base :
         s->protected_nor_base + (uint64_t)s->protected_nor_length >
             MIN(s->primary_nor_size, s->ram_base)) ||
        s->primary_x16_nor_enabled || s->whole_primary_x16_enabled ||
        s->record_x16_nor_enabled || s->mapped_primary_x16_nor_enabled ||
        s->intel_x16_nor_enabled || s->amd_x16_nor_enabled ||
        s->fujitsu_x16_nor_enabled || s->upper_x8_nor_enabled ||
        s->upper_x16_nor_enabled) {
        error_report("protected NOR requires an exclusive source-bound array window");
        exit(EXIT_FAILURE);
    }
    s->protected_nor_blk = blk_by_name("msm5xxx-protected-nor-state");
    seed = g_malloc(s->protected_nor_length);
    if (!s->protected_nor_blk) {
        if (!s->protected_nor_bank_base || s->protected_nor_source_enabled) {
            error_report("protected NOR requires named private raw backend");
            exit(EXIT_FAILURE);
        }
        memset(seed, 0xff, s->protected_nor_length);
    } else {
        blk_ref(s->protected_nor_blk);
        if (blk_set_perm(s->protected_nor_blk,
            BLK_PERM_CONSISTENT_READ | BLK_PERM_WRITE, 0, &error_fatal) < 0 ||
            blk_getlength(s->protected_nor_blk) != s->protected_nor_length) {
            error_report("protected NOR backend length/permission mismatch");
            exit(EXIT_FAILURE);
        }
        ret = blk_pread(s->protected_nor_blk, 0, s->protected_nor_length, seed, 0);
        if (ret < 0) {
            error_report("protected NOR seed read failed: %s", strerror(-ret));
            exit(EXIT_FAILURE);
        }
        /* Establish the initial backend baseline before eliding identical programs. */
        ret = blk_flush(s->protected_nor_blk);
        if (ret < 0) {
            error_report("protected NOR initial state flush failed: %s", strerror(-ret));
            exit(EXIT_FAILURE);
        }
    }
    count = s->protected_nor_length / s->msm5xxx_protected_nor_sector;
    for (i = 0; i < count; i++) {
        sectors[i] = s->msm5xxx_protected_nor_sector;
    }
    s->protected_nor.image = g_malloc(s->protected_nor_length);
    if (!msm5xxx_protected_nor_init(&s->protected_nor, seed, s->protected_nor.image,
            s->protected_nor_length, s->protected_nor_base, sectors, count,
            s->protected_nor_ticks)) {
        error_report("protected NOR initialization failed");
        exit(EXIT_FAILURE);
    }
    if (s->protected_nor_bank_base && count > 1 && (count & (count - 1)) == 0) {
        s->protected_nor.sector_mask = count - 1;
    }
    if (s->dinor_part_enabled) {
        uint32_t size = s->msm5xxx_protected_nor_sector;
        unsigned shift = 0;

        while (size > 1) {
            size >>= 1;
            shift++;
        }
        s->protected_nor.sector_shift = shift ? shift : 16;
    }
    s->protected_nor.idle_status_reads = s->protected_nor_bank_base != 0;
    s->protected_nor_clock = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
    memory_region_init_io(&s->protected_nor_region, OBJECT(s),
        &msm5xxx_poc_protected_ops, s, "msm5xxx-poc.protected-nor",
        s->protected_nor_length);
    memory_region_add_subregion_overlap(get_system_memory(),
        s->protected_nor_base, &s->protected_nor_region, 2);
    if (msm5xxx_poc_protected_bank_needs_overlay(s)) {
        MemoryRegionSection section = memory_region_find(
            get_system_memory(), s->protected_nor_bank_base, 4);
        bool conflict = section.mr != NULL &&
                        section.mr != &s->protected_nor_region;

        memory_region_unref(section.mr);
        if (conflict || (s->external_ram_size &&
            (uint64_t)s->external_ram_base <
                (uint64_t)s->protected_nor_base + s->protected_nor_length &&
            (uint64_t)s->protected_nor_bank_base <
                (uint64_t)s->external_ram_base + s->external_ram_size)) {
            error_report("external protected NOR overlaps an existing memory route");
            exit(EXIT_FAILURE);
        }
        memory_region_init_io(&s->protected_nor_bank_region, OBJECT(s),
            &msm5xxx_poc_protected_bank_ops, s, "protected-nor-bank", 4);
        memory_region_add_subregion_overlap(get_system_memory(),
            s->protected_nor_bank_base, &s->protected_nor_bank_region, 3);
    }
    qemu_register_reset(msm5xxx_poc_protected_reset, s);
}
/* split-source-end: 1c0d5620d1a87885 */
/* split-source: 707ca597cf484f9d */


bool msm5xxx_poc_ram_reserved_valid(MSM5xxxPOCMachineState *s)
{
    uint64_t end = (uint64_t)s->ram_reserved_base + s->ram_reserved_size;
    uint64_t ram_end = (uint64_t)s->ram_base + MACHINE(s)->ram_size;

    /* Keep the current stack word and first descending push outside the hole. */
    return !s->ram_reserved_size ||
           (s->memory_profile_enabled && s->ram_reserved_base &&
            !(s->ram_reserved_base & 0xfff) &&
            !(s->ram_reserved_size & 0xfff) &&
            MACHINE(s)->ram_size <= (uint64_t)UINT32_MAX + 1 - s->ram_base &&
            s->ram_reserved_base > s->ram_base && end < ram_end &&
            s->initial_sp >= (uint64_t)s->ram_base + 4 &&
            !((uint64_t)s->initial_sp <= end &&
              (uint64_t)s->initial_sp + 4 > s->ram_reserved_base));
}
/* split-source-end: 707ca597cf484f9d */
/* split-source: 557ae5d5caf9b9f9 */


/* Explicit virtual geometry; no automatic part identity or backend policy. */
static bool msm5xxx_poc_whole_primary_geometry(uint32_t size, uint32_t sector,
                                               unsigned regions,
                                               const uint32_t *counts,
                                               const uint32_t *lengths)
{
    uint64_t bytes = 0;
    unsigned i;

    if (!size || size > MSM5XXX_POC_NOR_MAX_SIZE || sector < 0x1000 ||
        (sector & (sector - 1)) || regions > MSM5XXX_POC_NOR_MAX_REGIONS) {
        return false;
    }
    for (i = 0; i < regions; i++) {
        if (!counts[i] || lengths[i] < 0x1000 ||
            (lengths[i] & (lengths[i] - 1)) || bytes % lengths[i] ||
            counts[i] > (UINT64_MAX - bytes) / lengths[i]) {
            return false;
        }
        bytes += (uint64_t)counts[i] * lengths[i];
    }
    return regions ? sector == lengths[0] && bytes == size : size % sector == 0;
}
/* split-source-end: 557ae5d5caf9b9f9 */
/* split-source: 36ad0c4a83089f29 */


char *msm5xxx_poc_get_whole_primary_x16(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    GString *value;
    unsigned i;

    if (!s->whole_primary_x16_enabled) {
        return g_strdup("");
    }
    value = g_string_new(NULL);
    g_string_printf(value, "%x:%x:%x:%x", s->whole_primary_x16_size,
                    s->whole_primary_x16_sector, s->whole_primary_x16_id0,
                    s->whole_primary_x16_id1);
    for (i = 0; i < s->whole_primary_x16_region_count; i++) {
        g_string_append_printf(value, ":%x:%x", s->whole_primary_x16_block_count[i],
                               s->whole_primary_x16_region_size[i]);
    }
    return g_string_free(value, false);
}
/* split-source-end: 36ad0c4a83089f29 */
/* split-source: 6d12033d2112c47a */


void msm5xxx_poc_set_whole_primary_x16(Object *obj, const char *value,
                                             Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    g_auto(GStrv) fields = g_strsplit(value ? value : "", ":", -1);
    uint32_t parsed[4 + MSM5XXX_POC_NOR_MAX_REGIONS * 2];
    uint32_t counts[MSM5XXX_POC_NOR_MAX_REGIONS] = { 0 };
    uint32_t lengths[MSM5XXX_POC_NOR_MAX_REGIONS] = { 0 };
    unsigned n = g_strv_length(fields), regions, i;

    if (s->whole_primary_x16_realized || s->whole_primary_x16_enabled ||
        n < 4 || n > ARRAY_SIZE(parsed) || (n - 4) % 2) {
        error_setg(errp, "experimental-whole-primary-x16-nor requires SIZE:SECTOR:ID0:ID1[:COUNT:LENGTH...] before realization");
        return;
    }
    for (i = 0; i < n; i++) {
        const char *cursor = fields[i], *end;
        uint64_t number;

        if (!*cursor) {
            error_setg(errp, "invalid whole-primary x16 unsigned hexadecimal number");
            return;
        }
        for (; *cursor; cursor++) {
            if (!g_ascii_isxdigit(*cursor)) {
                error_setg(errp, "invalid whole-primary x16 unsigned hexadecimal number");
                return;
            }
        }
        if (qemu_strtou64(fields[i], &end, 16, &number) || *end ||
            number > UINT32_MAX) {
            error_setg(errp, "whole-primary x16 number exceeds 32 bits");
            return;
        }
        parsed[i] = number;
    }
    regions = (n - 4) / 2;
    for (i = 0; i < regions; i++) {
        counts[i] = parsed[4 + i * 2];
        lengths[i] = parsed[5 + i * 2];
    }
    if (parsed[2] > UINT16_MAX || parsed[3] > UINT16_MAX ||
        !msm5xxx_poc_whole_primary_geometry(parsed[0], parsed[1], regions,
                                           counts, lengths)) {
        error_setg(errp, "invalid whole-primary x16 virtual geometry or IDs");
        return;
    }
    if (parsed[2] == 0x89 && parsed[3] == 0x88c3 &&
        (parsed[0] != 0x200000 || parsed[1] != 0x2000 || regions != 2 ||
         counts[0] != 8 || lengths[0] != 0x2000 ||
         counts[1] != 31 || lengths[1] != 0x10000)) {
        error_setg(errp, "Intel 28F160C3 requires its bottom-boot geometry");
        return;
    }
    s->whole_primary_x16_size = parsed[0];
    s->whole_primary_x16_sector = parsed[1];
    s->whole_primary_x16_id0 = parsed[2];
    s->whole_primary_x16_id1 = parsed[3];
    s->whole_primary_x16_region_count = regions;
    memcpy(s->whole_primary_x16_block_count, counts, sizeof(counts));
    memcpy(s->whole_primary_x16_region_size, lengths, sizeof(lengths));
    s->whole_primary_x16_enabled = true;
}
/* split-source-end: 6d12033d2112c47a */
/* split-source: 31e0483a19cc5cbe */


bool msm5xxx_poc_configure_whole_primary(MSM5xxxPOCMachineState *s,
                                               Error **errp)
{
    s->whole_primary_x16_realized = true;
    if (!s->whole_primary_x16_enabled) {
        return true;
    }
    if (!s->memory_profile_enabled ||
        s->whole_primary_x16_size != s->primary_nor_size ||
        s->primary_nor_size > s->ram_base ||
        !msm5xxx_poc_whole_primary_geometry(s->whole_primary_x16_size,
            s->whole_primary_x16_sector, s->whole_primary_x16_region_count,
            s->whole_primary_x16_block_count, s->whole_primary_x16_region_size)) {
        error_setg(errp, "whole-primary x16 requires matching final primary memory-profile geometry");
        return false;
    }
    if (s->primary_x16_nor_enabled || s->record_x16_nor_enabled ||
        s->mapped_primary_x16_nor_enabled || s->intel_x16_nor_enabled ||
        s->amd_x16_nor_enabled || s->fujitsu_x16_nor_enabled ||
        s->upper_x8_nor_enabled || s->upper_x16_nor_enabled) {
        error_setg(errp, "whole-primary x16 conflicts with another NOR selector");
        return false;
    }
    s->primary_x16_nor_base = 0;
    s->primary_x16_nor_size = s->whole_primary_x16_size;
    s->primary_x16_nor_sector_size = s->whole_primary_x16_sector;
    s->primary_x16_nor_id0 = s->whole_primary_x16_id0;
    s->primary_x16_nor_id1 = s->whole_primary_x16_id1;
    s->primary_x16_nor_region_count = s->whole_primary_x16_region_count;
    memcpy(s->primary_x16_nor_block_count, s->whole_primary_x16_block_count,
           sizeof(s->primary_x16_nor_block_count));
    memcpy(s->primary_x16_nor_region_size, s->whole_primary_x16_region_size,
           sizeof(s->primary_x16_nor_region_size));
    s->primary_x16_nor_enabled = true;
    return true;
}
/* split-source-end: 31e0483a19cc5cbe */
/* split-source: aa06ae5bc3e4fc82 */


static uint64_t msm5xxx_poc_boot_nand_read(void *opaque, hwaddr offset,
                                          unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint64_t value;

    if (!size || size > 4 || offset > sizeof(s->boot_nand_backing) ||
        size > sizeof(s->boot_nand_backing) - offset) {
        return 0;
    }
    if (msm5xxx_boot_nand_read(&s->boot_nand, offset, size, &value)) {
        return value;
    }
    return msm5xxx_poc_backing_read(s->boot_nand_backing, offset, size);
}
/* split-source-end: aa06ae5bc3e4fc82 */
/* split-source: 24d48cf895f81f3b */


static void msm5xxx_poc_boot_nand_write(void *opaque, hwaddr offset,
                                       uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint32_t address = s->boot_nand.address;
    int ret = 0;

    if (!size || size > 4 || offset > sizeof(s->boot_nand_backing) ||
        size > sizeof(s->boot_nand_backing) - offset) {
        return;
    }
    if (!msm5xxx_boot_nand_write(&s->boot_nand, offset, size, value)) {
        msm5xxx_poc_backing_write(s->boot_nand_backing, offset, value, size);
        return;
    }
    if (offset == 0x300 && !s->boot_nand.status &&
        (s->boot_nand.command == 3 || s->boot_nand.command == 4)) {
        size_t length = s->boot_nand.command == 3 ? 512 : 16384;
        size_t spare_offset = s->boot_nand_size + (size_t)address / 32;

        ret = blk_pwrite(s->boot_nand_blk, address, length,
                         s->boot_nand_media + address, 0);
        if (ret >= 0) {
            ret = blk_pwrite(s->boot_nand_blk, spare_offset, length / 32,
                             s->boot_nand_media + spare_offset, 0);
        }
        if (ret < 0) {
            s->boot_nand.status = 0x80;
            error_report("bootstrap NAND write failed: %s", strerror(-ret));
        }
    }
}
/* split-source-end: 24d48cf895f81f3b */
/* split-source: 372abb13653b5285 */


static const MemoryRegionOps msm5xxx_poc_boot_nand_ops = {
    .read = msm5xxx_poc_boot_nand_read,
    .write = msm5xxx_poc_boot_nand_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
};
/* split-source-end: 372abb13653b5285 */
/* split-source: fc2310eedf37b8f0 */


void msm5xxx_poc_boot_nand_reset(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;
    unsigned i;

    msm5xxx_boot_nand_reset(&s->boot_nand);
    memset(s->boot_nand_backing, 0, sizeof(s->boot_nand_backing));
    memset(s->boot_events_backing, 0, sizeof(s->boot_events_backing));
    memset(s->boot_sbi_registers, 0, sizeof(s->boot_sbi_registers));
    memset(s->boot_sbi_channel, 0, sizeof(s->boot_sbi_channel));
    if (s->boot_rex_timer) {
        s->boot_rex_pending = false;
        if (s->boot_rex_deadline) {
            timer_del(s->boot_rex_deadline);
        }
        msm5xxx_poc_boot_events_irq(s);
    }
    memset(s->boot_lcd_registers, 0, sizeof(s->boot_lcd_registers));
    s->boot_lcd_selector = 0;
    s->boot_lcd_control = 0;
    memset(s->boot_bridge_registers, 0, sizeof(s->boot_bridge_registers));
    for (i = 0; i < s->boot_control_count; i++) {
        memset(memory_region_get_ram_ptr(&s->boot_control[i]), 0,
               memory_region_size(&s->boot_control[i]));
    }
}
/* split-source-end: fc2310eedf37b8f0 */
/* split-source: f891a118b1ce7df1 */


char *msm5xxx_poc_get_boot_control_windows(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    GString *value = g_string_new(NULL);
    unsigned i;

    (void)errp;
    for (i = 0; i < s->boot_control_count * 2; i++) {
        g_string_append_printf(value, "%s%x", i ? ":" : "",
                               s->boot_control_ranges[i]);
    }
    return g_string_free(value, false);
}
/* split-source-end: f891a118b1ce7df1 */
/* split-source: 909250b98fdb3c5d */


void msm5xxx_poc_set_boot_control_windows(Object *obj, const char *value,
                                          Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint32_t fields[32];
    const char *cursor;
    unsigned count = 1, i, j;

    for (cursor = value; *cursor; cursor++) {
        count += *cursor == ':';
    }
    if (s->msm.name || s->boot_control_count || count < 2 ||
        count > ARRAY_SIZE(fields) || count % 2 ||
        !msm5xxx_poc_boot_storage_hex(value, fields, count)) {
        goto invalid;
    }
    for (i = 0; i < count; i += 2) {
        uint64_t end = (uint64_t)fields[i] + fields[i + 1];

        if (!fields[i] || !fields[i + 1] || fields[i + 1] > 0x100000 ||
            ((fields[i] | fields[i + 1]) & 0xfff) ||
            end > UINT64_C(0x100000000)) {
            goto invalid;
        }
        for (j = 0; j < i; j += 2) {
            if ((uint64_t)fields[j] < end &&
                fields[i] < (uint64_t)fields[j] + fields[j + 1]) {
                goto invalid;
            }
        }
    }
    memcpy(s->boot_control_ranges, fields, count * sizeof(fields[0]));
    s->boot_control_count = count / 2;
    return;
invalid:
    error_setg(errp, "bootstrap control requires up to sixteen disjoint page-aligned BASE:LENGTH pairs before realization");
}
/* split-source-end: 909250b98fdb3c5d */
/* split-source: 052849fba52afc29 */


void msm5xxx_poc_boot_control_init(MSM5xxxPOCMachineState *s)
{
    unsigned i;

    for (i = 0; i < s->boot_control_count; i++) {
        uint32_t base = s->boot_control_ranges[i * 2];
        uint32_t length = s->boot_control_ranges[i * 2 + 1];
        g_autofree char *name = g_strdup_printf("boot-control-%u", i);
        MemoryRegionSection section = memory_region_find(
            get_system_memory(), base, length);
        bool conflict = section.mr != NULL;

        memory_region_unref(section.mr);
        if (conflict) {
            error_report("bootstrap control bank overlaps an existing route");
            exit(EXIT_FAILURE);
        }
        memory_region_init_ram(&s->boot_control[i], NULL, name, length, &error_fatal);
        memory_region_add_subregion(get_system_memory(), base, &s->boot_control[i]);
    }
    if (s->boot_dual_nor_low_lcd) {
        memory_region_init_io(&s->boot_keys, OBJECT(s), &msm5xxx_poc_boot_keys_ops,
                              s, "boot-key-input", 4);
        memory_region_add_subregion_overlap(get_system_memory(), 0x58000070,
                                            &s->boot_keys, 1);
    }
}
/* split-source-end: 052849fba52afc29 */
/* split-source: ee373ceff077a684 */


void msm5xxx_poc_boot_nand_init(MachineState *machine,
                                       MSM5xxxPOCMachineState *s)
{
    size_t raw_size;
    int ret;
    unsigned i;

    if (!s->boot_nand_size) {
        if (s->boot_nand_word || s->boot_nand_identity || s->boot_nand_byte_marker ||
            s->boot_nand_peripherals || (s->boot_control_count && !s->boot_dual_nor) || s->boot_nand_data_port ||
            s->boot_nand_lcd_id) {
            error_report("bootstrap NAND peripherals require split-page media");
            exit(EXIT_FAILURE);
        }
        return;
    }
    if ((s->boot_nand_identity & 0x80007fff) ||
        s->boot_nand_byte_marker != (s->boot_nand_data_port == 0x30000080) ||
        (s->boot_nand_word ?
         (s->boot_nand_size != 0x04000000 && s->boot_nand_size != 0x08000000) ||
         !s->boot_nand_identity ||
         ((s->boot_nand_peripherals & 1) ?
          (s->boot_nand_data_port != 0x20040000 && s->boot_nand_data_port != 0x20080000) :
          s->boot_nand_data_port != 0 || s->boot_nand_lcd_id) ||
         (s->boot_nand_lcd_id && s->boot_nand_lcd_id != 0x7068) :
         s->boot_nand_peripherals || s->boot_control_count ||
         !msm5xxx_boot_byte_lcd_valid(s->boot_nand_data_port) || s->boot_nand_lcd_id ||
         (s->boot_nand_byte_marker &&
          (!(s->boot_nand_identity & UINT32_C(0x7f800000)) ||
           !(s->boot_nand_identity & UINT32_C(0x007f8000))))) ||
        s->boot_nand_size % 16384 || !s->memory_profile_enabled ||
        s->ram_base != 0x01000000 || s->ram_reserved_size ||
        s->external_ram_size || s->primary_x16_nor_enabled ||
        s->record_x16_nor_enabled || s->mapped_primary_x16_nor_enabled ||
        s->intel_x16_nor_enabled || s->amd_x16_nor_enabled ||
        s->fujitsu_x16_nor_enabled || s->upper_x8_nor_enabled ||
        s->upper_x16_nor_enabled || s->raw_nand_main_enabled ||
        s->small_nand_enabled || s->whole_primary_x16_enabled ||
        s->protected_nor_enabled) {
        error_report("bootstrap NAND conflicts with the selected memory or storage route");
        exit(EXIT_FAILURE);
    }
    s->boot_nand_blk = blk_by_name("msm5xxx-bootstrap-nand");
    if (!s->boot_nand_blk) {
        error_report("bootstrap NAND requires a named split-page raw backend");
        exit(EXIT_FAILURE);
    }
    blk_ref(s->boot_nand_blk);
    ret = blk_set_perm(s->boot_nand_blk,
                       BLK_PERM_CONSISTENT_READ | BLK_PERM_WRITE, 0,
                       &error_fatal);
    if (ret < 0) {
        exit(EXIT_FAILURE);
    }
    raw_size = s->boot_nand_size + (size_t)s->boot_nand_size / 32;
    if (blk_getlength(s->boot_nand_blk) != raw_size) {
        error_report("bootstrap NAND backend length does not match main/spare geometry");
        exit(EXIT_FAILURE);
    }
    s->boot_nand_media = g_malloc(raw_size);
    ret = blk_pread(s->boot_nand_blk, 0, raw_size, s->boot_nand_media, 0);
    if (ret < 0 || !msm5xxx_boot_nand_init(&s->boot_nand,
            s->boot_nand_media, s->boot_nand_size, raw_size, 0x6000, 0x2000)) {
        error_report("bootstrap NAND media initialization failed");
        exit(EXIT_FAILURE);
    }
    s->boot_nand.identity_status = s->boot_nand_identity;
    s->boot_nand.raw_spare_window = s->boot_nand_word;
    s->boot_nand.byte_spare_marker = s->boot_nand_byte_marker;
    memory_region_init_ram(&s->boot_low_ram, NULL,
        "boot-low-ram", s->boot_nand_word ? 0x04000000 : 0x02000000,
        &error_fatal);
    memory_region_add_subregion_overlap(get_system_memory(), 0,
                                         &s->boot_low_ram, 100);
    memory_region_init_ram(&s->boot_high_ram, NULL,
                            "boot-high-ram", 0x10000, &error_fatal);
    memory_region_add_subregion_overlap(get_system_memory(), 0xffff0000,
                                         &s->boot_high_ram, 100);
    if (!s->boot_nand_word) {
        const uint32_t ranges[] = { 0x60000000, 0x1000, 0x63800000,
                                   0x1000, 0x58000000, 0x1000 };
        memcpy(s->boot_control_ranges, ranges, sizeof(ranges));
        s->boot_control_count = 3;
    }
    msm5xxx_poc_boot_control_init(s);
    {
        const uint32_t bases[] = { 0x64000000, 0x80000000,
            s->boot_nand_word ? 0x20000000 :
                msm5xxx_boot_byte_lcd_port(s->boot_nand_data_port, false),
            s->boot_nand_word ? s->boot_nand_data_port :
                msm5xxx_boot_byte_lcd_port(s->boot_nand_data_port, true) };
        const uint32_t sizes[] = { 0x1000, 0x10000,
            s->boot_nand_word ? 8 : 2,
            s->boot_nand_word ? 0x20 : 2 };
        for (i = 0; i < ARRAY_SIZE(bases); i++) {
            if (i >= 2 && s->boot_nand_word && !(s->boot_nand_peripherals & 1)) {
                continue;
            }
            MemoryRegionSection section = memory_region_find(
                get_system_memory(), bases[i], sizes[i]);
            bool conflict = section.mr != NULL;

            memory_region_unref(section.mr);
            if (conflict) {
                error_report("bootstrap peripheral overlaps an existing route");
                exit(EXIT_FAILURE);
            }
        }
    }
    if (!s->boot_nand_word || (s->boot_nand_peripherals & 4)) {
        memory_region_init_io(&s->boot_presence, OBJECT(machine),
                               &msm5xxx_poc_boot_presence_ops, s,
                               "boot-presence-input", s->boot_nand_word ? 4 : 2);
        memory_region_add_subregion_overlap(get_system_memory(),
            s->boot_nand_word ? 0x48000050 : 0x58000070, &s->boot_presence, 10);
    }
    memory_region_init_io(&s->boot_nand_region, OBJECT(machine),
                           &msm5xxx_poc_boot_nand_ops, s, "boot-nand", 0x1000);
    memory_region_add_subregion(get_system_memory(), 0x64000000,
                                 &s->boot_nand_region);
    memory_region_init_io(&s->boot_events_region, OBJECT(machine),
                           &msm5xxx_poc_boot_events_ops, s,
                           "boot-events", sizeof(s->boot_events_backing));
    memory_region_add_subregion(get_system_memory(), 0x80000000,
                                 &s->boot_events_region);
    for (i = 0; i < 2 && (!s->boot_nand_word || (s->boot_nand_peripherals & 1)); i++) {
        s->boot_lcd_context[i].machine = s;
        s->boot_lcd_context[i].data = i != 0;
        memory_region_init_io(&s->boot_lcd_region[i], OBJECT(machine),
                               i && s->boot_nand_word ?
                               &msm5xxx_poc_boot_video_ops : &msm5xxx_poc_boot_lcd_ops,
                               i && s->boot_nand_word ?
                               (void *)s : (void *)&s->boot_lcd_context[i],
                               i ? "boot-lcd-data" : "boot-lcd-command",
                               s->boot_nand_word ?
                               (i ? 0x20 : 8) : 2);
        memory_region_add_subregion(get_system_memory(),
            s->boot_nand_word ? (i ? s->boot_nand_data_port : 0x20000000) :
                               msm5xxx_boot_byte_lcd_port(s->boot_nand_data_port, i != 0),
                                     &s->boot_lcd_region[i]);
    }
    qemu_register_reset(msm5xxx_poc_boot_nand_reset, s);
}
/* split-source-end: ee373ceff077a684 */
/* split-source: b94b6d1b7edd5a6d */


uint32_t msm5xxx_poc_upper_nor_base(const MSM5xxxPOCMachineState *s)
{
    return s->upper_nor_base ? s->upper_nor_base : MSM5XXX_POC_UPPER_NOR_BASE;
}
/* split-source-end: b94b6d1b7edd5a6d */
/* split-source: b73020b0cbbd8e3e */


bool msm5xxx_poc_get_upper_x8_nor(Object *obj, Error **errp)
{
    return MSM5XXX_POC_MACHINE(obj)->upper_x8_nor_enabled;
}
/* split-source-end: b73020b0cbbd8e3e */
/* split-source: 14c14def672a66cd */


void msm5xxx_poc_set_upper_x8_nor(Object *obj, bool value,
                                         Error **errp)
{
    MSM5XXX_POC_MACHINE(obj)->upper_x8_nor_enabled = value;
}
/* split-source-end: 14c14def672a66cd */
/* split-source: dfa40e3327dee757 */


char *msm5xxx_poc_get_upper_nor_base(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    return s->upper_nor_base ? g_strdup_printf("%x", s->upper_nor_base) :
                               g_strdup("");
}
/* split-source-end: dfa40e3327dee757 */
/* split-source: c8983004f2a20550 */


void msm5xxx_poc_set_upper_nor_base(Object *obj, const char *value,
                                           Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned long base;
    const char *end;

    /* The 8 MiB part decodes on its own chip select below the MSM block. */
    if (qemu_strtoul(value, &end, 16, &base) < 0 || *end ||
            base < 0x02000000 || base & (MSM5XXX_POC_UPPER_NOR_SIZE - 1) ||
            base + MSM5XXX_POC_UPPER_NOR_SIZE > 0x03000000) {
        error_setg(errp, "upper-nor-base must be an 8 MiB aligned window "
                   "from 0x2000000 below 0x3000000");
        return;
    }
    s->upper_nor_base = base;
}
/* split-source-end: c8983004f2a20550 */
/* split-source: f6d4ccf11351aba3 */


bool msm5xxx_poc_get_upper_x16_nor(Object *obj, Error **errp)
{
    return MSM5XXX_POC_MACHINE(obj)->upper_x16_nor_enabled;
}
/* split-source-end: f6d4ccf11351aba3 */
/* split-source: d911b4c8d1545ce4 */


void msm5xxx_poc_set_upper_x16_nor(Object *obj, bool value,
                                          Error **errp)
{
    MSM5XXX_POC_MACHINE(obj)->upper_x16_nor_enabled = value;
}
/* split-source-end: d911b4c8d1545ce4 */
/* split-source: bfb3931f75397c56 */


char *msm5xxx_poc_get_fujitsu_x16_nor(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    const char *layout;

    if (!s->fujitsu_x16_nor_enabled) {
        return g_strdup("");
    }
    layout = s->secondary_nor_boot_layout == MSM5XXX_POC_NOR_BOOT_BOTTOM ?
             "bottom" : s->secondary_nor_boot_layout ==
             MSM5XXX_POC_NOR_BOOT_DUAL ? "dual" : "uniform";
    return g_strdup_printf("%x:%x:%x:%x:%x:%s", s->primary_nor_size,
                           s->secondary_nor_base, s->secondary_nor_size,
                           s->secondary_nor_id0, s->secondary_nor_id1, layout);
}
/* split-source-end: bfb3931f75397c56 */
/* split-source: a5145aee5e69b373 */


char *msm5xxx_poc_get_primary_x16_nor(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    GString *value;
    unsigned region;

    if (!s->primary_x16_nor_enabled || s->whole_primary_x16_enabled) {
        return g_strdup("");
    }
    value = g_string_new(NULL);
    g_string_printf(value, "%s%x:%x:%x:%x:%x",
                    s->primary_x16_page_program ? "cfi01-page:" :
                    s->primary_x16_cfi01 ? "cfi01:" : "",
                    s->primary_x16_nor_base,
                    s->primary_x16_nor_size,
                    s->primary_x16_nor_sector_size,
                    s->primary_x16_nor_id0,
                    s->primary_x16_nor_id1);
    for (region = 0; region < s->primary_x16_nor_region_count; region++) {
        g_string_append_printf(
            value, ":%x:%x", s->primary_x16_nor_block_count[region],
            s->primary_x16_nor_region_size[region]
        );
    }
    return g_string_free(value, false);
}
/* split-source-end: a5145aee5e69b373 */
/* split-source: 3222c7abcfab0c3e */


char *msm5xxx_poc_get_record_x16_nor(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (!s->record_x16_nor_enabled) {
        return g_strdup("");
    }
    if (s->record_x16_nor_explicit_ids) {
        return g_strdup_printf("%x:%x:%x:%x:%x", s->record_x16_nor_base,
                               s->record_x16_nor_size,
                               s->record_x16_nor_sector_size,
                               s->record_x16_nor_id0,
                               s->record_x16_nor_id1);
    }
    return g_strdup_printf("%x:%x:%x", s->record_x16_nor_base,
                           s->record_x16_nor_size,
                           s->record_x16_nor_sector_size);
}
/* split-source-end: 3222c7abcfab0c3e */
/* split-source: f310fbd7d1ea31e6 */


char *msm5xxx_poc_get_intel_x16_nor(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (!s->intel_x16_nor_enabled) {
        return g_strdup("");
    }
    return g_strdup_printf("%x:%x:%x:%x:%x%s", s->intel_x16_nor_base,
                           s->intel_x16_nor_size,
                           s->intel_x16_nor_sector_size,
                           s->intel_x16_nor_id0, s->intel_x16_nor_id1,
                           s->intel_x16_boot_page ? ":boot-page" : "");
}
/* split-source-end: f310fbd7d1ea31e6 */
/* split-source: ae4e47bc42fac834 */


char *msm5xxx_poc_get_amd_x16_nor(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (!s->amd_x16_nor_enabled) {
        return g_strdup("");
    }
    return g_strdup_printf("%x:%x:%x:%x:%x:%x", s->intel_x16_nor_base,
                           s->intel_x16_nor_size,
                           s->intel_x16_nor_sector_size,
                           s->intel_x16_nor_id0, s->intel_x16_nor_id1,
                           s->amd_x16_nor_options);
}
/* split-source-end: ae4e47bc42fac834 */
/* split-source: 8189e61229174c7a */


char *msm5xxx_poc_get_mapped_primary_x16_nor(Object *obj,
                                                     Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (!s->mapped_primary_x16_nor_enabled) {
        return g_strdup("");
    }
    return g_strdup_printf("%x:%x:%x", s->mapped_primary_x16_nor_base,
                           s->mapped_primary_x16_nor_size,
                           s->mapped_primary_x16_nor_sector_size);
}
/* split-source-end: 8189e61229174c7a */
/* split-source: e245b70a01ff2325 */


void msm5xxx_poc_set_fujitsu_x16_nor(Object *obj, const char *value,
                                             Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint32_t primary, base, size, id0, id1;
    uint32_t *numbers[] = { &primary, &base, &size, &id0, &id1 };
    MSM5xxxPOCNORBootLayout boot_layout = MSM5XXX_POC_NOR_BOOT_UNIFORM;
    g_auto(GStrv) fields = g_strsplit(value ? value : "", ":", 7);
    size_t count = g_strv_length(fields);

    if (count != 5 && count != 6) {
        goto invalid;
    }
    for (size_t i = 0; i < ARRAY_SIZE(numbers); i++) {
        const char *end;
        unsigned long number;

        if (!g_ascii_isxdigit(*fields[i]) ||
                qemu_strtoul(fields[i], &end, 16, &number) || *end ||
                number > UINT32_MAX) {
            goto invalid;
        }
        *numbers[i] = number;
    }
    if (count == 6) {
        const char *layout = fields[5];

        if (!strcmp(layout, "bottom")) {
            boot_layout = MSM5XXX_POC_NOR_BOOT_BOTTOM;
        } else if (!strcmp(layout, "dual")) {
            boot_layout = MSM5XXX_POC_NOR_BOOT_DUAL;
        } else if (strcmp(layout, "uniform")) {
            goto invalid;
        }
    } else {
        /* shortcut: callers without a code-proved sector map keep the part-ID
         * boot layout; drop this once every caller passes the layout. */
        bool bottom_part = id0 == 0x0004 && id1 == 0x005f;

        if (size == 0x800000 &&
                ((id0 == 0x0001 && id1 == 0x227e) ||
                 (id0 == 0x0098 && id1 == 0x009c) ||
                 (bottom_part && base < primary))) {
            boot_layout = MSM5XXX_POC_NOR_BOOT_DUAL;
        } else if (bottom_part) {
            boot_layout = MSM5XXX_POC_NOR_BOOT_BOTTOM;
        }
    }
    if (!primary || primary > MSM5XXX_POC_NOR_MAX_SIZE || !size ||
            base >= MSM5XXX_POC_LCD_APERTURE_BASE ||
            size > MSM5XXX_POC_LCD_APERTURE_BASE - base ||
            size < 0x10000 ||
            size % 0x10000 || id0 > UINT16_MAX || id1 > UINT16_MAX ||
            (boot_layout == MSM5XXX_POC_NOR_BOOT_DUAL && size < 0x20000) ||
            (base < primary &&
             ((boot_layout == MSM5XXX_POC_NOR_BOOT_UNIFORM ||
               (boot_layout == MSM5XXX_POC_NOR_BOOT_DUAL && size != 0x800000)) ||
              !((size == 0x200000 && base % 0x200000 == 0) ||
                (size == 0x800000 && base % 0x800000 == 0 &&
                 (uint64_t)base + size == primary))))) {
        goto invalid;
    }
    s->secondary_primary_size = primary;
    if (!s->memory_profile_enabled) {
        s->primary_nor_size = primary;
    }
    s->secondary_nor_base = base;
    s->secondary_nor_size = size;
    s->secondary_nor_id0 = id0;
    s->secondary_nor_id1 = id1;
    s->secondary_nor_boot_layout = boot_layout;
    s->fujitsu_x16_nor_enabled = true;
    return;

invalid:
    error_setg(errp, "fujitsu-x16-nor must be PRIMARY:BASE:SIZE:ID0:ID1"
               "[:uniform|bottom|dual]");
}
/* split-source-end: e245b70a01ff2325 */
/* split-source: abedf33fd1e6d497 */


void msm5xxx_poc_set_primary_x16_nor(Object *obj, const char *value,
                                             Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    bool page = g_str_has_prefix(value, "cfi01-page:");
    bool cfi01 = g_str_has_prefix(value, "cfi01:");
    g_auto(GStrv) fields = g_strsplit(page || cfi01 ? strchr(value, ':') + 1 :
                                      value, ":", -1);
    uint32_t parsed[5 + MSM5XXX_POC_NOR_MAX_REGIONS * 2];
    uint32_t block_count[MSM5XXX_POC_NOR_MAX_REGIONS] = { 0 };
    uint32_t region_size[MSM5XXX_POC_NOR_MAX_REGIONS] = { 0 };
    uint64_t region_bytes = 0;
    size_t field_count = g_strv_length(fields);
    unsigned region_count;
    unsigned index;

    if (field_count != 5 &&
            (field_count < 7 || field_count > ARRAY_SIZE(parsed) ||
             (field_count - 5) % 2)) {
        error_setg(errp,
                   "primary-x16-nor must be BASE:SIZE:SECTOR:ID0:ID1"
                   "[:COUNT:LENGTH...]");
        return;
    }
    for (index = 0; index < field_count; index++) {
        unsigned long number;

        if (qemu_strtoul(fields[index], NULL, 16, &number) < 0 ||
                number > UINT32_MAX) {
            error_setg(errp, "invalid primary-x16-nor number");
            return;
        }
        parsed[index] = number;
    }
    region_count = (field_count - 5) / 2;
    if (!parsed[0] || !parsed[1] || parsed[0] >= s->primary_nor_size ||
            parsed[1] > s->primary_nor_size - parsed[0] ||
            parsed[2] < 0x1000 || parsed[2] & (parsed[2] - 1) ||
            parsed[0] % parsed[2] || parsed[3] > UINT16_MAX ||
            parsed[4] > UINT16_MAX) {
        error_setg(errp, "invalid primary-x16-nor geometry");
        return;
    }
    for (index = 0; index < region_count; index++) {
        uint32_t count = parsed[5 + index * 2];
        uint32_t length = parsed[6 + index * 2];

        if (!count || length < 0x1000 || length & (length - 1) ||
                region_bytes % length ||
                count > (UINT64_MAX - region_bytes) / length) {
            error_setg(errp, "invalid primary-x16-nor region geometry");
            return;
        }
        block_count[index] = count;
        region_size[index] = length;
        region_bytes += (uint64_t)count * length;
    }
    if ((region_count && (parsed[2] != region_size[0] ||
                          region_bytes != parsed[1])) ||
            (!region_count && parsed[1] % parsed[2])) {
        error_setg(errp, "primary-x16-nor regions do not match SIZE");
        return;
    }
    if ((page || cfi01) && (region_count != 2 || region_size[0] != 0x10000 ||
                 block_count[1] != 8 || region_size[1] != 0x2000)) {
        error_setg(errp, "cfi01 profiles require eight small top sectors");
        return;
    }
    s->primary_x16_page_program = page;
    s->primary_x16_cfi01 = page || cfi01;
    s->primary_x16_nor_base = parsed[0];
    s->primary_x16_nor_size = parsed[1];
    s->primary_x16_nor_sector_size = parsed[2];
    s->primary_x16_nor_region_count = region_count;
    memcpy(s->primary_x16_nor_block_count, block_count,
           sizeof(block_count));
    memcpy(s->primary_x16_nor_region_size, region_size,
           sizeof(region_size));
    s->primary_x16_nor_id0 = parsed[3];
    s->primary_x16_nor_id1 = parsed[4];
    s->primary_x16_nor_enabled = true;
}
/* split-source-end: abedf33fd1e6d497 */
/* split-source: 12fa9e0ab1fd85f0 */


void msm5xxx_poc_set_record_x16_nor(Object *obj, const char *value,
                                            Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    g_auto(GStrv) fields = g_strsplit(value, ":", -1);
    size_t count = g_strv_length(fields);
    uint32_t parsed[5] = { 0, 0, 0, UINT16_MAX, UINT16_MAX };
    unsigned base, size, sector_size, id0, id1;

    if (count != 3 && count != 5) {
        error_setg(errp, "record-x16-nor must be BASE:SIZE:SECTOR[:ID0:ID1]");
        return;
    }
    for (size_t index = 0; index < count; index++) {
        unsigned long number;
        if (qemu_strtoul(fields[index], NULL, 16, &number) < 0 ||
                number > UINT32_MAX) {
            error_setg(errp, "invalid record-x16-nor number");
            return;
        }
        parsed[index] = number;
    }
    base = parsed[0];
    size = parsed[1];
    sector_size = parsed[2];
    id0 = parsed[3];
    id1 = parsed[4];
    if (!base || !size ||
            base >= s->primary_nor_size ||
            size > s->primary_nor_size - base ||
            sector_size < 0x1000 || sector_size & (sector_size - 1) ||
            base % sector_size || size % sector_size ||
            id0 > UINT16_MAX || id1 > UINT16_MAX) {
        error_setg(errp, "record-x16-nor must be BASE:SIZE:SECTOR[:ID0:ID1]");
        return;
    }
    s->record_x16_nor_base = base;
    s->record_x16_nor_size = size;
    s->record_x16_nor_sector_size = sector_size;
    s->record_x16_nor_explicit_ids = count == 5;
    s->record_x16_nor_id0 = id0;
    s->record_x16_nor_id1 = id1;
    s->record_x16_nor_enabled = true;
}
/* split-source-end: 12fa9e0ab1fd85f0 */
/* split-source: 9157221f00d3f257 */


void msm5xxx_poc_set_intel_x16_nor(Object *obj, const char *value,
                                           Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned base, size, sector_size, id0, id1;
    int used = 0;
    bool boot_page;

    if (sscanf(value, "%x:%x:%x:%x:%x%n", &base, &size, &sector_size,
               &id0, &id1, &used) != 5 ||
            (value[used] && strcmp(value + used, ":boot-page")) ||
            (value[used] && (sector_size != 0x2000 || size < 0x20000 ||
                             size % 0x10000)) ||
            base < (value[used] ? 0x01000000 : MSM5XXX_POC_LCD_APERTURE_BASE) ||
            base >= MSM5XXX_POC_LCD_APERTURE_BASE +
                    MSM5XXX_POC_LCD_APERTURE_SIZE ||
            !size || size > MSM5XXX_POC_LCD_APERTURE_BASE +
                          MSM5XXX_POC_LCD_APERTURE_SIZE - base ||
            sector_size < 0x1000 || sector_size & (sector_size - 1) ||
            base % sector_size || size % sector_size ||
            id0 > UINT16_MAX || id1 > UINT16_MAX) {
        error_setg(errp,
                   "intel-x16-nor must be BASE:SIZE:SECTOR:ID0:ID1[:boot-page]");
        return;
    }
    boot_page = value[used] != 0;
    s->intel_x16_boot_page = boot_page;
    s->intel_x16_nor_base = base;
    s->intel_x16_nor_size = size;
    s->intel_x16_nor_sector_size = sector_size;
    s->intel_x16_nor_id0 = id0;
    s->intel_x16_nor_id1 = id1;
    s->intel_x16_nor_enabled = true;
}
/* split-source-end: 9157221f00d3f257 */
/* split-source: f7064895319b06bc */


char *msm5xxx_poc_get_intel_adjacent_nv(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    return s->intel_adjacent_nv && !s->intel_adjacent_x16 ? g_strdup_printf("%x:%x:%x:%x:%x",
        s->intel_x16_nor_base, s->intel_x16_nor_size,
        s->intel_x16_nor_sector_size, s->intel_x16_nor_id0,
        s->intel_x16_nor_id1) : g_strdup("");
}
/* split-source-end: f7064895319b06bc */
/* split-source: b7c482f49a81c4b3 */


void msm5xxx_poc_set_intel_adjacent_nv(Object *obj, const char *value,
                                             Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    g_auto(GStrv) fields = g_strsplit(value, ":", -1);
    uint32_t parsed[5];
    if (g_strv_length(fields) != 5 || s->intel_x16_nor_enabled ||
        s->amd_x16_nor_enabled) {
        error_setg(errp, "intel-adjacent-nv requires exclusive BASE:SIZE:SECTOR:ID0:ID1");
        return;
    }
    for (unsigned i = 0; i < 5; i++) {
        unsigned long number;
        if (qemu_strtoul(fields[i], NULL, 16, &number) || number > UINT32_MAX) {
            error_setg(errp, "invalid intel-adjacent-nv number");
            return;
        }
        parsed[i] = number;
    }
    if (!parsed[0] || !parsed[1] || parsed[1] > UINT32_MAX - parsed[0] ||
        parsed[2] < 0x1000 || (parsed[2] & (parsed[2] - 1)) ||
        parsed[0] % parsed[2] || parsed[1] % parsed[2] ||
        parsed[3] > UINT16_MAX || parsed[4] > UINT16_MAX) {
        error_setg(errp, "invalid intel-adjacent-nv geometry");
        return;
    }
    s->intel_x16_nor_base = parsed[0];
    s->intel_x16_nor_size = parsed[1];
    s->intel_x16_nor_sector_size = parsed[2];
    s->intel_x16_nor_id0 = parsed[3];
    s->intel_x16_nor_id1 = parsed[4];
    s->intel_adjacent_nv = true;
    s->intel_x16_nor_enabled = true;
}
/* split-source-end: b7c482f49a81c4b3 */
/* split-source: 29da3a3770240d3a */


char *msm5xxx_poc_get_intel_adjacent_nv16(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    return s->intel_adjacent_x16 ? g_strdup_printf("%x:%x:%x:%x:%x",
        s->intel_x16_nor_base, s->intel_x16_nor_size,
        s->intel_x16_nor_sector_size, s->intel_x16_nor_id0,
        s->intel_x16_nor_id1) : g_strdup("");
}
/* split-source-end: 29da3a3770240d3a */
/* split-source: 6955df14648e13ba */


void msm5xxx_poc_set_intel_adjacent_nv16(Object *obj, const char *value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    bool was_enabled = s->intel_x16_nor_enabled;
    if (s->cpu) {
        error_setg(errp, "intel-adjacent-nv16 must be configured before realization");
        return;
    }
    msm5xxx_poc_set_intel_adjacent_nv(obj, value, errp);
    if (!was_enabled && s->intel_x16_nor_enabled && s->intel_adjacent_nv) {
        s->intel_adjacent_x16 = true;
    }
}
/* split-source-end: 6955df14648e13ba */
/* split-source: c36ee0e8e71940e6 */


char *msm5xxx_poc_get_sharp_primary_nv(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    return s->sharp_primary_nv ? g_strdup_printf("%x:%x:%x:%x:%x",
        s->intel_x16_nor_base, s->intel_x16_nor_size,
        s->intel_x16_nor_sector_size, s->intel_x16_nor_id0,
        s->intel_x16_nor_id1) : g_strdup("");
}
/* split-source-end: c36ee0e8e71940e6 */
/* split-source: 7714714585eb1f94 */


void msm5xxx_poc_set_sharp_primary_nv(Object *obj, const char *value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    bool was_enabled = s->intel_x16_nor_enabled;
    msm5xxx_poc_set_intel_adjacent_nv(obj, value, errp);
    if (!was_enabled && s->intel_x16_nor_enabled && s->intel_adjacent_nv) {
        s->intel_adjacent_nv = false;
        s->sharp_primary_nv = true;
    }
}
/* split-source-end: 7714714585eb1f94 */
/* split-source: d45578eee61a5aa1 */


bool msm5xxx_poc_get_amd_adjacent_nv(Object *obj, Error **errp)
{
    return MSM5XXX_POC_MACHINE(obj)->amd_adjacent_nv;
}
/* split-source-end: d45578eee61a5aa1 */
/* split-source: b4163985d72fed56 */


void msm5xxx_poc_set_amd_adjacent_nv(Object *obj, bool value, Error **errp)
{
    MSM5XXX_POC_MACHINE(obj)->amd_adjacent_nv = value;
}
/* split-source-end: b4163985d72fed56 */
/* split-source: 0a0b02e72f6fb861 */


void msm5xxx_poc_set_amd_x16_nor(Object *obj, const char *value,
                                         Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned base, size, sector_size, id0, id1, options;
    char trailing;

    if (sscanf(value, "%x:%x:%x:%x:%x:%x%c", &base, &size, &sector_size,
               &id0, &id1, &options, &trailing) != 6 || !base || !size ||
            size > UINT32_MAX - base || sector_size < 0x1000 ||
            sector_size & (sector_size - 1) || base % sector_size ||
            size % sector_size || id0 > UINT16_MAX || id1 > UINT16_MAX ||
            options > 2) {
        error_setg(errp,
                   "amd-x16-nor must be BASE:SIZE:SECTOR:ID0:ID1:OPTIONS");
        return;
    }
    s->intel_x16_nor_base = base;
    s->intel_x16_nor_size = size;
    s->intel_x16_nor_sector_size = sector_size;
    s->intel_x16_nor_id0 = id0;
    s->intel_x16_nor_id1 = id1;
    s->amd_x16_nor_options = options;
    s->amd_x16_nor_enabled = true;
}
/* split-source-end: 0a0b02e72f6fb861 */
/* split-source: 16c5fe5b26f843bf */


void msm5xxx_poc_set_mapped_primary_x16_nor(Object *obj,
                                                    const char *value,
                                                    Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned base, size, sector_size;
    char trailing;

    if (sscanf(value, "%x:%x:%x%c", &base, &size, &sector_size,
               &trailing) != 3 || !base || !size || size > UINT32_MAX - base ||
            sector_size < 0x1000 || sector_size & (sector_size - 1) ||
            base % sector_size || size % sector_size) {
        error_setg(errp,
                   "mapped-primary-x16-nor must be BASE:SIZE:SECTOR");
        return;
    }
    s->mapped_primary_x16_nor_base = base;
    s->mapped_primary_x16_nor_size = size;
    s->mapped_primary_x16_nor_sector_size = sector_size;
    s->mapped_primary_x16_nor_enabled = true;
}
/* split-source-end: 16c5fe5b26f843bf */
/* split-source: fc364f384c357367 */


char *msm5xxx_poc_get_raw_nand_main(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (!s->raw_nand_main_enabled) {
        return g_strdup("");
    }
    return g_strdup_printf("%x:%x:%x:%x:%x:%x:%x",
                           s->raw_nand_data_address,
                           s->raw_nand_address_address,
                           s->raw_nand_command_address,
                           s->raw_nand_data_size,
                           s->raw_nand_page_size,
                           s->raw_nand_pages_per_block,
                           s->raw_nand_bus_width);
}
/* split-source-end: fc364f384c357367 */
/* split-source: 85d50e394b6f1fb5 */


void msm5xxx_poc_set_raw_nand_main(Object *obj, const char *value,
                                           Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned data, address, command, data_size, page_size, pages_per_block;
    unsigned bus_width;
    char trailing;
    bool middle;

    if (sscanf(value, "%x:%x:%x:%x:%x:%x:%x%c",
               &data, &address, &command, &data_size, &page_size,
        &pages_per_block, &bus_width, &trailing) != 7) {
        error_setg(errp, "raw-nand-main requires seven hexadecimal fields");
        return;
    }
    middle = data == MSM5XXX_POC_RAW_NAND_MIDDLE_DATA_BASE &&
             address == MSM5XXX_POC_RAW_NAND_MIDDLE_ADDRESS_BASE &&
             command == MSM5XXX_POC_RAW_NAND_MIDDLE_COMMAND_BASE;
    if (
        s->raw_nand_main_enabled ||
        (!middle && (data != MSM5XXX_POC_RAW_NAND_DATA_BASE ||
          address != MSM5XXX_POC_RAW_NAND_ADDRESS_BASE ||
          command != MSM5XXX_POC_RAW_NAND_COMMAND_BASE) &&
         (data != MSM5XXX_POC_RAW_NAND_LOW_PORT_DATA_BASE ||
          address != MSM5XXX_POC_RAW_NAND_LOW_PORT_ADDRESS_BASE ||
          command != MSM5XXX_POC_RAW_NAND_LOW_PORT_COMMAND_BASE)) ||
        (middle ? (data_size != 16 * MiB && data_size != 32 * MiB) :
                  data_size != MSM5XXX_POC_RAW_NAND_DATA_SIZE) ||
        page_size != MSM5XXX_POC_RAW_NAND_PAGE_SIZE ||
        pages_per_block != MSM5XXX_POC_RAW_NAND_PAGES_PER_BLOCK ||
        bus_width != MSM5XXX_POC_RAW_NAND_BUS_WIDTH) {
        error_setg(
            errp,
            "raw-nand-main must be DATA:ADDRESS:COMMAND:DATA_SIZE:"
            "PAGE_SIZE:PAGES_PER_BLOCK:BUS_WIDTH for the closed x16 class"
        );
        return;
    }
    s->raw_nand_data_address = data;
    s->raw_nand_address_address = address;
    s->raw_nand_command_address = command;
    s->raw_nand_data_size = data_size;
    s->raw_nand_page_size = page_size;
    s->raw_nand_pages_per_block = pages_per_block;
    s->raw_nand_bus_width = bus_width;
    s->raw_nand_main_enabled = true;
}
/* split-source-end: 85d50e394b6f1fb5 */
/* split-source: 703dc67e581d9aa7 */


char *msm5xxx_poc_get_raw_nand_ready(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    return s->raw_nand_ready_address ? g_strdup_printf("%x:%x",
        s->raw_nand_ready_address, s->raw_nand_ready_mask) : g_strdup("");
}
/* split-source-end: 703dc67e581d9aa7 */
/* split-source: 11a97595ef20676a */


void msm5xxx_poc_set_raw_nand_ready(Object *obj, const char *value,
                                         Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned address, mask;
    char trailing;

    if (s->msm.name || s->raw_nand_ready_address ||
        sscanf(value, "%x:%x%c", &address, &mask, &trailing) != 2 ||
        !((address == 0x03000728 && (mask == 1 || mask == 0x800)) ||
          (address == 0x03000720 && (mask == 0x10 || mask == 2)))) {
        error_setg(errp, "raw-nand-ready requires a closed middle NAND GPIO ADDRESS:MASK");
        return;
    }
    s->raw_nand_ready_address = address;
    s->raw_nand_ready_mask = mask;
}
/* split-source-end: 11a97595ef20676a */
/* split-source: 52cae198ebae9e84 */


char *msm5xxx_poc_get_memory_profile(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    return s->memory_profile_enabled ?
        g_strdup_printf("%x:%x:%x", s->primary_nor_size, s->ram_base,
                        s->initial_sp) : g_strdup("");
}
/* split-source-end: 52cae198ebae9e84 */
/* split-source: c4b48d66bffec000 */


void msm5xxx_poc_set_memory_profile(Object *obj, const char *value,
                                            Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned flash_size, ram_base, initial_sp;
    char trailing;

    if (sscanf(value, "%x:%x:%x%c", &flash_size, &ram_base, &initial_sp,
               &trailing) != 3 || flash_size < 0x1000 ||
            flash_size > MSM5XXX_POC_NOR_MAX_SIZE || flash_size > ram_base ||
            ((ram_base < MSM5XXX_POC_RAM_BASE || ram_base >= 0x02000000) &&
             ram_base != MSM5XXX_POC_HIGH_RAM_BASE) ||
            ram_base & 0xfff || initial_sp < ram_base || initial_sp & 3) {
        error_setg(errp,
                   "memory-profile must be FLASH_SIZE:RAM_BASE:INITIAL_SP");
        return;
    }
    s->primary_nor_size = flash_size;
    s->ram_base = ram_base;
    s->initial_sp = initial_sp;
    s->memory_profile_enabled = true;
}
/* split-source-end: c4b48d66bffec000 */
/* split-source: 4e711d43724d094e */


char *msm5xxx_poc_get_ram_reserved(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    return s->ram_reserved_size ?
        g_strdup_printf("%x:%x", s->ram_reserved_base, s->ram_reserved_size) :
        g_strdup("");
}
/* split-source-end: 4e711d43724d094e */
/* split-source: f690c0e2377c7525 */


void msm5xxx_poc_set_ram_reserved(Object *obj, const char *value,
                                         Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    g_auto(GStrv) fields = g_strsplit(value, ":", -1);
    uint64_t values[2];
    unsigned i;

    if (g_strv_length(fields) != G_N_ELEMENTS(values)) {
        error_setg(errp, "ram-reserved must be BASE:SIZE in hexadecimal");
        return;
    }
    for (i = 0; i < G_N_ELEMENTS(values); i++) {
        const char *end;

        if (!g_ascii_isxdigit(fields[i][0]) ||
            qemu_strtou64(fields[i], &end, 16, &values[i]) || *end ||
            !values[i] || values[i] > UINT32_MAX || (values[i] & 0xfff)) {
            error_setg(errp, "ram-reserved requires nonzero 4KiB-aligned 32-bit BASE:SIZE");
            return;
        }
    }
    s->ram_reserved_base = values[0];
    s->ram_reserved_size = values[1];
}
/* split-source-end: f690c0e2377c7525 */
/* split-source: b1f589ccaf8e6068 */




static bool msm5xxx_poc_dinor_parse(const char *value, uint32_t out[5],
                                    unsigned *out_count)
{
    g_auto(GStrv) fields = value ? g_strsplit(value, ":", -1) : NULL;
    unsigned count, i;

    if (!fields) {
        return false;
    }
    count = g_strv_length(fields);
    if (count < 3 || count > 5) {
        return false;
    }
    for (i = 0; i < count; i++) {
        const char *end;
        uint64_t parsed;

        if (!g_ascii_isxdigit(fields[i][0]) ||
            qemu_strtou64(fields[i], &end, 16, &parsed) ||
            *end || parsed > UINT32_MAX) {
            return false;
        }
        out[i] = parsed;
    }
    *out_count = count;
    return true;
}
/* split-source-end: b1f589ccaf8e6068 */
/* split-source: a93a23096d6a7954 */




char *msm5xxx_poc_get_dinor_part(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    (void)errp;
    return s->dinor_part_enabled ?
        g_strdup_printf("%x:%x:%x:%x:%x", s->protected_nor_bank_base,
                        s->protected_nor_length, s->msm5xxx_protected_nor_sector,
                        s->protected_nor_bank_id, s->protected_nor_ticks) :
        g_strdup("");
}
/* split-source-end: a93a23096d6a7954 */
/* split-source: 41b504f632a58012 */




void msm5xxx_poc_set_dinor_part(Object *obj, const char *value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint32_t v[5] = {0};
    unsigned count = 0;
    uint32_t sectors;

    if (s->protected_nor_realized || s->protected_nor_enabled ||
        s->protected_nor_bank_base || !msm5xxx_poc_dinor_parse(value, v, &count) ||
        v[0] < 0x01000000 || !v[1] || !v[2] ||
        (v[2] & 255) || (v[2] & (v[2] - 1)) ||
        (v[0] & (v[2] - 1)) || (v[1] & 255) || v[1] % v[2] ||
        (uint64_t)v[0] + v[1] > UINT32_MAX) {
        error_setg(errp,
            "dinor-part requires BANK_BASE:BANK_SIZE:SECTOR_SIZE[:ID[:ERASE_NS]] before realization");
        return;
    }
    sectors = v[1] / v[2];
    if (!sectors || sectors > MSM5XXX_PROTECTED_NOR_MAX_SECTORS ||
        (count >= 5 && !v[4])) {
        error_setg(errp,
            "dinor-part sector count must be 1..%u with nonzero ERASE_NS",
            MSM5XXX_PROTECTED_NOR_MAX_SECTORS);
        return;
    }
    s->protected_nor_bank_base = v[0];
    s->protected_nor_bank_id = count >= 4 ? v[3] : 0;
    s->protected_nor_base = v[0];
    s->protected_nor_length = v[1];
    s->msm5xxx_protected_nor_sector = v[2];
    s->protected_nor_ticks = count >= 5 ? v[4] : 0xf4240;
    s->protected_nor_enabled = true;
    s->dinor_part_enabled = true;
}
/* split-source-end: 41b504f632a58012 */
