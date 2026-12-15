#include "msm5xxx-poc-internal.h"

static bool msm5xxx_24lcxx_flush(MSM5xxx24LCxxState *s);
static int msm5xxx_24lcxx_event(I2CSlave *i2c, enum i2c_event event);
static int msm5xxx_24lcxx_send(I2CSlave *i2c, uint8_t value);
static uint8_t msm5xxx_24lcxx_recv(I2CSlave *i2c);
static void msm5xxx_24lcxx_reset(DeviceState *dev);
static void msm5xxx_24lcxx_realize(DeviceState *dev, Error **errp);
static void msm5xxx_24lcxx_unrealize(DeviceState *dev);
static void msm5xxx_24lcxx_class_init(ObjectClass *oc, const void *data);
static uint64_t msm5xxx_poc_board_revision_read(void *opaque, hwaddr offset,
                                                unsigned size);
static void msm5xxx_poc_board_revision_write(void *opaque, hwaddr offset,
                                              uint64_t value, unsigned size);
static uint64_t msm5xxx_poc_board_status_input_read(void *opaque,
                                                     hwaddr offset,
                                                     unsigned size);
static uint64_t msm5xxx_poc_board_status_peer_read(void *opaque, hwaddr offset,
                                                 unsigned size);
static void msm5xxx_poc_board_status_peer_write(void *opaque, hwaddr offset,
                                               uint64_t value, unsigned size);
static bool msm5xxx_poc_ma3_gpio_irq_ram(MSM5xxxPOCMachineState *s,
                                         uint32_t address, unsigned size,
                                         unsigned alignment);
static uint16_t msm5xxx_poc_ma3_gpio_irq_guest16(uint32_t address);
static bool msm5xxx_poc_ma3_gpio_irq_route_values_valid(const uint32_t *r);
static bool msm5xxx_poc_ma3_gpio_irq_latch(bool chip_level, bool qualified,
                                            bool *callback_seen,
                                            uint16_t *gpio_pending,
                                            uint16_t *parent_pending,
                                            uint16_t *rex_pending,
                                            uint16_t gpio_enable, uint16_t bit);
static bool msm5xxx_poc_ma3_gpio_irq_w1c(uint16_t *pending, uint16_t mask);
static unsigned msm5xxx_poc_ma3_gpio_irq_gate(MSM5xxxPOCMachineState *s);
static uint64_t msm5xxx_poc_board_status_halfword_read(void *opaque,
                                                       hwaddr offset,
                                                       unsigned size);
static void msm5xxx_poc_board_status_halfword_write(void *opaque, hwaddr offset,
                                                     uint64_t value,
                                                     unsigned size);
static uint64_t msm5xxx_poc_gpio_lcd_read(void *opaque, hwaddr offset,
                                        unsigned size);
static void msm5xxx_poc_gpio_lcd_write(void *opaque, hwaddr offset,
                                      uint64_t value, unsigned size);
static uint64_t msm5xxx_poc_gpio728_raster_read(void *opaque, hwaddr offset,
                                                unsigned size);
static void msm5xxx_poc_gpio728_raster_write(void *opaque, hwaddr offset,
                                             uint64_t value, unsigned size);
static void msm5xxx_poc_gpio_pmic_serial_edge(MSM5xxxPOCMachineState *s,
                                               uint32_t previous,
                                               uint32_t current,
                                               uint32_t previous_direction,
                                               uint32_t direction);
static void msm5xxx_poc_legacy_rf_gpio_write(MSM5xxxPOCMachineState *s,
                                            uint16_t old, uint16_t value);
/* split-source: 8d3abd672833ca1d */


static bool msm5xxx_24lcxx_flush(MSM5xxx24LCxxState *s)
{
    int ret;

    if (s->dirty_start >= s->dirty_end) {
        return true;
    }
    ret = blk_pwrite(s->blk, s->dirty_start, s->dirty_end - s->dirty_start,
                     s->data + s->dirty_start, 0);
    if (ret < 0) {
        error_report("24LCxx state update failed: %s", strerror(-ret));
        return false;
    }
    s->dirty_start = s->capacity;
    s->dirty_end = 0;
    return true;
}
/* split-source-end: 8d3abd672833ca1d */
/* split-source: 7e1de5575e820f2a */


static int msm5xxx_24lcxx_event(I2CSlave *i2c, enum i2c_event event)
{
    MSM5xxx24LCxxState *s = MSM5XXX_24LCXX(i2c);

    if (event == I2C_START_SEND) {
        if (!msm5xxx_24lcxx_flush(s)) {
            return 1;
        }
        s->address = 0;
        s->address_bytes = 0;
    } else if (event == I2C_FINISH) {
        msm5xxx_24lcxx_flush(s);
    }
    return 0;
}
/* split-source-end: 7e1de5575e820f2a */
/* split-source: 1b95da25b654bb4e */


static int msm5xxx_24lcxx_send(I2CSlave *i2c, uint8_t value)
{
    MSM5xxx24LCxxState *s = MSM5XXX_24LCXX(i2c);

    if (s->address_bytes < 2) {
        s->address = (s->address << 8) | value;
        s->address_bytes++;
        if (s->address_bytes == 2) {
            s->write_page_base =
                s->address & ~(MSM5XXX_POC_24LC256_PAGE_SIZE - 1);
        }
        return 0;
    }
    s->address %= s->capacity;
    s->data[s->address] = value;
    s->dirty_start = MIN(s->dirty_start, s->address);
    s->dirty_end = MAX(s->dirty_end, (uint32_t)s->address + 1);
    s->address = s->write_page_base |
        ((s->address + 1) & (MSM5XXX_POC_24LC256_PAGE_SIZE - 1));
    return 0;
}
/* split-source-end: 1b95da25b654bb4e */
/* split-source: 7d5df0ccaa88add7 */


static uint8_t msm5xxx_24lcxx_recv(I2CSlave *i2c)
{
    MSM5xxx24LCxxState *s = MSM5XXX_24LCXX(i2c);
    uint8_t value;

    s->address %= s->capacity;
    value = s->data[s->address];
    s->address = (s->address + 1) % s->capacity;
    return value;
}
/* split-source-end: 7d5df0ccaa88add7 */
/* split-source: cc5c10d82d46fd53 */


static void msm5xxx_24lcxx_reset(DeviceState *dev)
{
    MSM5xxx24LCxxState *s = MSM5XXX_24LCXX(dev);

    msm5xxx_24lcxx_flush(s);
    s->address = 0;
    s->write_page_base = 0;
    s->address_bytes = 0;
}
/* split-source-end: cc5c10d82d46fd53 */
/* split-source: cdb2aa67e4d04523 */


static void msm5xxx_24lcxx_realize(DeviceState *dev, Error **errp)
{
    MSM5xxx24LCxxState *s = MSM5XXX_24LCXX(dev);
    int64_t length;
    int ret;

    if (!s->blk || !s->capacity) {
        error_setg(errp, "24LCxx requires a raw state drive and capacity");
        return;
    }
    ret = blk_set_perm(s->blk,
                       BLK_PERM_CONSISTENT_READ | BLK_PERM_WRITE,
                       BLK_PERM_ALL, errp);
    if (ret < 0) {
        return;
    }
    length = blk_getlength(s->blk);
    if (length != s->capacity) {
        error_setg(errp, "24LCxx state is 0x%" PRIx64
                   " bytes, expected 0x%x", length, s->capacity);
        return;
    }
    s->data = g_malloc(s->capacity);
    ret = blk_pread(s->blk, 0, s->capacity, s->data, 0);
    if (ret < 0) {
        error_setg_errno(errp, -ret, "24LCxx state read failed");
        g_clear_pointer(&s->data, g_free);
        return;
    }
    s->dirty_start = s->capacity;
}
/* split-source-end: cdb2aa67e4d04523 */
/* split-source: ae07688db57b9704 */


static void msm5xxx_24lcxx_unrealize(DeviceState *dev)
{
    MSM5xxx24LCxxState *s = MSM5XXX_24LCXX(dev);

    msm5xxx_24lcxx_flush(s);
    g_clear_pointer(&s->data, g_free);
}
/* split-source-end: ae07688db57b9704 */
/* split-source: 0ebcc3d11981cb8d */


static const Property msm5xxx_24lcxx_properties[] = {
    DEFINE_PROP_DRIVE("drive", MSM5xxx24LCxxState, blk),
};
/* split-source-end: 0ebcc3d11981cb8d */
/* split-source: 89ee193a6035ca19 */


static void msm5xxx_24lcxx_class_init(ObjectClass *oc, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(oc);
    I2CSlaveClass *isc = I2C_SLAVE_CLASS(oc);

    dc->realize = msm5xxx_24lcxx_realize;
    dc->unrealize = msm5xxx_24lcxx_unrealize;
    device_class_set_legacy_reset(dc, msm5xxx_24lcxx_reset);
    device_class_set_props(dc, msm5xxx_24lcxx_properties);
    isc->event = msm5xxx_24lcxx_event;
    isc->send = msm5xxx_24lcxx_send;
    isc->recv = msm5xxx_24lcxx_recv;
}
/* split-source-end: 89ee193a6035ca19 */
/* split-source: 64ff0b1a7b42cb7e */


const TypeInfo msm5xxx_24lcxx_typeinfo = {
    .name = TYPE_MSM5XXX_24LCXX,
    .parent = TYPE_I2C_SLAVE,
    .instance_size = sizeof(MSM5xxx24LCxxState),
    .class_init = msm5xxx_24lcxx_class_init,
};
/* split-source-end: 64ff0b1a7b42cb7e */
/* split-source: ef409cb1ec4da6e4 */


/* Independent physical input: never occupies the held-key slot. */
void msm5xxx_poc_board_status_stream_write(MSM5xxxPOCMachineState *s,
                                                bool peer)
{
    uint8_t *record = s->matrix_input_ack;

    assert(!s->matrix_input_ack_length);
    memset(record, 0, MSM5XXX_POC_LCD_STREAM_RECORD_SIZE);
    record[0] = MSM5XXX_POC_BOARD_STATUS_TELEMETRY;
    record[1] = peer ? s->board_status_peer_level : s->board_status_input_level;
    record[2] = peer ? s->board_status_peer_mask : s->board_status_input_mask;
    record[3] = peer;
    msm5xxx_poc_backing_write(record, 4, peer ? s->board_status_peer_address :
                            s->board_status_input_address, 4);
    msm5xxx_poc_backing_write(record, 8, peer ? s->board_status_peer_events :
                            s->board_status_input_events, 4);
    msm5xxx_poc_backing_write(record, 12, peer ? s->board_status_peer_rejections :
                            s->board_status_input_rejections, 4);
    s->matrix_input_ack_length = MSM5XXX_POC_LCD_STREAM_RECORD_SIZE;
    s->matrix_input_ack_offset = 0;
    msm5xxx_poc_input_stream_flush(NULL, G_IO_OUT, s);
}
/* split-source-end: ef409cb1ec4da6e4 */
/* split-source: 59abb718e9619b41 */


static uint64_t msm5xxx_poc_board_revision_read(void *opaque, hwaddr offset,
                                                unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint64_t mask = size == 4 ? UINT32_MAX : (1u << (size * 8)) - 1u;

    return ((uint64_t)s->board_revision_value >> (offset * 8)) & mask;
}
/* split-source-end: 59abb718e9619b41 */
/* split-source: d66f4aa5cd488095 */


static void msm5xxx_poc_board_revision_write(void *opaque, hwaddr offset,
                                              uint64_t value, unsigned size)
{
    /* Fixed device identity: match the existing per-read refresh contract. */
}
/* split-source-end: d66f4aa5cd488095 */
/* split-source: 25e9bc155f92065a */


const MemoryRegionOps msm5xxx_poc_board_revision_ops = {
    .read = msm5xxx_poc_board_revision_read,
    .write = msm5xxx_poc_board_revision_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
    .impl.min_access_size = 1,
    .impl.max_access_size = 4,
};
/* split-source-end: 25e9bc155f92065a */
/* split-source: 7b2cee51b936aaac */


static uint64_t msm5xxx_poc_board_status_input_read(void *opaque,
                                                     hwaddr offset,
                                                     unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint64_t value;
    uint32_t address = s->board_status_input_address;
    bool matrix_wire_port = false;

    if (offset || size != 1) {
        return 0;
    }
    value = s->board_status_input_backing;
    if (s->matrix_input_wires) {
        for (unsigned i = 0; i < 3; i++) {
            uint32_t port = s->matrix_input_wire_port[i];
            if (s->matrix_input_wire_mask[i] &&
                address >= port && address < port + 2) {
                matrix_wire_port = true;
                break;
            }
        }
        if (matrix_wire_port) {
            value = msm5xxx_poc_backing_read(
                memory_region_get_ram_ptr(&s->msm),
                address - MSM5XXX_POC_MSM_BASE, size);
        }
    }
    if (s->eeprom_gpio_enabled &&
        address >= s->eeprom_gpio_base &&
        address - s->eeprom_gpio_base <
            MSM5XXX_POC_EEPROM_GPIO_SIZE) {
        /* The lid owns one bit, not the shared GPIO byte. In particular,
         * a clock output in that byte must still reach the I2C bridge. */
        value = msm5xxx_poc_eeprom_gpio_read(s,
            address - s->eeprom_gpio_base, size);
    }
    value = (value & ~(uint64_t)s->board_status_input_mask) |
            (s->board_status_input_backing & s->board_status_input_mask);
    /* An independent R/B input may share this GPIO byte with a board input.
     * Preserve each owner's bit; GPIO stores do not change NAND readiness. */
    if (s->raw_nand_main_enabled &&
        s->raw_nand_ready_address == s->board_status_input_address) {
        value = (value & ~(uint64_t)s->raw_nand_ready_mask) |
                ((s->raw_nand_status & 0x40) ? s->raw_nand_ready_mask : 0);
    }
    return value;
}
/* split-source-end: 7b2cee51b936aaac */
/* split-source: 2980cbac49ff6fd0 */


void msm5xxx_poc_board_status_input_write(void *opaque, hwaddr offset,
                                                  uint64_t value,
                                                  unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (!offset && size == 1) {
        bool matrix_wire_port = false;
        uint32_t address = s->board_status_input_address;

        s->board_status_input_backing =
            (value & ~s->board_status_input_mask) |
            (s->board_status_input_backing & s->board_status_input_mask);
        if (s->matrix_input_wires) {
            for (unsigned i = 0; i < 3; i++) {
                uint32_t port = s->matrix_input_wire_port[i];
                if (s->matrix_input_wire_mask[i] &&
                    address >= port && address < port + 2) {
                    matrix_wire_port = true;
                    break;
                }
            }
        }
        if (s->eeprom_gpio_enabled &&
            address >= s->eeprom_gpio_base &&
            address - s->eeprom_gpio_base <
                MSM5XXX_POC_EEPROM_GPIO_SIZE) {
            msm5xxx_poc_eeprom_gpio_write(s,
                address - s->eeprom_gpio_base,
                value, size);
        } else if (matrix_wire_port) {
            msm5xxx_poc_backing_write(memory_region_get_ram_ptr(&s->msm),
                address - MSM5XXX_POC_MSM_BASE,
                s->board_status_input_backing, size);
        }
    }
}
/* split-source-end: 2980cbac49ff6fd0 */
/* split-source: ba146c3f0270c0bf */


const MemoryRegionOps msm5xxx_poc_board_status_input_ops = {
    .read = msm5xxx_poc_board_status_input_read,
    .write = msm5xxx_poc_board_status_input_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 1,
};
/* split-source-end: ba146c3f0270c0bf */
/* split-source: 69cf7e62d851a894 */


bool msm5xxx_poc_board_status_peer_eeprom_shared(MSM5xxxPOCMachineState *s)
{
    uint32_t address = s->board_status_peer_address;

    return s->eeprom_gpio_enabled && address >= s->eeprom_gpio_base &&
        address - s->eeprom_gpio_base < MSM5XXX_POC_EEPROM_GPIO_SIZE &&
        !((address == s->eeprom_gpio_base + s->eeprom_data_offset &&
           (s->board_status_peer_mask & s->eeprom_data_mask)) ||
          (address == s->eeprom_gpio_base + s->eeprom_direction_offset &&
           (s->board_status_peer_mask & s->eeprom_data_mask)) ||
          (address == s->eeprom_gpio_base + s->eeprom_clock_offset &&
           (s->board_status_peer_mask & s->eeprom_clock_mask)));
}
/* split-source-end: 69cf7e62d851a894 */
/* split-source: 33269ed8369af02c */


/* Keep the effective GPIO backing owner and independent external pin levels. */
static uint64_t msm5xxx_poc_board_status_peer_read(void *opaque, hwaddr offset,
                                                 unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t *msm = memory_region_get_ram_ptr(&s->msm);
    uint8_t value;

    if (offset || size != 1) {
        return 0;
    }
    value = msm5xxx_poc_board_status_peer_eeprom_shared(s) ?
        msm5xxx_poc_eeprom_gpio_read(s,
            s->board_status_peer_address - s->eeprom_gpio_base, size) :
        msm[s->board_status_peer_address - MSM5XXX_POC_MSM_BASE];
    return (value & ~s->board_status_peer_mask) |
           (s->board_status_peer_level & s->board_status_peer_mask);
}
/* split-source-end: 33269ed8369af02c */
/* split-source: 33b47f488b9dd277 */


static void msm5xxx_poc_board_status_peer_write(void *opaque, hwaddr offset,
                                               uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t *msm = memory_region_get_ram_ptr(&s->msm);

    if (!offset && size == 1) {
        if (msm5xxx_poc_board_status_peer_eeprom_shared(s)) {
            msm5xxx_poc_eeprom_gpio_write(s,
                s->board_status_peer_address - s->eeprom_gpio_base, value, size);
        } else {
            msm[s->board_status_peer_address - MSM5XXX_POC_MSM_BASE] = value;
        }
    }
}
/* split-source-end: 33b47f488b9dd277 */
/* split-source: f2f084ee59c7b8ca */


const MemoryRegionOps msm5xxx_poc_board_status_peer_ops = {
    .read = msm5xxx_poc_board_status_peer_read,
    .write = msm5xxx_poc_board_status_peer_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 1,
};
/* split-source-end: f2f084ee59c7b8ca */
/* split-source: da796a2dcfaf5ef9 */


static bool msm5xxx_poc_ma3_gpio_irq_ram(MSM5xxxPOCMachineState *s,
                                         uint32_t address, unsigned size,
                                         unsigned alignment)
{
    uint64_t end = (uint64_t)s->ram_base + MACHINE(s)->ram_size;

    return !(address % alignment) && address >= s->ram_base &&
           (uint64_t)address + size <= end;
}
/* split-source-end: da796a2dcfaf5ef9 */
/* split-source: 1e4abc8d3f989ed3 */


static uint16_t msm5xxx_poc_ma3_gpio_irq_guest16(uint32_t address)
{
    uint8_t bytes[2] = {0};

    cpu_physical_memory_read(address, bytes, sizeof(bytes));
    return bytes[0] | (uint16_t)bytes[1] << 8;
}
/* split-source-end: 1e4abc8d3f989ed3 */
/* split-source: 3f4f92d354e3e2c0 */


static bool msm5xxx_poc_ma3_gpio_irq_route_values_valid(const uint32_t *r)
{
    return r && r[MA3G_PIN] < 48 && r[MA3G_PARENT_INDEX] < 44 &&
           !(r[MA3G_TABLE] & 3) && !(r[MA3G_CALLBACKS] & 3) &&
           !(r[MA3G_PARENT_TABLE] & 3) &&
           (r[MA3G_GPIO_DISPATCH] & 1) && !(r[MA3G_PARENT_DISPATCH] & 1) &&
           (r[MA3G_CALLBACK] & 1) && r[MA3G_PARENT_MASK] == 0x2000 &&
           r[MA3G_STATUS] == 0x03000c84 && r[MA3G_ENABLE] == 0x03000c98;
}
/* split-source-end: 3f4f92d354e3e2c0 */
/* split-source: dcc7b9b4dd8ae671 */


bool msm5xxx_poc_ma3_gpio_irq_rex_profile_valid(
    bool c80, bool copied, uint32_t status, uint32_t enable, uint16_t mask,
    uint32_t vector, uint32_t wrapper, uint32_t handler_slot,
    uint32_t handler, uint32_t handler_size, uint32_t callback_slot,
    uint32_t callback, uint8_t banks)
{
    return c80 && !copied && status == 0x03000c80 &&
           enable == status + 0x14 && mask == 0x0200 &&
           vector == 0x01000000 && wrapper && !(wrapper & 3) &&
           handler_slot && !(handler_slot & 3) && handler && !(handler & 1) &&
           handler_size && callback_slot && !(callback_slot & 3) &&
           callback && !(callback & 1) && (banks == 2 || banks == 3);
}
/* split-source-end: dcc7b9b4dd8ae671 */
/* split-source: 0764b9d2191d8a3a */


static bool msm5xxx_poc_ma3_gpio_irq_latch(bool chip_level, bool qualified,
                                            bool *callback_seen,
                                            uint16_t *gpio_pending,
                                            uint16_t *parent_pending,
                                            uint16_t *rex_pending,
                                            uint16_t gpio_enable, uint16_t bit)
{
    if (!chip_level) {
        *callback_seen = false;
        return false;
    }
    if (*callback_seen || !qualified || !(gpio_enable & bit)) {
        return false;
    }
    *callback_seen = true;
    *gpio_pending = msm5xxx_gpio_irq_edge(*gpio_pending, bit,
                                            false, true, gpio_enable, bit);
    *parent_pending |= 0x2000;
    *rex_pending |= 0x2000;
    return true;
}
/* split-source-end: 0764b9d2191d8a3a */
/* split-source: 5b585e99905505cd */


static bool msm5xxx_poc_ma3_gpio_irq_w1c(uint16_t *pending, uint16_t mask)
{
    bool acknowledged = (*pending & mask) != 0;

    *pending = msm5xxx_gpio_irq_ack(*pending, mask);
    return acknowledged;
}
/* split-source-end: 5b585e99905505cd */
/* split-source: f3c3250c7416332c */


/* Validate the code-linked GPIO route against the live guest tables. */
static unsigned msm5xxx_poc_ma3_gpio_irq_gate(MSM5xxxPOCMachineState *s)
{
    const uint32_t *r = s->ma3_gpio_irq_route;
    uint32_t descriptor = r[MA3G_PARENT_TABLE] +
                          r[MA3G_PARENT_INDEX] * 28;
    unsigned bank = r[MA3G_PIN] / 16;
    uint32_t row = r[MA3G_TABLE] + bank * 24;
    uint16_t bit = 1U << (r[MA3G_PIN] % 16);
    uint32_t enable_cache, mask_cache;
    uint16_t cache_enable, cache_polarity, cache_trigger;
    uint16_t hw_enable, hw_polarity, hw_trigger;
    uint32_t callback;
    uint32_t pc = 0;
    bool in_callback = false;

    if (!s->ma3_gpio_irq_configured || !s->audio_ma3 ||
        !s->audio_sites_enabled ||
        !s->rex_irq_enabled ||
        !s->rex_irq_route_active || s->rex_irq_read_consume ||
        !msm5xxx_poc_ma3_gpio_irq_rex_profile_valid(
            s->rex_irq_c80, s->rex_irq_copied,
            s->rex_irq_status_address, s->rex_irq_enable_address,
            s->rex_irq_mask, s->rex_irq_vector_target,
            s->rex_irq_wrapper_address, s->rex_irq_handler_slot,
            s->rex_irq_handler_address, s->rex_irq_handler_size,
            s->rex_irq_callback_slot, s->rex_irq_callback_address,
            s->rex_irq_bank_count) ||
        !msm5xxx_poc_ma3_gpio_irq_route_values_valid(r) ||
        s->rex_irq_handler_slot == 0) {
        return 1;
    }
    if (!msm5xxx_poc_ma3_gpio_irq_ram(s, r[MA3G_TABLE], 72, 4) ||
        !msm5xxx_poc_ma3_gpio_irq_ram(s, r[MA3G_CALLBACKS], 48 * 4, 4) ||
        !msm5xxx_poc_ma3_gpio_irq_ram(s, r[MA3G_PARENT_TABLE], (r[MA3G_PARENT_INDEX] + 1) * 28, 4)) {
        return 2;
    }
    {
        uint32_t parent_row[7];
        cpu_physical_memory_read(descriptor, parent_row, sizeof(parent_row));
        for (unsigned i = 0; i < 7; i++) {
            parent_row[i] = le32_to_cpu(parent_row[i]);
        }
        if (parent_row[0] != 0x03000c84 || parent_row[1] != 0x03000c98 ||
            parent_row[2] != 0x2000 || !msm5xxx_poc_ma3_gpio_irq_ram(s, parent_row[3], 2, 2) ||
            !msm5xxx_poc_ma3_gpio_irq_ram(s, parent_row[4], 2, 2) ||
            parent_row[5] != r[MA3G_GPIO_DISPATCH] ||
            parent_row[6] != 0) {
            return 3;
        }
        enable_cache = parent_row[3];
        mask_cache = parent_row[4];
    }
    const uint32_t ports[4] = {0x03000c88 + bank * 4,
        0x03000ca4 + bank * 4, 0x03000cb0 + bank * 4, 0x0300074c + bank * 4};
    for (unsigned i = 0; i < 4; i++) {
        if (msm5xxx_poc_guest_u32(row + 4 * i) != ports[i]) {
            return 4;
        }
    }
    if (msm5xxx_poc_guest_u32(s->rex_irq_handler_slot) !=
            (r[MA3G_PARENT_DISPATCH] | 1)) {
        return 5;
    }
    callback = msm5xxx_poc_guest_u32(r[MA3G_CALLBACKS] + r[MA3G_PIN] * 4);
    if (qemu_in_vcpu_thread() && current_cpu == CPU(s->cpu)) {
        CPUClass *cc = CPU_GET_CLASS(current_cpu);
        pc = cc->get_pc(current_cpu) & ~1U;
    }
    in_callback = pc >= (r[MA3G_CALLBACK] & ~1U) &&
                  pc < (r[MA3G_CALLBACK] & ~1U) + 0x22;
    if (callback != (r[MA3G_CALLBACK] | 1) &&
        !(callback == 0 && in_callback)) {
        return 6;
    }
    cache_enable = msm5xxx_poc_ma3_gpio_irq_guest16(row + 16);
    cache_polarity = msm5xxx_poc_ma3_gpio_irq_guest16(row + 18);
    cache_trigger = msm5xxx_poc_ma3_gpio_irq_guest16(row + 20);
    hw_enable = msm5xxx_poc_backing_read(s->rex_irq_backing, 0x24 + bank * 4, 2);
    hw_polarity = msm5xxx_poc_backing_read(s->rex_irq_backing, 0x30 + bank * 4, 2);
    hw_trigger = msm5xxx_poc_backing_read(memory_region_get_ram_ptr(&s->msm),
                                          0x74c + bank * 4, 2);
    if (!(cache_enable & bit) || !(hw_enable & bit) ||
        ((cache_enable ^ hw_enable) & bit) ||
        (cache_polarity & bit) || (hw_polarity & bit) ||
        ((cache_trigger ^ hw_trigger) & bit)) {
        return 7;
    }
    if (!(msm5xxx_poc_ma3_gpio_irq_guest16(enable_cache) & 0x2000) ||
        !(msm5xxx_poc_ma3_gpio_irq_guest16(mask_cache) & 0x2000) ||
        !(msm5xxx_poc_backing_read(s->rex_irq_backing, 0x18, 2) & 0x2000)) {
        return 8;
    }
    return 0;
}
/* split-source-end: f3c3250c7416332c */
/* split-source: 47565898b641a862 */


void msm5xxx_poc_ma3_gpio_irq_update(MSM5xxxPOCMachineState *s)
{
    unsigned status;
    unsigned bank = s->ma3_gpio_irq_route[MA3G_PIN] / 16;
    uint16_t bit = 1U << (s->ma3_gpio_irq_route[MA3G_PIN] % 16);
    bool parent;
    bool chip_level;

    if (!s->ma3_gpio_irq_configured) {
        return;
    }
    status = msm5xxx_poc_ma3_gpio_irq_gate(s);
    s->ma3_gpio_irq_qualified = status == 0;
    if (status != s->ma3_gpio_irq_gate_status) {
        qemu_log_mask(LOG_GUEST_ERROR, "MA3 GPIO IRQ gate=%u\n", status);
        s->ma3_gpio_irq_gate_status = status;
    }
    chip_level = msm5xxx_ma3_irq_line_level(&s->ma3_audio);
    msm5xxx_poc_ma3_gpio_irq_latch(
        chip_level, s->ma3_gpio_irq_qualified,
        &s->ma3_gpio_irq_callback_seen, &s->ma3_gpio_pending[bank],
        &s->ma3_parent_pending, &s->rex_irq_pending[1],
        msm5xxx_poc_backing_read(s->rex_irq_backing, 0x24 + bank * 4, 2), bit);
    parent = s->ma3_gpio_irq_qualified && s->rex_irq_route_active &&
             (s->ma3_parent_pending & 0x2000) &&
             (msm5xxx_poc_backing_read(s->rex_irq_backing, 0x18, 2) & 0x2000);
    if (parent && !s->ma3_gpio_irq_level) {
        s->ma3_gpio_irq_assertions++;
        if (s->ma3_gpio_irq_assertions <= 16) {
            qemu_log_mask(LOG_GUEST_ERROR,
                          "MA3 GPIO IRQ parent assert=%u pin=%u mask=0x2000 ns=%" PRId64 "\n",
                          s->ma3_gpio_irq_assertions,
                          s->ma3_gpio_irq_route[MA3G_PIN],
                          qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL));
        }
    }
    s->ma3_gpio_irq_level = parent;
    msm5xxx_poc_rex_irq_update(s);
}
/* split-source-end: 47565898b641a862 */
/* split-source: a3fc98ee0d180b36 */


uint64_t msm5xxx_poc_ma3_gpio_irq_read(MSM5xxxPOCMachineState *s,
                                               hwaddr offset, unsigned size)
{
    uint64_t result = msm5xxx_poc_backing_read(s->rex_irq_backing, offset, size);

    msm5xxx_poc_ma3_gpio_irq_update(s);
    for (unsigned i = 0; i < size; i++) {
        hwaddr byte = offset + i;
        unsigned bank;
        uint16_t pending;
        hwaddr base;
        unsigned shift;

        if (byte < 2 || (byte >= 4 && byte < 6)) {
            bank = byte / 4;
            pending = s->rex_irq_pending[bank];
            base = bank * 4;
            shift = (byte - base) * 8;
        } else if (s->rex_irq_bank_count == 3 && byte >= 0x30 && byte < 0x32) {
            pending = s->rex_irq_pending[2];
            shift = (byte - 0x30) * 8;
        } else {
            for (bank = 0; bank < 3; bank++) {
                base = 8 + bank * 4;
                if (byte >= base && byte < base + 2) {
                    break;
                }
            }
            if (bank == 3) {
                continue;
            }
            pending = s->ma3_gpio_pending[bank];
            shift = (byte - base) * 8;
        }
        result = (result & ~(UINT64_C(255) << (i * 8))) |
                 (uint64_t)((pending >> shift) & 255) << (i * 8);
    }
    return result;
}
/* split-source-end: a3fc98ee0d180b36 */
/* split-source: 6136d835c335580b */


void msm5xxx_poc_ma3_gpio_irq_write(MSM5xxxPOCMachineState *s,
                                            hwaddr offset, uint64_t value,
                                            unsigned size)
{
    uint32_t gpio_acks = s->ma3_gpio_acks;
    uint32_t parent_acks = s->ma3_parent_acks;

    for (unsigned i = 0; i < size; i++) {
        hwaddr byte = offset + i;
        unsigned incoming = (value >> (i * 8)) & 255;
        unsigned bank;
        hwaddr base;
        unsigned shift;

        if (byte < 2 || (byte >= 4 && byte < 6)) {
            bank = byte / 4;
            base = bank * 4;
            shift = (byte - base) * 8;
            uint16_t ack = incoming << shift;
            if (msm5xxx_poc_ma3_gpio_irq_w1c(&s->rex_irq_pending[bank], ack) &&
                bank == 1 && (ack & 0x2000) &&
                msm5xxx_poc_ma3_gpio_irq_w1c(&s->ma3_parent_pending, ack)) {
                s->ma3_parent_acks++;
            }
            continue;
        }
        if (s->rex_irq_bank_count == 3 && byte >= 0x4c && byte < 0x4e) {
            msm5xxx_poc_ma3_gpio_irq_w1c(&s->rex_irq_pending[2],
                                        incoming << ((byte - 0x4c) * 8));
            continue;
        }
        for (bank = 0; bank < 3; bank++) {
            base = 8 + bank * 4;
            if (byte >= base && byte < base + 2) {
                break;
            }
        }
        if (bank < 3) {
            shift = (byte - base) * 8;
            uint16_t ack = incoming << shift;
            if (msm5xxx_poc_ma3_gpio_irq_w1c(&s->ma3_gpio_pending[bank], ack)) {
                s->ma3_gpio_acks++;
            }
        } else {
            s->rex_irq_backing[byte] = incoming;
        }
    }
    if ((gpio_acks != s->ma3_gpio_acks || parent_acks != s->ma3_parent_acks) &&
        s->ma3_gpio_acks + s->ma3_parent_acks <= 32) {
        qemu_log_mask(LOG_GUEST_ERROR,
                      "MA3 GPIO IRQ ACK gpio=%u parent=%u pc=%x ns=%" PRId64 "\n",
                      s->ma3_gpio_acks, s->ma3_parent_acks,
                      (uint32_t)CPU_GET_CLASS(CPU(s->cpu))->get_pc(CPU(s->cpu)),
                      qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL));
    }
    msm5xxx_poc_ma3_gpio_irq_update(s);
    msm5xxx_poc_rex_irq_update(s);
    msm5xxx_poc_rex_irq_schedule(s);
}
/* split-source-end: 6136d835c335580b */
/* split-source: 063233b2284a1a9d */


/* Status shares the original GPIO backing and owns only its input mask.
 * Row734 contacts are physical pins; source checks retain diagnostic telemetry. */
static uint64_t msm5xxx_poc_board_status_halfword_read(void *opaque,
                                                       hwaddr offset,
                                                       unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t *msm = memory_region_get_ram_ptr(&s->msm);
    uint64_t backing = msm5xxx_poc_backing_read(msm,
        s->board_status_input_address - MSM5XXX_POC_MSM_BASE + offset, size);
    CPUState *cpu = current_cpu;

    if (s->matrix_input_row734 && !offset && (size == 1 || size == 2)) {
        backing = (backing & ~(uint64_t)s->board_status_input_mask) |
                  s->board_status_input_level;
    }
    if (offset || ((s->matrix_input_loop || s->matrix_input_row734 ||
                    !s->matrix_input_halfword) && size != 2) ||
        !qemu_in_vcpu_thread() || cpu != CPU(s->cpu) ||
        !cpu->running || !cpu->neg.can_do_io) {
        return backing;
    }
    if (s->matrix_input_row734) {
        uint32_t pc = CPU_GET_CLASS(cpu)->get_pc(cpu) & ~1U;
        uint32_t instruction;
        if (!s->cpu->env.thumb || s->primary_nor_size < 4 ||
            pc > s->primary_nor_size - 2) {
            return backing;
        }
        instruction = msm5xxx_poc_guest_u32(pc & ~3U) >> ((pc & 2) * 8);
        if ((instruction & 0xf800) != 0x8800) {
            return backing; /* Opcode qualification is diagnostic for row734. */
        }
    }
    if (msm5xxx_poc_guest_u32(s->board_status_input_descriptor + 4) !=
            s->board_status_input_address) {
        s->board_status_input_rejections++;
        return backing;
    }
    return (backing & ~(uint64_t)s->board_status_input_mask) |
           s->board_status_input_level;
}
/* split-source-end: 063233b2284a1a9d */
/* split-source: 5b46512101e133a8 */


static void msm5xxx_poc_board_status_halfword_write(void *opaque, hwaddr offset,
                                                     uint64_t value,
                                                     unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    msm5xxx_poc_backing_write(memory_region_get_ram_ptr(&s->msm),
        s->board_status_input_address - MSM5XXX_POC_MSM_BASE + offset,
        value, size);
}
/* split-source-end: 5b46512101e133a8 */
/* split-source: 7c81ccf3cfd44690 */


const MemoryRegionOps msm5xxx_poc_board_status_halfword_ops = {
    .read = msm5xxx_poc_board_status_halfword_read,
    .write = msm5xxx_poc_board_status_halfword_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 2,
};
/* split-source-end: 7c81ccf3cfd44690 */
/* split-source: 206faca59eca353c */


bool msm5xxx_poc_matrix_gpio_conflict(MSM5xxxPOCMachineState *s)
{
    if (s->primary_nor_size < 2 ||
        s->matrix_input_presence_site > s->primary_nor_size - 2 ||
        s->matrix_input_sense_site > s->primary_nor_size - 2 ||
        (s->matrix_input_sense_site2 &&
         s->matrix_input_sense_site2 > s->primary_nor_size - 2) ||
        s->board_status_input_descriptor) {
        return true;
    }
    for (unsigned i = 0; i < 4; i++) {
        uint32_t address = i == 3 ? s->matrix_input_address :
            s->matrix_input_gpio_port[i];
        unsigned mask = i == 3 ? (0xf | s->matrix_input_sideband_mask) :
                                s->matrix_input_gpio_mask[i];

        if (i < 3 && !mask) {
            continue; /* An omitted GPIO bank owns no pins. */
        }
        if (s->board_status_input_enabled &&
            s->board_status_input_address == address) {
            return true;
        }
        if (s->eeprom_gpio_enabled &&
            ((address == s->eeprom_gpio_base + s->eeprom_data_offset &&
              (mask & s->eeprom_data_mask)) ||
             (address == s->eeprom_gpio_base + s->eeprom_direction_offset &&
              (mask & s->eeprom_data_mask)) ||
             (address == s->eeprom_gpio_base + s->eeprom_clock_offset &&
              (mask & s->eeprom_clock_mask)))) {
            return true;
        }
    }
    return false;
}
/* split-source-end: 206faca59eca353c */
/* split-source: 7eb032e8cd581335 */


/* Temporary electrical approximation: opt-in distributed active-low rows.
 * Port order and ascending mask bits define rows; unrelated pins stay owned. */
uint64_t msm5xxx_poc_matrix_gpio_read(void *opaque, hwaddr offset,
                                            unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint64_t backing;
    uint16_t output = 0, result;
    unsigned row = 0;

    if (!size || size > sizeof(backing) ||
        offset > MSM5XXX_POC_MSM_SIZE ||
        (uint64_t)s->matrix_input_address + offset + size >
            (uint64_t)MSM5XXX_POC_MSM_BASE + MSM5XXX_POC_MSM_SIZE) {
        return 0;
    }
    backing = msm5xxx_poc_halfword_backing_read(s,
        s->matrix_input_address - MSM5XXX_POC_MSM_BASE + offset, size);
    if (offset || size != 1) {
        return backing;
    }
    backing |= s->matrix_input_sideband_mask;
    if (s->matrix_input_pressed &&
        s->matrix_input_row == MSM5XXX_POC_HOST_INPUT_SIDEBAND_ROW) {
        backing &= ~s->matrix_input_sideband_mask;
        s->matrix_input_active_reads++;
    }
    /* Every bank belongs to the same circuit. Actual output latches select
     * rows during presence, individual-row, and other firmware reads. */
    for (unsigned port = 0; port < 3; port++) {
        if (!s->matrix_input_gpio_mask[port]) {
            continue;
        }
        unsigned value = msm5xxx_poc_halfword_backing_read(s,
            s->matrix_input_gpio_port[port] - MSM5XXX_POC_MSM_BASE, 1);
        for (unsigned bit = 1; bit <= 0x80; bit <<= 1) {
            if (s->matrix_input_gpio_mask[port] & bit) {
                if (value & bit) {
                    output |= 1U << row;
                }
                row++;
            }
        }
    }
    result = (backing & ~0xfU) | 0xf;
    if (s->matrix_input_pressed && s->matrix_input_row < s->matrix_input_rows &&
        (s->matrix_input_sense == 14 || s->matrix_input_sense == 13 ||
         s->matrix_input_sense == 11 || s->matrix_input_sense == 7) &&
        !(output & (1U << s->matrix_input_row))) {
        result = (backing & ~0xfU) | s->matrix_input_sense;
    }
    if (s->matrix_input_pressed && (result & 0xf) != 0xf) {
        s->matrix_input_active_reads++;
    }
    return result;
}
/* split-source-end: 7eb032e8cd581335 */
/* split-source: 8388144813ce57d5 */


uint16_t msm5xxx_poc_fold_gpio_ack(uint16_t backing, uint16_t value)
{
    return (value & ~1u) | msm5xxx_gpio_irq_ack(backing & 1u, value);
}
/* split-source-end: 8388144813ce57d5 */
/* split-source: 641f6119e752ede2 */


void msm5xxx_poc_eeprom_gpio_update(MSM5xxxPOCMachineState *s)
{
    bool output = s->eeprom_gpio_backing[s->eeprom_direction_offset] &
                  s->eeprom_data_mask;
    bool data = !output ||
                (s->eeprom_gpio_backing[s->eeprom_data_offset] &
                 s->eeprom_data_mask);
    bool clock = s->eeprom_gpio_backing[s->eeprom_clock_offset] &
                 s->eeprom_clock_mask;

    /* A port write can change both pins. Lower SCL before changing SDA,
     * and establish SDA before a rising SCL edge, so data transitions do
     * not manufacture START/STOP conditions while the old clock is high. */
    if (!clock) {
        s->eeprom_sda = bitbang_i2c_set(
            &s->eeprom_i2c, BITBANG_I2C_SCL, 0);
    }
    s->eeprom_sda = bitbang_i2c_set(
        &s->eeprom_i2c, BITBANG_I2C_SDA, data);
    if (clock) {
        s->eeprom_sda = bitbang_i2c_set(
            &s->eeprom_i2c, BITBANG_I2C_SCL, 1);
    }
}
/* split-source-end: 641f6119e752ede2 */
/* A wide access reaches only the region of its first byte, so a board input
 * on a later byte of the same register is merged here. */
static uint64_t msm5xxx_poc_eeprom_gpio_board_bits(MSM5xxxPOCMachineState *s, uint64_t value, hwaddr offset, unsigned size)
{
    uint64_t start = (uint64_t)s->eeprom_gpio_base + offset;
    uint32_t addresses[] = {
        s->board_status_input_enabled && !s->board_status_input_descriptor ?
            s->board_status_input_address : 0,
        s->board_status_peer_address,
    };
    uint8_t masks[] = {
        s->board_status_input_mask, s->board_status_peer_mask,
    };
    uint8_t levels[] = {
        s->board_status_input_backing, s->board_status_peer_level,
    };

    for (unsigned i = 0; i < ARRAY_SIZE(addresses); i++) {
        if (addresses[i] > start && addresses[i] < start + size) {
            unsigned shift = (addresses[i] - start) * 8;

            value &= ~((uint64_t)masks[i] << shift);
            value |= (uint64_t)(levels[i] & masks[i]) << shift;
        }
    }
    return value;
}

/* split-source: 9490ef2c7c2443b3 */


uint64_t msm5xxx_poc_eeprom_gpio_read(void *opaque, hwaddr offset,
                                             unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint64_t value;

    if (offset + size > MSM5XXX_POC_EEPROM_GPIO_SIZE) {
        return 0;
    }
    value = msm5xxx_poc_backing_read(s->eeprom_gpio_backing, offset, size);
    /* Idle reads return the latch. SDA replaces that bit only after START,
     * so an open-drain ACK or read bit is visible without changing the
     * register value seen before the guest begins a transfer. */
    if (s->eeprom_i2c.state != STOPPED &&
        offset <= s->eeprom_data_offset &&
        s->eeprom_data_offset < offset + size) {
        unsigned shift = (s->eeprom_data_offset - offset) * 8;

        value &= ~((uint64_t)s->eeprom_data_mask << shift);
        if (s->eeprom_sda) {
            value |= (uint64_t)s->eeprom_data_mask << shift;
        }
    }
    value = msm5xxx_poc_eeprom_gpio_board_bits(s, value, offset, size);
    /* Explicit diagnostic electrical approximation after the actual owner read. */
    if (s->experimental_matrix_status_enabled && size == 2 &&
        (uint64_t)s->eeprom_gpio_base + offset == MSM5XXX_POC_MSM_BASE + 0x728 &&
        qemu_in_vcpu_thread() && current_cpu == CPU(s->cpu) &&
        current_cpu->running && current_cpu->neg.can_do_io &&
        (CPU_GET_CLASS(current_cpu)->get_pc(current_cpu) & ~1U) ==
            s->experimental_matrix_status_site) {
        if (msm5xxx_poc_guest_u32(s->matrix_input_descriptor + 0x24) !=
                MSM5XXX_POC_MSM_BASE + 0x728) {
            s->matrix_input_rejections++;
            return value;
        }
        return (value & ~(uint64_t)2) | s->experimental_matrix_status_level;
    }
    return value;
}
/* split-source-end: 9490ef2c7c2443b3 */
/* split-source: 7e32aeaaf4607b38 */


void msm5xxx_poc_eeprom_gpio_write(void *opaque, hwaddr offset,
                                          uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (offset + size > MSM5XXX_POC_EEPROM_GPIO_SIZE) {
        return;
    }
    msm5xxx_poc_backing_write(s->eeprom_gpio_backing, offset, value, size);
    msm5xxx_poc_eeprom_gpio_update(s);
}
/* split-source-end: 7e32aeaaf4607b38 */
/* split-source: 9b07e741d98f671c */


const MemoryRegionOps msm5xxx_poc_eeprom_gpio_ops = {
    .read = msm5xxx_poc_eeprom_gpio_read,
    .write = msm5xxx_poc_eeprom_gpio_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
    .impl.min_access_size = 1,
    .impl.max_access_size = 4,
};
/* split-source-end: 9b07e741d98f671c */
/* split-source: 601955a0fd32a71e */


const MemoryRegionOps msm5xxx_poc_raw_nand_ready_gpio_ops = {
    .read = msm5xxx_poc_raw_nand_ready_read,
    .write = msm5xxx_poc_raw_nand_ready_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
    .impl.min_access_size = 1,
    .impl.max_access_size = 4,
};
/* split-source-end: 601955a0fd32a71e */
/* split-source: a6831fb89c3c8416 */


/* Passive, opt-in source-PC observer. GPIO values are never synthesized. */
static uint64_t msm5xxx_poc_gpio_lcd_read(void *opaque, hwaddr offset,
                                        unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    return msm5xxx_poc_backing_read(memory_region_get_ram_ptr(&s->msm),
                                   0x660 + offset, size);
}
/* split-source-end: a6831fb89c3c8416 */
/* split-source: f0aef7d01cafb459 */


static void msm5xxx_poc_gpio_lcd_write(void *opaque, hwaddr offset,
                                      uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint32_t pc;
    unsigned i;
    msm5xxx_poc_backing_write(memory_region_get_ram_ptr(&s->msm),
                             0x660 + offset, value, size);
    memory_region_set_dirty(&s->msm, 0x660 + offset, size);
    if (offset || size != 2 || !s->cpu->env.thumb ||
        !msm5xxx_poc_boot_storage_guest(s) || !msm5xxx_poc_mmio_access_pc(s, &pc)) {
        return;
    }
    for (i = 0; i < s->gpio_lcd_pc_count; i++) {
        if (pc == s->gpio_lcd_pcs[i]) {
            s->gpio_lcd_captures++;
            msm5xxx_poc_lcd_trace_write(s, 0x03000660, value & UINT16_MAX, size);
            return;
        }
    }
}
/* split-source-end: f0aef7d01cafb459 */
/* split-source: 68d98740c7ed23ea */


static const MemoryRegionOps msm5xxx_poc_gpio_lcd_ops = {
    .read = msm5xxx_poc_gpio_lcd_read,
    .write = msm5xxx_poc_gpio_lcd_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
};
/* split-source-end: 68d98740c7ed23ea */
/* split-source: 8f9e20646812d6b0 */


void msm5xxx_poc_gpio_lcd_init(MachineState *machine,
                                      MSM5xxxPOCMachineState *s, Error **errp)
{
    MemoryRegionSection section;
    bool conflict;
    unsigned i;
    s->gpio_lcd_realized = true;
    if (!s->gpio_lcd_enabled) {
        return;
    }
    if (!s->memory_profile_enabled || s->primary_nor_size < 2) {
        goto invalid;
    }
    for (i = 0; i < s->gpio_lcd_pc_count; i++) {
        if (s->gpio_lcd_pcs[i] > s->primary_nor_size - 2) {
            goto invalid;
        }
    }
    section = memory_region_find(get_system_memory(), 0x03000660, 4);
    conflict = section.mr != &s->msm ||
               section.offset_within_region != 0x660 ||
               !int128_eq(section.size, int128_make64(4));
    if (section.mr) {
        memory_region_unref(section.mr);
    }
    if (conflict) {
        goto invalid;
    }
    memory_region_init_io(&s->gpio_lcd_region, OBJECT(machine),
        &msm5xxx_poc_gpio_lcd_ops, s, "msm5xxx-poc.gpio660-lcd", 4);
    memory_region_add_subregion_overlap(get_system_memory(), 0x03000660,
                                       &s->gpio_lcd_region, 1);
    return;
invalid:
    error_setg(errp, "GPIO LCD observer requires primary NOR PCs and exclusive GPIO660 backing");
}
/* split-source-end: 8f9e20646812d6b0 */
/* split-source: 5ae6d1e053e2c944 */


char *msm5xxx_poc_get_gpio_lcd(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    GString *value = g_string_new("");
    for (unsigned i = 0; i < s->gpio_lcd_pc_count; i++) {
        g_string_append_printf(value, "%s%x", i ? ":" : "", s->gpio_lcd_pcs[i]);
    }
    return g_string_free(value, false);
}
/* split-source-end: 5ae6d1e053e2c944 */
/* split-source: 3bfe34d07ea4eec1 */


void msm5xxx_poc_set_gpio_lcd(Object *obj, const char *value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint32_t pcs[64];
    unsigned count = 0, i;
    const char *cursor = value, *end;
    unsigned long parsed;
    if (s->gpio_lcd_realized || s->gpio_lcd_enabled || !cursor) {
        goto invalid;
    }
    while (*cursor) {
        if (count == ARRAY_SIZE(pcs) || !g_ascii_isxdigit(*cursor) ||
            qemu_strtoul(cursor, &end, 16, &parsed) || parsed > UINT32_MAX || (parsed & 1)) {
            goto invalid;
        }
        for (i = 0; i < count; i++) {
            if (pcs[i] == parsed) {
                goto invalid;
            }
        }
        pcs[count++] = parsed;
        if (!*end) {
            break;
        }
        if (*end != ':' || !end[1]) {
            goto invalid;
        }
        cursor = end + 1;
    }
    if (!count) {
        goto invalid;
    }
    memcpy(s->gpio_lcd_pcs, pcs, count * sizeof(pcs[0]));
    s->gpio_lcd_pc_count = count;
    s->gpio_lcd_enabled = true;
    return;
invalid:
    error_setg(errp, "experimental-gpio660-lcd requires 1..64 unique even hexadecimal source PCs before init");
}
/* split-source-end: 3bfe34d07ea4eec1 */
/* split-source: 2fda81ac5d820457 */


char *msm5xxx_poc_get_gpio_lcd_state(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    return g_strdup_printf("configured=%u captures=%" PRIu64,
                           s->gpio_lcd_enabled, s->gpio_lcd_captures);
}
/* split-source-end: 2fda81ac5d820457 */
/* split-source: f088d6c5e27202b4 */


/* Observe clock edges belonging to the copied secondary raster producer.
 * The data latch remains owned by the normal GPIO/input mapping. */
static uint64_t msm5xxx_poc_gpio728_raster_read(void *opaque, hwaddr offset,
                                                unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    return msm5xxx_poc_backing_read(memory_region_get_ram_ptr(&s->msm),
                                   0x728 + offset, size);
}
/* split-source-end: f088d6c5e27202b4 */
/* split-source: 8621d7a77ac8d4b0 */


static void msm5xxx_poc_gpio728_raster_write(void *opaque, hwaddr offset,
                                             uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint32_t pc, column, row, bit, sample;
    msm5xxx_poc_backing_write(memory_region_get_ram_ptr(&s->msm),
                              0x728 + offset, value, size);
    memory_region_set_dirty(&s->msm, 0x728 + offset, size);
    if (offset || size != 2 || !(value & 0x200) || s->cpu->env.thumb ||
        !msm5xxx_poc_boot_storage_guest(s) ||
        !msm5xxx_poc_mmio_access_pc(s, &pc) || pc != 0x0380c930 ||
        msm5xxx_poc_guest_u32(s->cpu->env.regs[13] + 8) != 0x0380c3a0) {
        return;
    }
    column = msm5xxx_poc_guest_u32(s->cpu->env.regs[13]);
    row = s->cpu->env.regs[8];
    bit = s->cpu->env.regs[4];
    if (column >= 50 || row >= 32 || bit >= 8) {
        return;
    }
    sample = !!(msm5xxx_poc_backing_read(memory_region_get_ram_ptr(&s->msm),
                                         0x724, 2) & 0x1000);
    if (!column && !row && !bit) {
        sample |= 0x8000;
    }
    if (column == 49 && row == 31 && bit == 7) {
        sample |= 0x4000;
    }
    msm5xxx_poc_lcd_trace_write(s, 0x03000728, sample, 2);
}
/* split-source-end: 8621d7a77ac8d4b0 */
/* split-source: e84e8180b771e140 */


static const MemoryRegionOps msm5xxx_poc_gpio728_raster_ops = {
    .read = msm5xxx_poc_gpio728_raster_read,
    .write = msm5xxx_poc_gpio728_raster_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2 },
};
/* split-source-end: e84e8180b771e140 */
/* split-source: ae96051fed64c8ae */


bool msm5xxx_poc_get_gpio728_raster(Object *obj, Error **errp)
{
    return MSM5XXX_POC_MACHINE(obj)->gpio728_raster_enabled;
}
/* split-source-end: ae96051fed64c8ae */
/* split-source: d16b89e4781e262a */


void msm5xxx_poc_set_gpio728_raster(Object *obj, bool value, Error **errp)
{
    MSM5XXX_POC_MACHINE(obj)->gpio728_raster_enabled = value;
}
/* split-source-end: d16b89e4781e262a */
/* split-source: a1c57037f9c93363 */


void msm5xxx_poc_gpio728_raster_init(MachineState *machine,
                                           MSM5xxxPOCMachineState *s)
{
    MemoryRegionSection section;
    bool free;
    if (!s->gpio728_raster_enabled) {
        return;
    }
    section = memory_region_find(get_system_memory(), 0x03000728, 2);
    free = section.mr == &s->msm && section.offset_within_region == 0x728 &&
           int128_eq(section.size, int128_make64(2));
    if (section.mr) {
        memory_region_unref(section.mr);
    }
    if (!free) {
        return;
    }
    memory_region_init_io(&s->gpio728_raster_region, OBJECT(machine),
                          &msm5xxx_poc_gpio728_raster_ops, s,
                          "msm5xxx-poc.gpio728-raster", 2);
    memory_region_add_subregion_overlap(get_system_memory(), 0x03000728,
                                        &s->gpio728_raster_region, 1);
}
/* split-source-end: a1c57037f9c93363 */
/* split-source: 343c759490c841c8 */


uint64_t msm5xxx_poc_gpio_input_merge(MSM5xxxPOCMachineState *s,
                                              hwaddr address, uint64_t value,
                                              unsigned size)
{
    const hwaddr ready_address = MSM5XXX_POC_MSM_BASE + 0x722;
    const hwaddr input_address = MSM5XXX_POC_MSM_BASE + 0x721;
    unsigned bit;

    if (size && size <= 8) {
        if (s->gpio_ready_bit21 && address <= ready_address &&
            address + size > ready_address) {
            bit = (ready_address - address) * 8 + 5;
            value |= UINT64_C(1) << bit;
        }
        if (s->experimental_contract_gpio_bit9_low &&
            address <= input_address && address + size > input_address) {
            bit = (input_address - address) * 8 + 1;
            value &= ~(UINT64_C(1) << bit);
        }
    }
    if (s->sio_dte_address && size && size <= 8 &&
        address <= s->sio_dte_address &&
        address + size > s->sio_dte_address) {
        bit = (s->sio_dte_address - address) * 8;
        value = (value & ~((uint64_t)s->sio_dte_mask << bit)) |
                ((uint64_t)s->sio_dte_level << bit);
    }
    return value;
}
/* split-source-end: 343c759490c841c8 */
/* split-source: 84950f3b31141685 */


void msm5xxx_poc_gpio_pmic_serial_reset(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;

    msm5xxx_pmic_serial_reset(&s->pmic_serial, NULL);
}
/* split-source-end: 84950f3b31141685 */
/* split-source: 1af9e56bb9b5ad90 */


static void msm5xxx_poc_gpio_pmic_serial_edge(MSM5xxxPOCMachineState *s,
                                               uint32_t previous,
                                               uint32_t current,
                                               uint32_t previous_direction,
                                               uint32_t direction)
{
    msm5xxx_pmic_serial_step(&s->pmic_serial,
        previous & (1u << 10), current & (1u << 10),
        previous_direction & (1u << 9), direction & (1u << 9),
        current & (1u << 9), true);
}
/* split-source-end: 1af9e56bb9b5ad90 */
/* split-source: 9177f7b23af46723 */


uint64_t msm5xxx_poc_gpio_bank_read(void *opaque, hwaddr offset,
                                           unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t *msm = memory_region_get_ram_ptr(&s->msm);
    hwaddr bank = s->experimental_contract_gpio_pmic_serial ? 0x6e8 : 0x720;
    hwaddr bank_size = s->experimental_contract_gpio_pmic_serial ? 0x3c : 4;
    hwaddr address = MSM5XXX_POC_MSM_BASE + bank + offset;
    uint64_t value, mask;

    if (offset >= bank_size || size == 0 || size > bank_size - offset) {
        return 0;
    }
    if (!s->experimental_contract_gpio_pmic_serial && s->small_nand_enabled &&
        s->small_nand_ready_address == MSM5XXX_POC_MSM_BASE + 0x720) {
        uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);

        msm5xxx_poc_small_nand_sync(s, now);
        msm5xxx_poc_small_nand_arm(s);
    }
    value = msm5xxx_poc_backing_read(msm, bank + offset, size);
    mask = size == 8 ? UINT64_MAX : (UINT64_C(1) << (size * 8)) - 1;
    if (!s->experimental_contract_gpio_pmic_serial) {
        if (s->board_status_input_enabled &&
            s->board_status_input_address == MSM5XXX_POC_MSM_BASE + 0x720 &&
            !s->board_status_input_descriptor && !offset && size) {
            value = (value & ~s->board_status_input_mask) |
                    (s->board_status_input_backing &
                     s->board_status_input_mask);
        }
        if (s->raw_nand_main_enabled &&
            s->raw_nand_ready_address == MSM5XXX_POC_MSM_BASE + 0x720) {
            uint32_t ready_mask = s->raw_nand_ready_mask >> (offset * 8);
            value = (value & ~ready_mask) |
                ((s->raw_nand_status & 0x40) ? ready_mask : 0);
        }
        if (s->small_nand_enabled &&
            s->small_nand_ready_address == MSM5XXX_POC_MSM_BASE + 0x720) {
            uint32_t ready_mask = s->small_nand_ready_mask >> (offset * 8);
            value = (value & ~ready_mask) |
                (msm5xxx_nand_ready(&s->small_nand) ? ready_mask : 0);
        }
    }
    value &= mask;
    if (s->experimental_contract_gpio_pmic_serial &&
        !(msm5xxx_poc_backing_read(msm, 0x6f4, 4) & (1u << 9)) &&
        s->pmic_serial.read &&
        address <= MSM5XXX_POC_MSM_BASE + 0x721 &&
        address + size > MSM5XXX_POC_MSM_BASE + 0x721) {
        unsigned bit = (MSM5XXX_POC_MSM_BASE + 0x721 - address) * 8 + 1;
        uint64_t serial_mask = UINT64_C(1) << bit;
        bool high;
        msm5xxx_pmic_serial_input(&s->pmic_serial, &high);
        value = high ? value | serial_mask : value & ~serial_mask;
    }
    return msm5xxx_poc_gpio_input_merge(s, address, value, size);
}
/* split-source-end: 9177f7b23af46723 */
/* split-source: ab4bf07eb327392d */


static void msm5xxx_poc_legacy_rf_gpio_write(MSM5xxxPOCMachineState *s,
                                            uint16_t old, uint16_t value)
{
    uint32_t descriptor;

    if (s->legacy_cdma && s->legacy_profile_enabled &&
        s->legacy_profile[7] == 0x118 &&
        msm5xxx_poc_legacy_low24_gate(s, s->legacy_profile[8], &descriptor) &&
        descriptor >= s->ram_base &&
        (uint64_t)descriptor + 16 <= s->ram_base + MACHINE(s)->ram_size &&
        msm5xxx_poc_guest_u32(descriptor) == 0x03000720 &&
        msm5xxx_poc_legacy_gate(s)) {
        msm5xxx_poc_legacy_rf_low_edge(s, old, value);
    }
}
/* split-source-end: ab4bf07eb327392d */
/* split-source: 570f8f6b47c9e8c2 */


void msm5xxx_poc_gpio_bank_write(void *opaque, hwaddr offset,
                                        uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint8_t *msm = memory_region_get_ram_ptr(&s->msm);
    hwaddr bank = s->experimental_contract_gpio_pmic_serial ? 0x6e8 : 0x720;
    hwaddr bank_size = s->experimental_contract_gpio_pmic_serial ? 0x3c : 4;
    uint64_t writable, all;
    uint16_t rf_old = msm5xxx_poc_backing_read(msm, 0x720, 2);

    if (offset >= bank_size || size == 0 || size > bank_size - offset) {
        return;
    }
    if (s->experimental_contract_gpio_pmic_serial) {
        uint32_t old_lines = msm5xxx_poc_backing_read(msm, 0x6e8, 4);
        uint32_t old_direction = msm5xxx_poc_backing_read(msm, 0x6f4, 4);
        msm5xxx_poc_backing_write(msm, bank + offset, value, size);
        msm5xxx_poc_gpio_pmic_serial_edge(
            s, old_lines, msm5xxx_poc_backing_read(msm, 0x6e8, 4),
            old_direction,
            msm5xxx_poc_backing_read(msm, 0x6f4, 4));
        return;
    }
    all = (UINT64_C(1) << (size * 8)) - 1;
    writable = all;
    if (s->board_status_input_enabled &&
        s->board_status_input_address == MSM5XXX_POC_MSM_BASE + 0x720 &&
        !s->board_status_input_descriptor && !offset) {
        writable &= ~s->board_status_input_mask;
    }
    if (s->raw_nand_main_enabled &&
        s->raw_nand_ready_address == MSM5XXX_POC_MSM_BASE + 0x720) {
        writable &= ~((uint64_t)s->raw_nand_ready_mask >> (offset * 8));
    }
    if (s->small_nand_enabled &&
        s->small_nand_ready_address == MSM5XXX_POC_MSM_BASE + 0x720) {
        writable &= ~((uint64_t)s->small_nand_ready_mask >> (offset * 8));
    }
    if (s->gpio_ready_bit21) {
        const hwaddr ready_byte = MSM5XXX_POC_MSM_BASE + 0x722;
        hwaddr address = MSM5XXX_POC_MSM_BASE + 0x720 + offset;
        if (address <= ready_byte && address + size > ready_byte) {
            writable &= ~(UINT64_C(1) << ((ready_byte - address) * 8 + 5));
        }
    }
    msm5xxx_poc_backing_write(msm, 0x720 + offset,
        (msm5xxx_poc_backing_read(msm, 0x720 + offset, size) & ~writable) |
        (value & writable), size);
    if (!offset && size == 2) {
        msm5xxx_poc_legacy_rf_gpio_write(s, rf_old,
            msm5xxx_poc_backing_read(msm, 0x720, 2));
    }
}
/* split-source-end: 570f8f6b47c9e8c2 */
/* split-source: 6104b5566ad002b9 */


const MemoryRegionOps msm5xxx_poc_gpio_bank_ops = {
    .read = msm5xxx_poc_gpio_bank_read,
    .write = msm5xxx_poc_gpio_bank_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
};
/* split-source-end: 6104b5566ad002b9 */
/* split-source: d2df37e6a21c66d8 */


char *msm5xxx_poc_get_ma3_gpio_irq(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    GString *text = g_string_new("");

    if (s->ma3_gpio_irq_configured) {
        for (unsigned i = 0; i < MA3G_COUNT; i++) {
            g_string_append_printf(text, "%s%x", i ? ":" : "",
                                   s->ma3_gpio_irq_route[i]);
        }
    }
    return g_string_free(text, false);
}
/* split-source-end: d2df37e6a21c66d8 */
/* split-source: 1facf0ab51fcbcf0 */


void msm5xxx_poc_set_ma3_gpio_irq(Object *obj, const char *value,
                                          Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    g_auto(GStrv) parts = g_strsplit(value ? value : "", ":", -1);
    uint32_t route[MA3G_COUNT];

    if (g_strv_length(parts) != MA3G_COUNT) {
        error_setg(errp, "ma3-gpio-irq requires 11 hex fields");
        return;
    }
    for (unsigned i = 0; i < MA3G_COUNT; i++) {
        const char *end;
        uint64_t number;

        if (!g_ascii_isxdigit(parts[i][0]) ||
            qemu_strtou64(parts[i], &end, 16, &number) < 0 || *end ||
            number > UINT32_MAX) {
            error_setg(errp, "invalid ma3-gpio-irq field");
            return;
        }
        route[i] = number;
    }
    if (!msm5xxx_poc_ma3_gpio_irq_route_values_valid(route)) {
        error_setg(errp, "ma3-gpio-irq is outside the C80 GPIO route");
        return;
    }
    memcpy(s->ma3_gpio_irq_route, route, sizeof(route));
    s->ma3_gpio_irq_configured = true;
}
/* split-source-end: 1facf0ab51fcbcf0 */
/* split-source: f7539acfe6d2f5c8 */


char *msm5xxx_poc_get_board_status_input(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (!s->board_status_input_enabled) {
        return g_strdup("");
    }
    return g_strdup_printf("%x:%x:%x", s->board_status_input_address,
                           s->board_status_input_mask,
                           s->board_status_input_default);
}
/* split-source-end: f7539acfe6d2f5c8 */
/* split-source: f1727abaf2581d59 */


char *msm5xxx_poc_get_board_status_peer(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    return s->board_status_peer_address ?
        g_strdup_printf("%x:%x:%x", s->board_status_peer_address,
                        s->board_status_peer_mask, s->board_status_peer_level) :
        g_strdup("");
}
/* split-source-end: f1727abaf2581d59 */
/* split-source: dd4d71f60fd0e39b */


void msm5xxx_poc_set_board_status_peer(Object *obj, const char *value,
                                             Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned address, mask, level;
    char trailing;

    if (s->msm.name || s->board_status_peer_address ||
        sscanf(value, "%x:%x:%x%c", &address, &mask, &level, &trailing) != 3 ||
        address < MSM5XXX_POC_MSM_BASE ||
        address >= MSM5XXX_POC_MSM_BASE + MSM5XXX_POC_MSM_SIZE ||
        !mask || mask > UINT8_MAX || level > UINT8_MAX || level & ~mask) {
        error_setg(errp, "board-status-input-peer must be ADDRESS:MASK:LEVEL before realization");
        return;
    }
    s->board_status_peer_address = address;
    s->board_status_peer_mask = mask;
    s->board_status_peer_level = level;
}
/* split-source-end: dd4d71f60fd0e39b */
/* split-source: 2c7223caa38704a3 */


char *msm5xxx_poc_get_board_revision(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    return s->board_revision_enabled ?
        g_strdup_printf("%x:%x", s->board_revision_address,
                        s->board_revision_value) : g_strdup("");
}
/* split-source-end: 2c7223caa38704a3 */
/* split-source: 732fe0928c4c4d65 */


void msm5xxx_poc_set_board_revision(Object *obj, const char *value,
                                            Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned address, revision;
    char trailing;

    if (s->board_revision_enabled ||
            sscanf(value, "%x:%x%c", &address, &revision, &trailing) != 2 ||
            address & 3 || address < MSM5XXX_POC_MSM_BASE ||
            address > MSM5XXX_POC_MSM_BASE + MSM5XXX_POC_MSM_SIZE - 4) {
        error_setg(errp, "board-revision must be aligned ADDRESS:VALUE");
        return;
    }
    s->board_revision_address = address;
    s->board_revision_value = revision;
    s->board_revision_enabled = true;
}
/* split-source-end: 732fe0928c4c4d65 */
/* split-source: 4c670bd1de459295 */


void msm5xxx_poc_set_board_status_input(Object *obj, const char *value,
                                                Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned address, mask, default_value;
    char trailing;

    if (sscanf(value, "%x:%x:%x%c", &address, &mask, &default_value,
               &trailing) != 3 || address < MSM5XXX_POC_MSM_BASE ||
            address >= MSM5XXX_POC_MSM_BASE + MSM5XXX_POC_MSM_SIZE ||
            !mask || mask > UINT8_MAX || default_value > UINT8_MAX ||
            default_value & ~mask) {
        error_setg(errp, "board-status-input must be ADDRESS:MASK:DEFAULT");
        return;
    }
    if (s->matrix_input_gpio) {
        for (unsigned i = 0; i < 4; i++) {
            if (address == (i == 3 ? s->matrix_input_address :
                            s->matrix_input_gpio_port[i])) {
                error_setg(errp, "board-status-input conflicts with matrix-gpio");
                return;
            }
        }
    }
    s->board_status_input_address = address;
    s->board_status_input_mask = mask;
    s->board_status_input_default = default_value;
    s->board_status_input_level = default_value;
    s->board_status_input_enabled = true;
}
/* split-source-end: 4c670bd1de459295 */
/* split-source: 3c39913514fdbda8 */


char *msm5xxx_poc_get_board_status_descriptor(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    return g_strdup_printf("%x", s->board_status_input_descriptor);
}
/* split-source-end: 3c39913514fdbda8 */
/* split-source: 6c0ca9f28fca7b2e */


void msm5xxx_poc_set_board_status_descriptor(Object *obj,
                                                      const char *value,
                                                      Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint64_t descriptor;

    if (s->matrix_input_gpio || s->matrix_input_row_mask ||
        (s->matrix_input_low5 && s->matrix_input_descriptor != 0x01816618 &&
         s->matrix_input_descriptor != 0x0181661c &&
         s->matrix_input_descriptor != 0x01103684) ||
        qemu_strtou64(value, NULL, 16, &descriptor) || !descriptor ||
        descriptor > UINT32_MAX - 0x38 || descriptor & 3) {
        error_setg(errp, "board-status-descriptor requires aligned descriptor");
        return;
    }
    s->board_status_input_descriptor = descriptor;
}
/* split-source-end: 6c0ca9f28fca7b2e */
/* split-source: f199ba175526eb85 */


char *msm5xxx_poc_get_matrix_gpio(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    (void)errp;
    if (s->matrix_input_gpio && s->matrix_input_sideband_mask) {
        return g_strdup_printf("%x:%x:%x:%x:%x:%x:%x:%x:%x:%x",
            s->matrix_input_address, s->matrix_input_presence_site,
            s->matrix_input_sense_site, s->matrix_input_gpio_port[0],
            s->matrix_input_gpio_mask[0], s->matrix_input_gpio_port[1],
            s->matrix_input_gpio_mask[1], s->matrix_input_gpio_port[2],
            s->matrix_input_gpio_mask[2], s->matrix_input_sideband_mask);
    }
    return s->matrix_input_gpio ? g_strdup_printf("%x:%x:%x:%x:%x:%x:%x:%x:%x",
        s->matrix_input_address, s->matrix_input_presence_site,
        s->matrix_input_sense_site, s->matrix_input_gpio_port[0],
        s->matrix_input_gpio_mask[0], s->matrix_input_gpio_port[1],
        s->matrix_input_gpio_mask[1], s->matrix_input_gpio_port[2],
        s->matrix_input_gpio_mask[2]) : g_strdup("");
}
/* split-source-end: f199ba175526eb85 */
/* split-source: eadf2c52fe84e687 */


void msm5xxx_poc_set_matrix_gpio(Object *obj, const char *value,
                                       Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint64_t fields[10] = { 0 };
    const char *field = value;
    unsigned rows = 0;

    if (s->matrix_input_enabled || s->board_status_input_descriptor) {
        goto invalid;
    }
    for (unsigned i = 0; i < 9; i++) {
        const char *end;

        if (!field || !g_ascii_isxdigit(*field) ||
            qemu_strtou64(field, &end, 16, &fields[i]) < 0 ||
            fields[i] > UINT32_MAX ||
            (i == 8 ? (*end != 0 && *end != ':') : *end != ':')) {
            goto invalid;
        }
        field = end + (i != 8);
    }
    if (*field == ':') {
        const char *end;

        field++;
        if (!g_ascii_isxdigit(*field) ||
            qemu_strtou64(field, &end, 16, &fields[9]) < 0 || *end ||
            fields[9] > UINT8_MAX || (fields[9] & 0xf) ||
            (fields[9] && (fields[9] & (fields[9] - 1)))) {
            goto invalid;
        }
    }
    if (fields[0] < MSM5XXX_POC_MSM_BASE ||
        fields[0] >= MSM5XXX_POC_MSM_BASE + MSM5XXX_POC_MSM_SIZE ||
        fields[1] & 1 || fields[2] & 1 || fields[1] == fields[2] ||
        s->primary_nor_size < 2 || fields[1] > s->primary_nor_size - 2 ||
        fields[2] > s->primary_nor_size - 2) {
        goto invalid;
    }
    for (unsigned i = 0; i < 3; i++) {
        uint64_t address = fields[3 + 2 * i], mask = fields[4 + 2 * i];

        /* Six rows may all be on PORT0. Only trailing banks may be omitted. */
        if (i && !address && !mask) {
            continue;
        }
        if (i && !fields[4 + 2 * (i - 1)]) {
            goto invalid;
        }
        if (address < MSM5XXX_POC_MSM_BASE ||
            address >= MSM5XXX_POC_MSM_BASE + MSM5XXX_POC_MSM_SIZE ||
            address == fields[0] || !mask || mask > UINT8_MAX) {
            goto invalid;
        }
        for (unsigned j = 0; j < i; j++) {
            if (address == fields[3 + 2 * j]) {
                goto invalid;
            }
        }
        for (unsigned bits = mask; bits; bits &= bits - 1) {
            rows++;
        }
        if (s->board_status_input_enabled &&
            s->board_status_input_address == address) {
            goto invalid;
        }
    }
    if ((rows != 6 && rows != 7) || (s->board_status_input_enabled &&
        s->board_status_input_address == fields[0])) {
        goto invalid;
    }
    s->matrix_input_address = fields[0];
    s->matrix_input_presence_site = fields[1];
    s->matrix_input_sense_site = fields[2];
    for (unsigned i = 0; i < 3; i++) {
        s->matrix_input_gpio_port[i] = fields[3 + 2 * i];
        s->matrix_input_gpio_mask[i] = fields[4 + 2 * i];
    }
    s->matrix_input_gpio = true;
    s->matrix_input_rows = rows;
    s->matrix_input_no_key = 0xf;
    s->matrix_input_sideband_mask = fields[9];
    s->matrix_input_sense_bitmap = (1U << 14) | (1U << 13) |
        (1U << 11) | (1U << 7);
    s->matrix_input_host_enabled = true;
    s->matrix_input_enabled = true;
    return;

invalid:
    error_setg(errp, "matrix-gpio requires exclusive "
               "ADDRESS:PRESENCE_PC:ROW_PC:PORT0:MASK0:PORT1:MASK1:PORT2:MASK2"
               "[:SIDEBAND_MASK]");
}
/* split-source-end: eadf2c52fe84e687 */
/* split-source: 7e4238bca7bc3757 */


char *msm5xxx_poc_get_eeprom_gpio(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (!s->eeprom_gpio_enabled) {
        return g_strdup("");
    }
    return g_strdup_printf("%x:%x:%x:%x:%x:%x:%x", s->eeprom_gpio_base,
                           s->eeprom_data_offset, s->eeprom_data_mask,
                           s->eeprom_clock_offset, s->eeprom_clock_mask,
                           s->eeprom_direction_offset, s->eeprom_capacity);
}
/* split-source-end: 7e4238bca7bc3757 */
/* split-source: 166c3cb4f261fde7 */


void msm5xxx_poc_set_eeprom_gpio(Object *obj, const char *value,
                                         Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned base, data_offset, data_mask, clock_offset, clock_mask;
    unsigned direction_offset, capacity;
    char trailing;

    if (sscanf(value, "%x:%x:%x:%x:%x:%x:%x%c", &base, &data_offset,
               &data_mask, &clock_offset, &clock_mask, &direction_offset,
               &capacity, &trailing) != 7 ||
            base < MSM5XXX_POC_MSM_BASE ||
            base >= MSM5XXX_POC_MSM_BASE + MSM5XXX_POC_MSM_SIZE ||
            MSM5XXX_POC_EEPROM_GPIO_SIZE >
                MSM5XXX_POC_MSM_BASE + MSM5XXX_POC_MSM_SIZE - base ||
            data_offset >= MSM5XXX_POC_EEPROM_GPIO_SIZE ||
            clock_offset >= MSM5XXX_POC_EEPROM_GPIO_SIZE ||
            direction_offset >= MSM5XXX_POC_EEPROM_GPIO_SIZE ||
            !data_mask || data_mask > UINT8_MAX ||
            data_mask & (data_mask - 1) ||
            !clock_mask || clock_mask > UINT8_MAX ||
            clock_mask & (clock_mask - 1) ||
            capacity < 0x100 || capacity > 0x10000) {
        error_setg(
            errp,
            "eeprom-24lcxx-gpio must be "
            "BASE:DATA_OFF:DATA_MASK:CLOCK_OFF:CLOCK_MASK:DIR_OFF:CAPACITY"
        );
        return;
    }
    s->eeprom_gpio_base = base;
    s->eeprom_data_offset = data_offset;
    s->eeprom_data_mask = data_mask;
    s->eeprom_clock_offset = clock_offset;
    s->eeprom_clock_mask = clock_mask;
    s->eeprom_direction_offset = direction_offset;
    s->eeprom_capacity = capacity;
    s->eeprom_gpio_enabled = true;
}
/* split-source-end: 166c3cb4f261fde7 */

