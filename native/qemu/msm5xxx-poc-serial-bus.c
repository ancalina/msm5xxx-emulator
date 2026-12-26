#include "msm5xxx-poc-internal.h"

/* The address byte includes the direction. The next two bits mark a start
 * and a final byte respectively. The two CPU waiters return failure for
 * state 1 in bits 15:13, independently of the detailed fault flags. */
static struct {
    MemoryRegion region;
    I2CBus *bus;
    uint16_t status;
    uint8_t data;
    bool last;
} chip_i2c;

enum {
    CHIP_I2C_ADDRESS = 0x100,
    CHIP_I2C_LAST = 0x200,
    CHIP_I2C_WRITING = 0x400,
    CHIP_I2C_READING = 0x1800,
    CHIP_I2C_FAILURE = 0x2000,
    CHIP_I2C_RX_FULL = 2,
};

static void chip_i2c_end(uint16_t status)
{
    if (i2c_bus_busy(chip_i2c.bus)) {
        i2c_end_transfer(chip_i2c.bus);
    }
    chip_i2c.status = status;
    chip_i2c.last = false;
}

static void chip_i2c_receive(void)
{
    chip_i2c.data = i2c_recv(chip_i2c.bus);
    chip_i2c.status = CHIP_I2C_READING | CHIP_I2C_RX_FULL;
}

static void chip_i2c_command(uint16_t word)
{
    uint8_t data = word;

    /* shortcut: synchronous byte transfers, add clock divider timing when
     * a consumer depends on a nonzero write-buffer residence time. */
    if (word & CHIP_I2C_ADDRESS) {
        bool read = data & 1;
        chip_i2c.last = false;
        if (i2c_start_transfer(chip_i2c.bus, data >> 1, read)) {
            chip_i2c_end(CHIP_I2C_FAILURE);
        } else if (read) {
            chip_i2c_receive();
        } else {
            chip_i2c.status = CHIP_I2C_WRITING;
        }
    } else if (chip_i2c.status & CHIP_I2C_RX_FULL) {
        chip_i2c.last = word & CHIP_I2C_LAST;
    } else if (chip_i2c.status != CHIP_I2C_WRITING ||
               i2c_send(chip_i2c.bus, data)) {
        chip_i2c_end(CHIP_I2C_FAILURE);
    } else if (word & CHIP_I2C_LAST) {
        chip_i2c_end(0);
    }
}

static uint64_t chip_i2c_read(void *opaque, hwaddr offset, unsigned size)
{
    if (offset == 8 && size == 2) {
        return chip_i2c.status;
    }
    if (offset == 16 && size == 1) {
        if (!(chip_i2c.status & CHIP_I2C_RX_FULL)) {
            return 0;
        }
        uint8_t data = chip_i2c.data;
        if (chip_i2c.last) {
            i2c_nack(chip_i2c.bus);
            chip_i2c_end(0);
        } else {
            chip_i2c_receive();
        }
        return data;
    }
    return msm5xxx_poc_bank_ram_read(opaque, 0xa30 + offset, size);
}

static void chip_i2c_write(void *opaque, hwaddr offset, uint64_t value, unsigned size)
{
    if (offset == 0 && size == 2) {
        chip_i2c_command(value);
    } else {
        msm5xxx_poc_bank_ram_write(opaque, 0xa30 + offset, value, size);
    }
}

static const MemoryRegionOps chip_i2c_ops = {
    .read = chip_i2c_read,
    .write = chip_i2c_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
};

static void chip_i2c_init(MSM5xxxPOCMachineState *s)
{
    const MSM5xxxPOCChipLayout *layout = s->chip_layout;
    if (!layout || !layout->uart.has_base || layout->uart.base != 0x03000b0c ||
        !layout->irq.has_base || layout->irq.base != 0x03000a80) {
        return;
    }
    chip_i2c.bus = i2c_init_bus(DEVICE(s->cpu), "chip-i2c");
    memory_region_init_io(&chip_i2c.region, OBJECT(s), &chip_i2c_ops, s,
                          "chip-i2c", 0x11);
    memory_region_add_subregion_overlap(get_system_memory(), 0x03000a30,
                                        &chip_i2c.region, 1);
}

static void chip_i2c_reset(MSM5xxxPOCMachineState *s)
{
    if (chip_i2c.bus) {
        chip_i2c_end(0);
    }
}

static MSM5xxxPOCBlock chip_i2c_block = {
    .name = "chip-i2c",
    .init = chip_i2c_init,
    .reset = chip_i2c_reset,
};
MSM5XXX_POC_BLOCK(chip_i2c_block)
