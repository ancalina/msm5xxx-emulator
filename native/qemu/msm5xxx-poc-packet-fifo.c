#include "msm5xxx-poc-internal.h"

/* The chip has one packet FIFO. The two directions share an ASB word port. */
static struct {
    MemoryRegion port;
    QEMUTimer *drain;
    uint8_t idle, submitted;
    unsigned length, skip, staged;
    bool snapshot;
} fifo;

static void endpoint_drain(void *opaque)
{
    fifo.idle |= fifo.submitted;
    fifo.submitted = 0;
}

static uint64_t endpoint_read(void *opaque, uint32_t offset, unsigned size)
{
    uint64_t value = msm5xxx_poc_bank_ram_read(opaque, 0xc10 + offset, size);
    return offset ? value : (value & ~UINT64_C(0xf)) | fifo.idle;
}

static void endpoint_submit(void *opaque, uint32_t offset, uint64_t value, unsigned size)
{
    unsigned command = value & 0xff;
    msm5xxx_poc_bank_ram_write(opaque, 0xc24 + offset, value, size);
    if (offset || size != 2 || command >= 12) {
        return;
    }
    /* Three selectors per endpoint: reset, continuation, final packet. */
    unsigned bit = 1u << (command / 3);
    if (command % 3 == 0) {
        fifo.submitted &= ~bit;
        fifo.idle |= bit;
    } else {
        fifo.idle &= ~bit;
        fifo.submitted |= bit;
        /* shortcut: the sink releases local buffers on the next virtual
         * dispatch, use bus timing when a host is attached. No host IRQ. */
        timer_mod(fifo.drain, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL));
    }
}

static uint64_t packet_status_read(void *opaque, uint32_t offset, unsigned size)
{
    uint64_t result = msm5xxx_poc_bank_ram_read(opaque, 0xc44 + offset, size);

    /* Writes configure the FIFO, reads return independent counts. With
     * no attached peer there are no incoming bytes or active RX transfer.
     * Capturing that empty count completes within the command write. */
    for (unsigned i = 0; i < size; i++) {
        uint32_t at = offset + i;
        unsigned value;
        switch (at & ~3U) {
        case 0: value = fifo.staged; break;
        case 4: value = 0; break;
        case 8: value = fifo.snapshot ? 0x400 : 0; break;
        default: continue;
        }
        if (!(at & 2)) {
            result &= ~(UINT64_C(0xff) << (8 * i));
            result |= ((value >> (8 * (at & 1))) & 0xff) << (8 * i);
        }
    }
    return result;
}

static void packet_status_write(void *opaque, uint32_t offset, uint64_t value, unsigned size)
{
    msm5xxx_poc_bank_ram_write(opaque, 0xc44 + offset, value, size);
    if (offset == 4 && size == 2) {
        fifo.length = value & 0xff;
        fifo.skip = (value >> 8) & 3;
        fifo.staged = 0;
    }
}

static void packet_command_write(void *opaque, uint32_t offset, uint64_t value, unsigned size)
{
    msm5xxx_poc_bank_ram_write(opaque, 0xc5c + offset, value, size);
    if (value == 4 || value == 8) {
        fifo.snapshot = value == 4;
    }
}

static uint64_t packet_port_read(void *opaque, hwaddr offset, unsigned size)
{
    return 0; /* RX empty */
}

static void packet_port_write(void *opaque, hwaddr offset, uint64_t value, unsigned size)
{
    if (fifo.length && !offset && size == 4) {
        fifo.staged += 4 - fifo.skip;
        fifo.skip = 0;
        /* shortcut: drain complete packets synchronously to an unattached
         * sink, add backpressure when a peer consumes the data. */
        if (fifo.staged >= fifo.length) {
            fifo.staged = fifo.length = 0;
        }
    }
}

static const MemoryRegionOps packet_port_ops = {
    .read = packet_port_read,
    .write = packet_port_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
};

static void packet_fifo_init(MSM5xxxPOCMachineState *s)
{
    const MSM5xxxPOCChipLayout *layout = s->chip_layout;
    if (!layout || !layout->uart.has_base || !layout->irq.has_base ||
        !((layout->uart.base == 0x03000f0c && layout->irq.base == 0x03000c80) ||
          (layout->uart.base == 0x030007ac && layout->irq.base == 0x03000fb0))) {
        return;
    }
    const MSM5xxxPOCBankRangeDesc endpoints = {
        .offset = 0xc10, .size = 2, .name = "packet-fifo.endpoints",
        .read = endpoint_read, .opaque = s,
    };
    const MSM5xxxPOCBankRangeDesc submit = {
        .offset = 0xc24, .size = 2, .name = "packet-fifo.submit",
        .write = endpoint_submit, .opaque = s,
    };
    const MSM5xxxPOCBankRangeDesc counts = {
        .offset = 0xc44, .size = 10, .name = "packet-fifo.counts",
        .read = packet_status_read, .write = packet_status_write, .opaque = s,
    };
    const MSM5xxxPOCBankRangeDesc command = {
        .offset = 0xc5c, .size = 1, .name = "packet-fifo.command",
        .write = packet_command_write, .opaque = s,
    };
    msm5xxx_poc_bank_register(s, &counts);
    msm5xxx_poc_bank_register(s, &command);
    msm5xxx_poc_bank_register(s, &endpoints);
    msm5xxx_poc_bank_register(s, &submit);
    fifo.drain = timer_new_ns(QEMU_CLOCK_VIRTUAL, endpoint_drain, NULL);
    memory_region_init_io(&fifo.port, OBJECT(s), &packet_port_ops, s,
                          "packet-fifo.data", 4);
    memory_region_add_subregion_overlap(get_system_memory(), 0x04800100,
                                        &fifo.port, 1);
}

static void packet_fifo_reset(MSM5xxxPOCMachineState *s)
{
    fifo.length = fifo.skip = fifo.staged = 0;
    fifo.snapshot = false;
    fifo.idle = fifo.submitted = 0;
    if (fifo.drain) {
        timer_del(fifo.drain);
    }
}

static void packet_fifo_finalize(MSM5xxxPOCMachineState *s)
{
    if (fifo.drain) {
        timer_free(fifo.drain);
        fifo.drain = NULL;
    }
}

static MSM5xxxPOCBlock packet_fifo_block = {
    .name = "packet-fifo",
    .init = packet_fifo_init,
    .reset = packet_fifo_reset,
    .finalize = packet_fifo_finalize,
};
MSM5XXX_POC_BLOCK(packet_fifo_block)
