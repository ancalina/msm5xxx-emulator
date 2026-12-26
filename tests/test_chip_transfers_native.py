"""Synthetic register bank and ASB transfers without a guest."""
from pathlib import Path
import subprocess
import tempfile
import unittest


class ChipTransferTests(unittest.TestCase):
    def test_packet_and_serial_transfers(self):
        root = Path(__file__).resolve().parents[1] / 'native/qemu'
        source = ''.join((root / f'msm5xxx-poc-{name}.c').read_text()
                         for name in ('packet-fifo', 'serial-bus', 'nand-port'))
        harness = r'''
#include "msm5xxx-poc-blocks.h"
#include "msm5xxx-boot-nand.h"
#include "msm5xxx-timer-irq.h"
#include <assert.h>
#include <string.h>
typedef struct MSM5xxxPOCMachineState {
    MSM5xxxPOCChipLayout *chip_layout;
    uint8_t ram[0x1000];
    bool a80_timer_enabled;
    MSM5xxxTimerIRQ a80_irq;
} MSM5xxxPOCMachineState;
typedef uint64_t hwaddr;
typedef int MemoryRegion;
typedef struct { MemoryRegion *mr; } MemoryRegionSection;
static MemoryRegionSection mapped_section;
static int synced;
#define memory_region_find(...) mapped_section
#define memory_region_unref(mr) ((void)(mr))
#define memory_region_add_subregion(...)
static void msm5xxx_poc_a80_sync(MSM5xxxPOCMachineState *s) { synced++; }
typedef struct {
    uint64_t (*read)(void *, hwaddr, unsigned);
    void (*write)(void *, hwaddr, uint64_t, unsigned);
    int endianness;
    struct { int min_access_size, max_access_size; } valid;
} MemoryRegionOps;
#define DEVICE_LITTLE_ENDIAN 0
#define memory_region_init_io(...)
#define memory_region_add_subregion_overlap(...)
typedef struct { void (*fn)(void *); bool armed; } QEMUTimer;
static QEMUTimer timer;
#define QEMU_CLOCK_VIRTUAL 0
#define qemu_clock_get_ns(c) 0
#define timer_new_ns(clock, cb, obj) (timer.fn = cb, &timer)
#define timer_mod(t, n) ((t)->armed = true)
#define timer_del(t) ((t)->armed = false)
#define timer_free(t) timer_del(t)
typedef struct { bool busy, ack; int sent, nack, next; } I2CBus;
static I2CBus bus;
#define i2c_init_bus(parent, name) (&bus)
static bool i2c_bus_busy(I2CBus *b) { return b->busy; }
static void i2c_end_transfer(I2CBus *b) { b->busy = false; }
static void i2c_nack(I2CBus *b) { b->nack++; }
static int i2c_start_transfer(I2CBus *b, uint8_t addr, bool read)
{
    return !(b->busy = b->ack && addr == 0x35);
}
static int i2c_send(I2CBus *b, uint8_t data) { b->sent = data; return !b->ack; }
static uint8_t i2c_recv(I2CBus *b) { return ++b->next; }
static MSM5xxxPOCBankRangeDesc bank[4];
static unsigned count;
void msm5xxx_poc_block_register(MSM5xxxPOCBlock *block) {}
void msm5xxx_poc_bank_register(MSM5xxxPOCMachineState *s, const MSM5xxxPOCBankRangeDesc *d)
{
    assert(count < 4);
    bank[count++] = *d;
}
uint64_t msm5xxx_poc_bank_ram_read(MSM5xxxPOCMachineState *s, uint32_t at, unsigned n)
{
    uint64_t result = 0;
    memcpy(&result, &s->ram[at], n);
    return result;
}
void msm5xxx_poc_bank_ram_write(MSM5xxxPOCMachineState *s, uint32_t at, uint64_t v, unsigned n)
{
    memcpy(&s->ram[at], &v, n);
}
''' + source.replace('#include "msm5xxx-poc-internal.h"', '') + r'''
int main(void)
{
    MSM5xxxPOCChipLayout layout = {0};
    MSM5xxxPOCMachineState s = { .chip_layout = &layout };
    layout.uart.has_base = layout.irq.has_base = true;
    layout.uart.base = 0x030007ac;
    layout.irq.base = 0x03000c40;
    packet_fifo_block.init(&s);
    assert(!count);
    layout.irq.base = 0x03000fb0;
    packet_fifo_block.init(&s);
    assert(count == 4);
    packet_fifo_block.finalize(&s);
    count = 0;
    layout.uart.base = 0x03000f0c;
    layout.irq.base = 0x03000c80;
    packet_fifo_block.init(&s);
    assert(count == 4 && bank[0].offset == 0xc44 && bank[1].offset == 0xc5c);
    bank[0].write(&s, 8, 0xffff, 2);
    assert(!bank[0].read(&s, 8, 2));
    bank[1].write(&s, 0, 4, 1);
    assert(bank[0].read(&s, 8, 2) == 0x400);
    assert(bank[0].read(&s, 9, 1) == 4);
    bank[1].write(&s, 0, 8, 1);
    assert(!bank[0].read(&s, 8, 2));
    bank[0].write(&s, 0, 0xabcd0123, 4);
    assert(bank[0].read(&s, 0, 4) == 0xabcd0000);
    bank[0].write(&s, 4, 0x0207, 2);
    assert(!bank[0].read(&s, 4, 2));
    packet_port_ops.write(&s, 0, 0, 4);
    assert(bank[0].read(&s, 0, 2) == 2);
    packet_port_ops.write(&s, 0, 0, 4);
    assert(bank[0].read(&s, 0, 2) == 6);
    packet_port_ops.write(&s, 0, 0, 4);
    assert(!bank[0].read(&s, 0, 2));
    bank[1].write(&s, 0, 4, 1);
    assert(bank[2].offset == 0xc10 && bank[3].offset == 0xc24);
    s.ram[0xc10] = 0xff;
    assert(bank[2].read(&s, 0, 2) == 0xf0);
    for (int n = 0; n < 4; n++) bank[3].write(&s, 0, 3 * n, 2);
    assert(bank[2].read(&s, 0, 1) == 0xff);
    bank[3].write(&s, 0, 0x1002, 2);
    bank[3].write(&s, 0, 0x4007, 2);
    bank[3].write(&s, 0, 0x400c, 2);
    assert(timer.armed && bank[2].read(&s, 0, 1) == 0xfa);
    timer.fn(NULL);
    assert(bank[2].read(&s, 0, 1) == 0xff);
    bank[3].write(&s, 0, 0x400b, 2);
    packet_fifo_block.reset(&s);
    assert(!timer.armed && bank[2].read(&s, 0, 1) == 0xf0);
    packet_fifo_block.finalize(&s);
    assert(!bank[0].read(&s, 8, 2));
    chip_i2c_block.init(&s);
    assert(!chip_i2c.bus);
    layout.uart.base = 0x03000b0c;
    layout.irq.base = 0x03000a80;
    chip_i2c_block.init(&s);
    chip_i2c_ops.write(&s, 4, 0x55aa, 2);
    assert(chip_i2c_ops.read(&s, 4, 2) == 0x55aa);
    chip_i2c_ops.write(&s, 0, 0x16b, 2);
    assert(chip_i2c_ops.read(&s, 8, 2) == 0x2000 && !bus.busy);
    assert(!chip_i2c_ops.read(&s, 16, 1) && !bus.next);
    bus.ack = true;
    chip_i2c_ops.write(&s, 0, 0x16a, 2);
    assert(chip_i2c_ops.read(&s, 8, 2) == 0x400 && bus.busy);
    chip_i2c_ops.write(&s, 0, 0x2a5, 2);
    assert(!bus.busy && bus.sent == 0xa5);
    chip_i2c_ops.write(&s, 0, 0x16b, 2);
    assert(chip_i2c_ops.read(&s, 8, 2) == 0x1802);
    assert(chip_i2c_ops.read(&s, 16, 1) == 1);
    chip_i2c_ops.write(&s, 0, 0x200, 2);
    assert(chip_i2c_ops.read(&s, 16, 1) == 2);
    assert(!bus.busy && bus.nack == 1 && !chip_i2c_ops.read(&s, 8, 2));
    chip_i2c_ops.write(&s, 0, 0x16b, 2);
    chip_i2c_block.reset(&s);
    assert(!bus.busy && !chip_i2c_ops.read(&s, 8, 2));

    mapped_section.mr = &nand_port.window;
    nand_port_block.init(&s);
    assert(!nand_port.controller.completion_mask);
    mapped_section.mr = NULL;
    nand_port_block.init(&s);
    nand_port_block.reset(&s);
    assert(!nand_pending_ops.read(&s, 0, 1));
    nand_port_ops.write(&s, 0x304, 0, 4);
    assert(!nand_pending_ops.read(&s, 0, 1));
    for (int cmd = 1; cmd <= 7; cmd++) {
        nand_port_ops.write(&s, 0x300, cmd, 4);
        unsigned mask = cmd == 3 || cmd == 4 ? 12 : 4;
        assert(nand_pending_ops.read(&s, 0, 1) == mask);
        if (cmd <= 4) assert(nand_port_ops.read(&s, 0x308, 4) & 0x80);
        nand_pending_ops.write(&s, 0, 4, 1);
        assert(nand_pending_ops.read(&s, 0, 1) == (mask & 8));
        nand_pending_ops.write(&s, 0, 8, 1);
    }
    assert(!synced);
    s.a80_timer_enabled = true;
    s.a80_irq.pending[1] = 0x40;
    nand_port_ops.write(&s, 0x300, 3, 4);
    assert(synced == 1 && s.a80_irq.pending[1] == 0x4c);
    nand_port_block.reset(&s);
    assert(s.a80_irq.pending[1] == 0x40);
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / 'test.c').write_text(harness)
            subprocess.run(['cc', '-std=c11', '-I', str(root), str(path / 'test.c'),
                            str(root / 'msm5xxx-boot-nand.c'), '-o', str(path / 'test')], check=True)
            subprocess.run([str(path / 'test')], check=True)
