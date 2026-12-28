"""Exercise the on-chip interrupt controller with synthetic register traffic."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest


class IrqControllerNativeTests(unittest.TestCase):
    def test_mask_ack_and_virtual_tick(self):
        root = Path(__file__).resolve().parents[1] / 'native/qemu'
        harness = r'''
#include <assert.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define MSM5XXX_POC_INTERNAL_H
#define NANOSECONDS_PER_SECOND 1000000000ULL
#define QEMU_CLOCK_VIRTUAL 0
#define MIN(a,b) ((a)<(b)?(a):(b))
#define DEVICE_LITTLE_ENDIAN 0
#define OBJECT(p) ((Object *)(p))
#define MSM5XXX_POC_MACHINE(p) ((MSM5xxxPOCMachineState *)(p))
#define MSM5XXX_POC_BLOCK(x)
typedef uint64_t hwaddr;
typedef struct {} Object;
typedef struct {} ObjectClass;
typedef struct {} Error;
typedef struct { uint8_t bytes[0x1000]; int size; } MemoryRegion;
typedef struct { void *cpu; MemoryRegion msm; int *cpu_irq, *cpu_fiq; bool irq_level, rex_irq_level, a80_irq_level, boot_events_irq_level; uint16_t rex_irq_pending[3], rex_irq_mask; uint8_t rex_irq_backing[0x50], rex_irq_bank_count; uint32_t rex_irq_status_address, rex_irq_enable_address, rex_irq_arm_address, rex_irq_controller_size; bool rex_irq_enabled, rex_irq_c80; struct QEMUTimer *rex_irq_timer; bool rex_irq_armed, rex_irq_route_active, ma3_gpio_irq_configured, ma5_irq_configured, ma5_irq_qualified, ma5_irq_level, gpio_input_edge_irq_enabled; } MSM5xxxPOCMachineState;
typedef struct QEMUTimer { int64_t deadline; void (*cb)(void *); } QEMUTimer;
typedef struct { uint64_t (*read)(void *, hwaddr, unsigned); void (*write)(void *, hwaddr, uint64_t, unsigned); int endianness; struct { int min_access_size, max_access_size; } valid, impl; } MemoryRegionOps;
typedef struct { const char *name; void (*class_init)(ObjectClass *); void (*init)(MSM5xxxPOCMachineState *); void (*reset)(MSM5xxxPOCMachineState *); void (*finalize)(MSM5xxxPOCMachineState *); } MSM5xxxPOCBlock;
static int64_t now;
static int64_t qemu_clock_get_ns(int clock) { return now; }
static void qemu_set_irq(int *line, int level) { *line = level; }
static char *g_strdup(const char *s) { return strdup(s); }
static char *g_strdup_printf(const char *fmt, ...) { va_list ap; char b[100]; va_start(ap, fmt); vsnprintf(b, sizeof(b), fmt, ap); va_end(ap); return strdup(b); }
static void error_setg(Error **p, const char *message) { static Error e; *p = &e; }
static QEMUTimer timer;
static QEMUTimer *timer_new_ns(int clock, void (*cb)(void *), void *opaque) { timer.cb = cb; return &timer; }
static void timer_mod(QEMUTimer *t, int64_t deadline) { t->deadline = deadline; }
static void timer_del(QEMUTimer *t) { t->deadline = -1; }
static void timer_free(QEMUTimer *t) { t->deadline = -2; }
static void *get_system_memory(void) { return NULL; }
static void *memory_region_get_ram_ptr(MemoryRegion *m) { return m->bytes; }
static void memory_region_init_io(MemoryRegion *m, void *o, const MemoryRegionOps *ops, void *opaque, const char *name, int size) { m->size=size; }
static void memory_region_add_subregion_overlap(void *m, uint64_t address, MemoryRegion *region, int priority) {}
static void object_class_property_add_str(ObjectClass *oc, const char *name, char *(*get)(Object *, Error **), void (*set)(Object *, const char *, Error **)) {}
static uint64_t msm5xxx_poc_ma3_gpio_irq_read(MSM5xxxPOCMachineState *s, hwaddr a, unsigned n) { abort(); }
static uint64_t msm5xxx_poc_ma5_irq_read(MSM5xxxPOCMachineState *s, hwaddr a, unsigned n) { abort(); }
static void msm5xxx_poc_ma3_gpio_irq_write(MSM5xxxPOCMachineState *s, hwaddr a, uint64_t v, unsigned n) { abort(); }
static void msm5xxx_poc_ma5_irq_write(MSM5xxxPOCMachineState *s, hwaddr a, uint64_t v, unsigned n) { abort(); }
static uint64_t msm5xxx_poc_backing_read(const uint8_t *b, hwaddr off, unsigned n) { uint64_t v=0; for (unsigned i=0; i<n; i++) v |= (uint64_t)b[off+i] << (8*i); return v; }
static void msm5xxx_poc_backing_write(uint8_t *b, hwaddr off, uint64_t v, unsigned n) { for (unsigned i=0; i<n; i++) b[off+i]=v >> (8*i); }
''' + f'\n#include "{root / "msm5xxx-irq.c"}"\n#include "{root / "msm5xxx-poc-irq-controller.c"}"\n' + r'''
int main(int argc, char **argv) {
    int irq=0, fiq=0; Error *error=NULL;
    MSM5xxxPOCMachineState m={.cpu_irq=&irq, .cpu_fiq=&fiq};
    chip_irq_set_layout(OBJECT(&m), argv[1], &error);
    assert(!error); chip_irq_init(&m); chip_irq_reset(&m);
    assert(chip_irq.registers.size == m.rex_irq_controller_size);
    if (chip_irq.base == 0x03000620)
        assert(chip_irq.base + chip_irq.registers.size <= 0x03000660);
    unsigned enable = chip_irq.base == 0x03000620 ? 8 : 0x14;
    chip_irq_timer_write(NULL, 0, 2, 1);
    assert(timer.deadline == 5000000);
    if (chip_irq.timer_address == 0x030006e0) {
        now=2500000; assert(chip_irq_timer_read(NULL, 0, 1) == 48);
        now=5000000; assert(chip_irq_timer_read(NULL, 0, 1) == 96);
    }
    now=5000000; timer.cb(NULL);
    assert(timer.deadline == 10000000);
    assert(chip_irq_read(NULL, 0, 2) == 0x200 && !irq);
    assert(chip_irq_read(NULL, 0, 2) == 0x200);
    if (chip_irq.timer_address == 0x030006e0) {
        now=10000000; assert(chip_irq_timer_read(NULL, 0, 1) == 192);
        timer.cb(NULL); assert(timer.deadline == 15000000);
        now=15000000; assert(chip_irq_timer_read(NULL, 0, 1) == 32);
        timer.cb(NULL); assert(timer.deadline == 20000000);
    }
    if (chip_irq.base == 0x03000620) {
        chip_irq_write(NULL, 0x18, 0x200, 2); assert(fiq);
        chip_irq_write(NULL, 0x18, 0, 2); assert(!fiq);
    }
    chip_irq_write(NULL, enable, 0x200, 2); assert(irq);
    chip_irq_write(NULL, 1, 2, 1); assert(!irq && !chip_irq_read(NULL, 0, 2));
    msm5xxx_poc_chip_irq_set_level(1, 0x20, true);
    chip_irq_write(NULL, enable + 4, 0x20, 2); assert(irq);
    chip_irq_write(NULL, 4, 0x20, 2); assert(irq);
    msm5xxx_poc_chip_irq_set_level(1, 0x20, false);
    chip_irq_write(NULL, 4, 0x20, 2); assert(!irq);
    m.rex_irq_pending[1] |= 0x20;
    msm5xxx_poc_chip_irq_merge_legacy(); assert(irq);
    chip_irq_write(NULL, 4, 0x20, 2); assert(!irq && !m.rex_irq_pending[1]);
    if (chip_irq.banks == 3) {
        msm5xxx_poc_chip_irq_set_level(2, 4, true);
        chip_irq_write(NULL, 0x44, 4, 2); assert(irq && chip_irq_read(NULL, 0x30, 2) == 4);
        msm5xxx_poc_chip_irq_set_level(2, 4, false);
        chip_irq_write(NULL, 0x4c, 4, 2); assert(!irq && !chip_irq_read(NULL, 0x30, 2));
    }
    msm5xxx_poc_chip_irq_ma3_level(true); assert(!irq);
    const char *bad[] = {"", "1", "2:2", "1:0", "1:3", "1:10000", "1:2:0"};
    for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        error = NULL; chip_irq_set_ma3_line(OBJECT(&m), bad[i], &error); assert(error);
    }
    error = NULL; chip_irq_set_ma3_line(OBJECT(&m), "1:2", &error); assert(!error);
    chip_irq_write(NULL, enable + 4, 2, 2); assert(!irq);
    msm5xxx_poc_chip_irq_ma3_level(true); assert(irq);
    chip_irq_write(NULL, 4, 2, 2); assert(irq);
    msm5xxx_poc_chip_irq_ma3_level(false);
    chip_irq_write(NULL, 4, 2, 2); assert(!irq);
    chip_irq_timer_write(NULL, 0, 0, 1); assert(timer.deadline == -1);
    chip_irq_reset(&m); assert(!irq && !fiq); chip_irq_finalize(&m);
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'test.c'
            exe = Path(directory) / 'test'
            source.write_text(harness)
            subprocess.run(['cc', '-std=gnu11', str(source), '-o', str(exe)], check=True)
            for layout in ('3000620:2', '3000fb0:2', '3000c80:2', '3000c80:3'):
                with self.subTest(layout=layout):
                    subprocess.run([str(exe), layout], check=True)


@unittest.skipUnless(os.environ.get('MSM5XXX_CHIP_QEMU'), 'native chip QEMU not supplied')
class IrqControllerGuestTests(unittest.TestCase):
    def test_masked_tick_latches_and_acknowledges(self):
        import json
        import socket
        import struct
        import time

        for base, banks, control in ((0x03000620, 2, 0x030006e0),
                                     (0x03000fb0, 2, 0x030006e0),
                                     (0x03000c80, 2, 0x030007a0),
                                     (0x03000c80, 3, 0x030007a0)):
            with self.subTest(base=base, banks=banks), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                program = root / 'program.bin'
                # Finish after more than 5 ms of synthetic instruction time.
                words = (0xe59f0014, 0xe59f2014, 0xe2500001, 0x1afffffd,
                         0xe3a01001, 0xe5c21000, 0xeafffffe, 0x40000, 0x14000200)
                program.write_bytes(struct.pack('<9I', *words))
                with (root / 'qemu.log').open('w') as log:
                    process = subprocess.Popen([
                        os.environ['MSM5XXX_CHIP_QEMU'], '-S', '-nographic',
                        '-monitor', 'none', '-serial', 'none', '-m', '8M',
                        '-M', f'msm5xxx-poc,memory-profile=1000000:14000000:147ffffc,chip-irq-controller={base:x}:{banks}',
                        '-icount', 'shift=6,align=off,sleep=off',
                        '-device', f'loader,file={program},addr=0,force-raw=on',
                        '-qtest', f'unix:{root / "qtest"},server=on,wait=off',
                        '-qmp', f'unix:{root / "qmp"},server=on,wait=off',
                    ], stdin=subprocess.DEVNULL, stdout=log, stderr=log)
                    sockets = []
                    monitor = None

                    def connect(name):
                        while True:
                            sock = socket.socket(socket.AF_UNIX)
                            try:
                                sock.connect(str(root / name))
                                sockets.append(sock)
                                return sock.makefile('rwb', buffering=0)
                            except OSError:
                                sock.close()
                                if process.poll() is not None:
                                    self.fail((root / 'qemu.log').read_text()[-2000:])
                                time.sleep(.05)

                    try:
                        monitor = connect('qmp')
                        monitor.readline()
                        channel = connect('qtest')

                        def qmp(command):
                            monitor.write(json.dumps({'execute': command}).encode() + b'\n')
                            while True:
                                result = json.loads(monitor.readline())
                                if 'event' not in result:
                                    self.assertNotIn('error', result)
                                    return

                        def qtest(command):
                            channel.write(command.encode() + b'\n')
                            result = channel.readline().decode().split()
                            self.assertEqual(result[0], 'OK', result)
                            return int(result[1], 0) if len(result) > 1 else None

                        qmp('qmp_capabilities')
                        qtest(f'writeb {control:#x} 0x02')
                        qmp('cont')
                        while not (qtest(f'readw {base:#x}') & 0x200):
                            if qtest('readb 0x14000200'):
                                self.fail('guest completed more than 5 ms without a tick')
                            if process.poll() is not None:
                                self.fail('guest exited before the tick')
                            time.sleep(.01)
                        qmp('stop')
                        self.assertEqual(qtest(f'readw {base:#x}') & 0x200, 0x200)
                        self.assertEqual(qtest(f'readw {base:#x}') & 0x200, 0x200)
                        qtest(f'writeb {base + 1:#x} 0x02')
                        self.assertEqual(qtest(f'readw {base:#x}') & 0x200, 0)
                        qmp('quit')
                        process.wait()
                    finally:
                        if process.poll() is None and monitor is not None:
                            monitor.write(b'{"execute":"quit"}\n')
                            process.wait()
                        for sock in sockets:
                            sock.close()
