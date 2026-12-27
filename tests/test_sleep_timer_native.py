"""Exercise the chip sleep timer with synthetic virtual time."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class SleepTimerNativeTests(unittest.TestCase):
    def test_pause_resume_and_counter(self):
        source = Path(__file__).resolve().parents[1] / 'native/qemu/msm5xxx-poc-sleep-timer.c'
        harness = r'''
#include <assert.h>
#include <ctype.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#define MSM5XXX_POC_INTERNAL_H
#define qatomic_set(p, v) (*(p) = (v))
#define qatomic_read(p) (*(p))
#define g_ascii_isdigit(c) isdigit((unsigned char)(c))
#define NANOSECONDS_PER_SECOND 1000000000ULL
#define QEMU_CLOCK_VIRTUAL 0
#define DEVICE_LITTLE_ENDIAN 0
#define ICOUNT_PRECISE 1
#define CPU(p) (p)
#define OBJECT(p) ((Object *)(p))
#define MSM5XXX_POC_MACHINE(p) ((MSM5xxxPOCMachineState *)(p))
#define MSM5XXX_POC_BLOCK(x)
typedef uint64_t hwaddr;
typedef struct {} Object;
typedef struct {} ObjectClass;
typedef struct {} Error;
typedef struct {} MemoryRegion;
typedef struct { bool clock_stopped; int halted; int exited; int kicked; } CPUState;
typedef struct { CPUState *cpu; bool board_revision_enabled; uint32_t board_revision_address; void *watchdog_timer; uint32_t watchdog_register;
               bool legacy_cdma, tx_fifo_enabled; MemoryRegion msm; } MSM5xxxPOCMachineState;
static uint8_t backing[0x800];
static void *memory_region_get_ram_ptr(MemoryRegion *mr) { return backing; }
typedef struct { int64_t deadline; void (*cb)(void *); } QEMUTimer;
typedef struct {
    uint64_t (*read)(void *, hwaddr, unsigned);
    void (*write)(void *, hwaddr, uint64_t, unsigned);
    int endianness;
    struct { int min_access_size, max_access_size; } valid, impl;
} MemoryRegionOps;
typedef struct { const char *name; void (*class_init)(ObjectClass *); void (*init)(MSM5xxxPOCMachineState *); void (*reset)(MSM5xxxPOCMachineState *); void (*finalize)(MSM5xxxPOCMachineState *); } MSM5xxxPOCBlock;
static unsigned watchdog_writes;
static void watchdog_write(void *s, hwaddr offset, uint64_t value, unsigned size) {
    assert(!offset && value == 99 && size == 1); watchdog_writes++;
}
static const MemoryRegionOps msm5xxx_poc_watchdog_ops = { .write = watchdog_write };
static int64_t now;
static bool advance;
static bool icount_try_pause_ns(CPUState *cpu, int64_t ns) {
    if (!advance) return false;
    now += ns;
    return true;
}
static int64_t qemu_clock_get_ns(int clock) { return now; }
static void cpu_exit(CPUState *cpu) { cpu->exited++; }
static void qemu_cpu_kick(CPUState *cpu) { cpu->kicked++; }
static int icount_enabled(void) { return ICOUNT_PRECISE; }
static void error_report(const char *msg) { abort(); }
static char *g_strdup_printf(const char *format, unsigned v) { char b[64]; snprintf(b,sizeof(b),format,v); return strdup(b); }
static int qemu_strtou64(const char *value, const char **end, int base, uint64_t *out) { char *p; *out = strtoull(value, &p, base); *end = p; return 0; }
static void error_setg(Error **error, const char *msg) { static Error value; *error = &value; }
static QEMUTimer timer;
static QEMUTimer *timer_new_ns(int clock, void (*cb)(void *), void *opaque) { timer.cb = cb; return &timer; }
static void timer_mod(QEMUTimer *t, int64_t deadline) { t->deadline = deadline; }
static void timer_del(QEMUTimer *t) { t->deadline = -1; }
static void timer_free(QEMUTimer *t) { t->deadline = -2; }
static void *get_system_memory(void) { return NULL; }
static void memory_region_init_io(MemoryRegion *m, void *o, const MemoryRegionOps *ops, void *opaque, const char *name, int size) {}
static int counter_priority;
static void memory_region_add_subregion_overlap(void *m, uint64_t address, MemoryRegion *region, int priority) {
    if (address == 0x03000740) counter_priority = priority;
}
static void object_class_property_add_bool(ObjectClass *oc, const char *name, bool (*get)(Object *, Error **), void (*set)(Object *, bool, Error **)) {}
static void object_class_property_add_str(ObjectClass *oc, const char *name, char *(*get)(Object *, Error **), void (*set)(Object *, const char *, Error **)) {}
''' + f'\n#include "{source}"\n' + r'''
int main(int argc, char **argv) {
    uint64_t quantum = strtoull(argv[2], NULL, 10);
    CPUState cpu = {0}; MSM5xxxPOCMachineState machine = {0};
    Error *error = NULL;
    sleep_timer_set_clock(OBJECT(&machine), "0", &error);
    assert(error && !sleep_timer.external_hz);
    error = NULL;
    sleep_timer_set_clock(OBJECT(&machine), "20000000x", &error);
    assert(error && !sleep_timer.external_hz);
    error = NULL;
    sleep_timer_set_clock(OBJECT(&machine), argv[1], &error);
    assert(!error && sleep_timer.external_hz == strtoull(argv[1], NULL, 10));
    machine.cpu = &cpu;
    bool shared_watchdog = argv[3][0] == '1';
    if (shared_watchdog) {
        machine.watchdog_timer = &timer; machine.watchdog_register = 0x03000740;
    }
    sleep_timer.pause_enabled = sleep_timer.counter_enabled = true;
    sleep_timer_init(&machine); sleep_timer_reset(&machine);
    assert(counter_priority == (shared_watchdog ? 5 : 2));
    set_pause(OBJECT(&machine), false, &error);
    assert(error && sleep_timer.pause_enabled);
    error = NULL;
    sleep_timer_set_clock(OBJECT(&machine), "1", &error);
    assert(error && sleep_timer.external_hz == strtoull(argv[1], NULL, 10));
    assert(counter_read(NULL, 0, 1) == 0);
    assert(pause_read(NULL, 0, 4) == 0);
    sleep_timer.reset_cause = 0x1000;
    assert(pause_read(NULL, 0, 4) == 0x1000);
    assert(pause_read(NULL, 0, 4) == 0x1000);
    counter_write(&machine, 0, 99, 1);
    assert(counter_read(NULL, 0, 1) == 0 && watchdog_writes == shared_watchdog);
    assert(backing[0x740] == 0);
    machine.legacy_cdma = machine.tx_fifo_enabled = true;
    counter_write(&machine, 0, 99, 1);
    assert(backing[0x740] == 99 && counter_read(NULL, 0, 1) == 0);
    assert(watchdog_writes == 2 * shared_watchdog);
    pause_write(NULL, 0, 0, 2);
    assert(!cpu.clock_stopped);
    pause_write(NULL, 0, 10, 2);
    assert(cpu.clock_stopped && cpu.halted && cpu.exited == 1);
    assert(pause_read(NULL, 0, 4) == 0x1000);
    assert(timer.deadline == 10 * quantum);
    now = timer.deadline;
    assert(counter_read(NULL, 0, 1) == 10 * quantum * 32768 / 1000000000);
    resume_cpu(NULL);
    assert(!cpu.clock_stopped && !cpu.halted && cpu.kicked == 1);
    advance = true;
    pause_write(NULL, 0, 0x401, 4);
    assert(now == 11 * quantum && timer.deadline == 10 * quantum);
    assert(!cpu.clock_stopped && !cpu.halted && cpu.exited == 1);
    advance = false;
    pause_write(NULL, 0, 0x401, 4);
    assert(timer.deadline == now + quantum);
    pause_write(NULL, 0, 0x3ff, 2);
    assert(timer.deadline == now + 1023 * quantum);
    now = 1000000000;
    assert(counter_read(NULL, 0, 1) == 0);
    sleep_timer_reset(&machine);
    assert(!cpu.clock_stopped && !cpu.halted && timer.deadline == -1);
    assert(pause_read(NULL, 0, 4) == 0);
    now += 1000000;
    assert(counter_read(NULL, 0, 1) == 32);
    sleep_timer_finalize(&machine);
    assert(timer.deadline == -2 && !sleep_timer.resume_timer && !sleep_timer.cpu);
    assert(!sleep_timer.pause_enabled && !sleep_timer.counter_enabled && !sleep_timer.external_hz);
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as directory:
            c = Path(directory) / 'test.c'
            exe = Path(directory) / 'test'
            c.write_text(harness)
            subprocess.run(['cc', '-std=gnu11', str(c), '-o', str(exe)], check=True)
            for clock, quantum in (("20000000", "3200"), ("10000000", "6400")):
                for shared in ("0", "1"):
                    subprocess.run([str(exe), clock, quantum, shared], check=True,
                                   env=os.environ.copy())


@unittest.skipUnless(os.environ.get('MSM5XXX_CHIP_QEMU'), 'native chip QEMU not supplied')
class SleepTimerGuestTests(unittest.TestCase):
    def test_timer_expires_during_pause_with_irq_pending(self):
        import json
        import socket
        import struct
        import time

        # Synthetic ARM program: arm a 2 ms IRQ, then pause twice for 1023
        # counts at 20 MHz. The IRQ is masked by CPSR but remains asserted.
        words = [0] * 6 + [
            0xe3a01002, 0xe5c51000, 0, 0xe1c610b0,
            0xe5d23000, 0xe5c43000, 0, 0xe1c010b0,
            0xe1d780b0, 0xe5848004, 0xe5d23000, 0xe5c43001,
            0xe5801000, 0xe5d23000, 0xe5c43002,
            0xe3a03001, 0xe5c43003, 0xeafffffe,
        ]
        literals = [0x04800020, 0x03000740, 0x14000200, 0x030006e0,
                    0x03000628, 0x03000620, 0x200, 0x3ff]
        references = {0: (0, 0), 1: (2, 1), 2: (4, 2), 3: (5, 3),
                      4: (6, 4), 5: (7, 5), 8: (1, 6), 12: (1, 7)}
        for index, (register, literal) in references.items():
            displacement = 4 * (len(words) + literal - index - 2)
            words[index] = 0xe59f0000 | register << 12 | displacement
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            program = root / 'program.bin'
            program.write_bytes(struct.pack('<' + 'I' * (len(words) + len(literals)),
                                            *(words + literals)))
            with (root / 'qemu.log').open('w') as log:
                process = subprocess.Popen([
                    os.environ['MSM5XXX_CHIP_QEMU'], '-S', '-nographic',
                    '-monitor', 'none', '-serial', 'none', '-m', '8M',
                    '-M', 'msm5xxx-poc,memory-profile=1000000:14000000:147ffffc,'
                          'chip-pause-timer=on,chip-pause-clock-hz=20000000,'
                          'chip-sleep-counter=on,rex-irq=3000620:3000628:30006e0:200:1e8480',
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

                    def read(address, width='b'):
                        channel.write(f'read{width} {address:#x}\n'.encode())
                        result = channel.readline().decode().split()
                        self.assertEqual(result[0], 'OK', result)
                        return int(result[1], 0)

                    qmp('qmp_capabilities')
                    for phase in range(2):
                        qmp('cont')
                        while not read(0x14000203):
                            if process.poll() is not None:
                                self.fail('guest exited before finishing its pauses')
                            time.sleep(.01)
                        qmp('stop')
                        samples = [read(0x14000200 + index) for index in range(3)]
                        self.assertIn((samples[1] - samples[0]) & 255, (107, 108))
                        self.assertIn((samples[2] - samples[1]) & 255, (107, 108))
                        self.assertEqual(read(0x14000204, 'l'), 0x200)
                        if phase == 0:
                            channel.write(b'writel 0x14000200 0\n')
                            self.assertEqual(channel.readline().split()[0], b'OK')
                            channel.write(b'writel 0x14000204 0\n')
                            self.assertEqual(channel.readline().split()[0], b'OK')
                            qmp('system_reset')
                    qmp('quit')
                    process.wait()
                finally:
                    if process.poll() is None and monitor is not None:
                        monitor.write(b'{"execute":"quit"}\n')
                        process.wait()
                    for sock in sockets:
                        sock.close()
