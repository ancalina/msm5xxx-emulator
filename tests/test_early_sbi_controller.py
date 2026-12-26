import struct
from pathlib import Path
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from msm5xxx_emulator.detection.devices.sbi.block import machine_properties


class EarlySBIControllerTest(unittest.TestCase):
    def test_queue_and_clocked_completion(self):
        source = (Path(__file__).resolve().parents[1] / 'native/qemu/msm5xxx-poc-sbi-controller.c').read_text()
        logic = 'typedef struct { MSM5xxxPmic pmic; } MSM5xxxPOCMachineState;\n' + source[source.index('typedef struct {'):source.index('static const MemoryRegionOps')]
        harness = r'''
#include <assert.h>
#include "msm5xxx-pmic-serial.h"
#include <stdbool.h>
#include <stdint.h>
typedef uint64_t hwaddr;
typedef int Object;
typedef int MemoryRegion;
typedef int QEMUTimer;
#define QEMU_CLOCK_VIRTUAL 0
#define LOG_GUEST_ERROR 0
#define qemu_log_mask(...) ((void)0)
static int64_t now, deadline;
static int64_t qemu_clock_get_ns(int clock) { return now; }
static void timer_mod(QEMUTimer *timer, int64_t at) { deadline = at; }
''' + logic + r'''
int main(void) {
    EarlySBI s = {0};
    early_sbi_write(&s, 4, 0x831, 2);
    early_sbi_write(&s, 5, 0x0a, 1);
    assert(early_sbi_read(&s, 4, 2) == 0x0a31);
    early_sbi_write(&s, 5, 0x08, 1);
    early_sbi_write(&s, 8, 5, 1);
    assert(early_sbi_read(&s, 8, 2) == 0x1b);
    early_sbi_write(&s, 12, 0x035a, 2);
    assert(early_sbi_read(&s, 0, 2) & 1);
    early_sbi_write(&s, 16, 1, 1);
    assert((early_sbi_read(&s, 0, 2) & 7) == 1);
    early_sbi_write(&s, 0, 0xc0, 1);
    assert(early_sbi_read(&s, 0, 2) == 0x3125);
    assert(early_sbi_read(&s, 0, 1) == 0x25);
    assert(early_sbi_read(&s, 1, 1) == 0x31);
    early_sbi_write(&s, 12, 0x1234, 2);
    assert(s.queued_word == 0x035a);
    now = deadline; early_sbi_complete(&s);
    assert(early_sbi_read(&s, 0, 2) == 0x3120);
    early_sbi_write(&s, 12, 0x8400, 2);
    assert((early_sbi_read(&s, 0, 2) & 7) == 5);
    now = deadline; early_sbi_complete(&s);
    assert((early_sbi_read(&s, 0, 2) & 7) == 0);
    early_sbi_write(&s, 0, 0x40, 1);
    early_sbi_write(&s, 0, 0xc0, 1);
    early_sbi_write(&s, 4, 0x831, 2);
    early_sbi_write(&s, 12, 0x035a, 2);
    early_sbi_write(&s, 16, 0, 1);
    early_sbi_write(&s, 16, 1, 1);
    assert(early_sbi_read(&s, 0, 2) == 0x3125);
    now = deadline; early_sbi_complete(&s);
    assert(early_sbi_read(&s, 0, 2) == 0x3120);

    EarlySBI contract = {0};
    early_sbi_write(&contract, 0, 0x45, 1);
    early_sbi_write(&contract, 0, 0xc5, 1);
    early_sbi_write(&contract, 4, 0x085f, 2);
    early_sbi_write(&contract, 12, 0x041f, 2);
    early_sbi_write(&contract, 16, 0, 1);
    early_sbi_write(&contract, 16, 1, 1);
    assert(early_sbi_read(&contract, 0, 2) == 0x5f25);
    now = deadline; early_sbi_complete(&contract);
    assert(early_sbi_read(&contract, 0, 2) == 0x5f20);
    early_sbi_write(&contract, 12, 0x0900, 2);
    assert(early_sbi_read(&contract, 0, 2) == 0x5f25);
    now = deadline; early_sbi_complete(&contract);
    assert(early_sbi_read(&contract, 0, 2) == 0x5f20);

    /* The converter answers register 0B after an input was selected in 0A. */
    MSM5xxxPOCMachineState board = { .pmic = { .adc_value = 0xc2 } };
    EarlySBI adc = { .machine = &board };
    early_sbi_write(&adc, 0, 0xc5, 1);
    early_sbi_write(&adc, 16, 1, 1);
    early_sbi_write(&adc, 4, 0x086a, 2);
    early_sbi_write(&adc, 12, 0x8b00, 2);
    early_sbi_complete(&adc);
    assert(!(early_sbi_read(&adc, 0, 2) & 2));
    early_sbi_write(&adc, 12, 0x0aa0, 2);
    early_sbi_complete(&adc);
    assert(!(early_sbi_read(&adc, 0, 2) & 2));
    early_sbi_write(&adc, 12, 0x8b00, 2);
    early_sbi_complete(&adc);
    assert(early_sbi_read(&adc, 0, 2) & 2);
    assert(early_sbi_read(&adc, 12, 2) == 0xc2);
    assert(!(early_sbi_read(&adc, 0, 2) & 2));
    board.pmic.battery_enabled = true;
    board.pmic.battery_selector = 0x20;
    board.pmic.battery_value = 177;
    early_sbi_write(&adc, 12, 0x8b00, 2);
    early_sbi_complete(&adc);
    assert(early_sbi_read(&adc, 12, 2) == 177);
    /* Another slave, another register and an absent converter stay silent. */
    early_sbi_write(&adc, 4, 0x085f, 2);
    early_sbi_write(&adc, 12, 0x8b00, 2);
    early_sbi_complete(&adc);
    early_sbi_write(&adc, 4, 0x086a, 2);
    early_sbi_write(&adc, 12, 0x8900, 2);
    early_sbi_complete(&adc);
    board.pmic.adc_value = UINT32_MAX;
    early_sbi_write(&adc, 12, 0x8b00, 2);
    early_sbi_complete(&adc);
    assert(!(early_sbi_read(&adc, 0, 2) & 2));
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / 'test.c').write_text(harness)
            native = Path(__file__).resolve().parents[1] / 'native/qemu'
            subprocess.run(['cc', '-I', str(native), str(native / 'msm5xxx-pmic-serial.c'), '-std=c11', str(path / 'test.c'), '-o', str(path / 'test')], check=True)
            subprocess.run([str(path / 'test')], check=True)

    def test_selection_preserves_attached_adc(self):
        config = SimpleNamespace(board_adc_reader_address=None)
        with patch('msm5xxx_emulator.detection.devices.sbi.block.find_bootstraps', return_value=((0, 'synthetic'),)):
            self.assertEqual(machine_properties(b'', config), ['early-sbi-controller=on'])
            config.board_adc_reader_address = 2
            self.assertEqual(machine_properties(b'', config), [])

    def test_unrelated_and_truncated_code_does_not_select(self):
        config = SimpleNamespace(board_adc_reader_address=None)
        unrelated = struct.pack('<HH', 0x2046, 0x7008) + bytes(20)
        for image in (b'', unrelated, unrelated[:3]):
            with self.subTest(length=len(image)):
                self.assertEqual(machine_properties(image, config), [])
