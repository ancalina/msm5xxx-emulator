"""All family mask banks and the source-backed MSM5000 FIQ contract."""
import os
import select
import subprocess
import tempfile
import unittest
from pathlib import Path


class ChipIRQTests(unittest.TestCase):
    def test_family_pending_masks_and_fiq(self):
        native = Path(__file__).resolve().parents[1] / 'native/qemu'
        program = r'''
#include <assert.h>
#include <string.h>
#include "msm5xxx-irq.h"
int main(void) {
    const uint32_t bases[] = {0x03000620, 0x03000c80, 0x03000fb0, 0x03000c80};
    for (unsigned family = 0; family < 4; family++) {
        unsigned banks = family == 3 ? 3 : 2, enable;
        uint8_t registers[0x60] = {0};
        uint16_t pending[3] = {0};
        assert(msm5xxx_irq_layout(bases[family], banks, &enable));
        for (unsigned bank = 0; bank < banks; bank++) {
            unsigned offset = bank == 2 ? 0x44 : enable + 4 * bank;
            pending[bank] = 0x8040;
            assert(!msm5xxx_irq_level(bases[family], banks, registers, pending, false));
            registers[offset] = 0x20; /* Wrong source cannot enable pending. */
            assert(!msm5xxx_irq_level(bases[family], banks, registers, pending, false));
            registers[offset + 1] = 0x80;
            assert(msm5xxx_irq_level(bases[family], banks, registers, pending, false));
            assert(!msm5xxx_irq_level(bases[family], banks, registers, pending, true));
            pending[bank] &= ~0x8000; /* W1C of one source preserves another. */
            assert(!msm5xxx_irq_level(bases[family], banks, registers, pending, false));
            registers[offset] = 0x40;
            assert(msm5xxx_irq_level(bases[family], banks, registers, pending, false));
            pending[bank] = 0;
            assert(!msm5xxx_irq_level(bases[family], banks, registers, pending, false));
            memset(registers, 0, sizeof(registers));
        }
    }
    uint8_t registers[0x60] = {0};
    uint16_t pending[3] = {1, 2, 0};
    registers[0x18] = 1;
    assert(msm5xxx_irq_level(0x03000620, 2, registers, pending, true));
    assert(!msm5xxx_irq_level(0x03000620, 2, registers, pending, false));
    pending[0] = 0;
    assert(!msm5xxx_irq_level(0x03000620, 2, registers, pending, true));
    registers[0x1c] = 2;
    assert(msm5xxx_irq_level(0x03000620, 2, registers, pending, true));
    pending[0] = 0xabcd; pending[1] = 0x2468; pending[2] = 0x8101;
    assert(msm5xxx_irq_ack_byte(pending, 3, 0, 0x05));
    assert(pending[0] == 0xabc8 && pending[1] == 0x2468);
    assert(msm5xxx_irq_ack_byte(pending, 3, 1, 0xa0));
    assert(pending[0] == 0x0bc8);
    assert(msm5xxx_irq_ack_byte(pending, 3, 4, 0));
    assert(pending[1] == 0x2468);
    assert(!msm5xxx_irq_ack_byte(pending, 3, 0x30, 0xff));
    assert(pending[2] == 0x8101); /* CB0 status is not CCC ACK. */
    assert(msm5xxx_irq_ack_byte(pending, 3, 0x4c, 1));
    assert(pending[2] == 0x8100);
    assert(msm5xxx_irq_ack_byte(pending, 3, 0x4d, 0x80));
    assert(pending[2] == 0x0100);
    assert(!msm5xxx_irq_ack_byte(pending, 2, 0x4c, 0xff));
    unsigned enable;
    assert(!msm5xxx_irq_layout(0x03000fa0, 2, &enable));
    assert(!msm5xxx_irq_layout(0x03000620, 3, &enable));
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'test.c').write_text(program)
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                            '-I', str(native), str(root / 'test.c'),
                            str(native / 'msm5xxx-irq.c'), '-o', str(root / 'test')], check=True)
            subprocess.run([str(root / 'test')], check=True)


# A real DC0 START edge exercises the existing producer; it does not assign
# that model source bit to physical silicon.
@unittest.skipUnless(os.environ.get('MSM5XXX_CHIP_QEMU'), 'native chip QEMU not supplied')
class ChipIRQNativeTests(unittest.TestCase):
    def test_dc0_pending_mask_cpu_and_w1c_without_handler(self):
        option = ('msm5xxx-poc,dc0-board-adc-value=255,rex-static-c80=3000c80:3000c94:200:4c4b40:'
                  '1000000:100:1000010:200:182:1000014:300:2')
        with tempfile.TemporaryFile() as errors:
            process = subprocess.Popen([
                os.environ['MSM5XXX_CHIP_QEMU'], '-M', option, '-S',
                '-display', 'none', '-monitor', 'none', '-serial', 'none',
                '-qtest', 'stdio'], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=errors, bufsize=0)
            events = []

            def access(request):
                process.stdin.write((request + '\n').encode())
                process.stdin.flush()
                while True:
                    self.assertTrue(select.select([process.stdout], [], [], 10)[0], request)
                    response = process.stdout.readline().decode().split()
                    self.assertTrue(response, request)
                    if response[0] == 'IRQ':
                        events.append(tuple(response[1:]))
                        continue
                    self.assertEqual(response[0], 'OK', response)
                    return int(response[1], 0) if len(response) > 1 else None

            try:
                access('irq_intercept_in /machine/unattached/device[0]')
                access('writew 0x03000dd0 0')
                access('writew 0x03000dd0 1')
                self.assertEqual(access('readw 0x03000c84'), 1)
                self.assertNotIn(('raise', '0'), events)
                access('writew 0x03000c98 1')
                self.assertIn(('raise', '0'), events)
                events.clear()
                access('writew 0x03000c84 0')
                self.assertEqual(access('readw 0x03000c84'), 1)
                self.assertNotIn(('lower', '0'), events)
                access('writew 0x03000c84 1')
                self.assertEqual(access('readw 0x03000c84'), 0)
                self.assertIn(('lower', '0'), events)
            finally:
                process.terminate()
                process.wait(timeout=10)
                process.stdin.close()
                process.stdout.close()
