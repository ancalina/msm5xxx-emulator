import struct
import unittest

from msm5xxx_emulator.detection.devices.external_bus.reset_bus import (
    add_reset_windows, reset_bus,
)
from msm5xxx_emulator.qemu.transport import _boot_cpu


class ResetBusTest(unittest.TestCase):
    def setUp(self):
        self.image = bytearray(0x4000)
        self.emit(0, 0xea000006)
        self.pc = 0x20
        self.pool = 0x300

    def emit(self, at, *words):
        struct.pack_into(f'<{len(words)}I', self.image, at, *words)

    def literal(self, reg, value):
        self.emit(self.pc, 0xe59f0000 + (reg << 12) + self.pool - self.pc - 8)
        self.emit(self.pool, value)
        self.pool += 4
        self.pc += 4

    def store(self, address, byte=False):
        self.literal(1, address)
        self.emit(self.pc, 0xe5c12000 if byte else 0xe5812000)
        self.pc += 4

    def result(self):
        self.emit(self.pc, 0xe12fff1e)
        return reset_bus(bytes(self.image))

    def test_timing_widths_select_buffer_only_with_stack(self):
        self.literal(13, 0x64000210)
        self.store(0x80001600)
        for offset in range(0, 32, 8):
            self.store(0x600000b0 + offset)
        for offset in range(0, 32, 8):
            self.store(0x600000b4 + offset, True)
        self.store(0x600000a0)
        self.assertEqual(self.result(), (0x80, ['standalone-boot-events=on', 'boot-ebi-config=on']))
        self.emit(0x300, 0x64000214)
        self.assertEqual(self.result()[0], 0)
        self.emit(self.pc - 12, 0xe5812000)
        self.assertEqual(self.result(), (0, []))

    def test_computed_pin_and_bus_outputs_preserve_existing_banks(self):
        for address in (0x80000500, 0x80000504, 0x8000050c, 0x60000040, 0x48000008):
            self.store(address)
        self.literal(1, 0x84005700)
        self.emit(self.pc, 0xe5812008, 0xe5812000, 0xe12fff1e)
        properties = ['boot-inputs=b']
        self.assertFalse(add_reset_windows(bytes(self.image), properties,
                                           'board,standalone-boot-events=on'))
        self.assertEqual(properties, ['boot-inputs=3b'])
        self.emit(0x20, 0xe12fff1e)
        self.assertEqual(reset_bus(bytes(self.image)), (0, []))

    def test_thumb_constructor_must_be_linked(self):
        self.literal(4, 0x200)
        self.emit(self.pc, 0xe4940004, 0xe3500000, 0x0a000003, 0xe321f0d2,
                  0xe1a0e004, 0xe321f0d3, 0xe12fff30, 0xe12fff1e)
        self.emit(0x200, 0x101, 0)
        # Load two literals, clear the event output and write a halfword at base + 16.
        struct.pack_into('<7H', self.image, 0x100, 0x4907, 0x2000, 0x6008,
                         0x4907, 0x2020, 0x8208, 0x4770)
        self.emit(0x120, 0x80001600, 0x600001a0)
        self.assertEqual(reset_bus(bytes(self.image)), (0x40, ['standalone-boot-events=on', 'reset-blx=on']))
        properties = []
        self.assertTrue(add_reset_windows(bytes(self.image), properties, 'board'))
        self.assertEqual(properties, ['boot-inputs=40', 'standalone-boot-events=on'])
        self.assertEqual(_boot_cpu(bytes(self.image), None, False, False, False,
                                   None, None, True), 'arm926')
        self.emit(0x200, 0, 0x101)
        self.assertEqual(reset_bus(bytes(self.image)), (0, []))
        self.assertFalse(add_reset_windows(bytes(self.image), [], 'board'))
        self.assertEqual(_boot_cpu(bytes(self.image), None, False, False, False,
                                   None, None, False), 'ti925t')
        self.assertEqual(_boot_cpu(b'', None, False, False, False,
                                   None, (0xffff4140, 0xffff7500, 0x24), False), 'arm926')

    def test_static_bus_pin_outputs_require_the_matching_store_widths(self):
        self.store(0x80001600)
        self.literal(1, 0x600001b0)
        self.emit(self.pc, 0xe3a02020, 0xe1c120b0)
        self.pc += 8
        self.store(0x60000014, True)
        for addr in range(0x88008030, 0x88008040, 4):
            self.store(addr)
        self.assertEqual(self.result()[0], 0x440)
        self.emit(self.pc - 4, 0xe5c12000)
        self.assertEqual(self.result()[0], 0x40)
        for addr in range(0x58000020, 0x58000030, 4):
            self.literal(1, addr)
            self.emit(self.pc, 0xe1c120b0)
            self.pc += 4
        self.assertIn('boot-board-580=on', self.result()[1])
        self.emit(self.pc - 4, 0xe5812000)
        self.assertNotIn('boot-board-580=on', self.result()[1])

    def test_distinct_context_and_high_initializer(self):
        self.literal(12, 0xffff5e00)
        self.emit(self.pc, 0xe8ac67ff, 0xe10fb000, 0xe8ac0800, 0xe14fb000, 0xe8ac0800)
        self.pc += 20
        self.literal(13, 0xffff3000)
        for address in (0x80000500, 0x80000504, 0x8000050c):
            self.store(address)
        self.literal(0, 0xffff0181)
        self.emit(self.pc, 0xe12fff30)
        self.pc += 4
        struct.pack_into('<5H', self.image, 0x180, 0x4903, 0x2001, 0x6008, 0x6088, 0x4770)
        self.emit(0x190, 0x63800000)
        self.assertEqual(self.result(), (0x200, ['standalone-boot-events=on', 'boot-shadow=ram',
                                                'signal-memory=ffff5000:1000', 'reset-blx=on']))
        properties = ['boot-inputs=9']
        self.assertTrue(add_reset_windows(bytes(self.image), properties,
                                          'board,signal-memory=ffff2000:1000'))
        self.assertEqual(properties, ['boot-inputs=9', 'standalone-boot-events=on'])
        self.emit(0x190, 0x63800010)
        self.assertEqual(self.result()[0], 0)
        self.emit(0x20, 0xe12fff1e)
        self.assertEqual(self.result(), (0, []))

    def test_bank_timing_requires_all_twelve_writes(self):
        for address in (0x80000500, 0x80000504, 0x8000050c):
            self.store(address)
        for address in range(0x60000180, 0x600001b0, 4):
            self.store(address)
        self.assertEqual(self.result()[0], 0x100)
        self.emit(self.pool - 4, 0x60000180)
        self.assertEqual(self.result()[0], 0)

    def test_handoff_stack_requires_a_reachable_stack_assignment(self):
        from msm5xxx_emulator.detection.devices.memory.boot_shadow import handoff_stack_page

        self.literal(0, 0xfffff000)
        self.emit(self.pc, 0xe1a0d000)
        self.pc += 4
        self.literal(0, 0xffff0100)
        self.emit(self.pc, 0xe12fff30, 0xe12fff1e)
        self.assertEqual(handoff_stack_page(bytes(self.image)), 0xffffe000)
        self.emit(0x300, 0xffff7000)
        self.assertIsNone(handoff_stack_page(bytes(self.image)))
        self.emit(0x300, 0xffffe000)
        self.emit(0x24, 0xe1a01000)
        self.assertIsNone(handoff_stack_page(bytes(self.image)))
