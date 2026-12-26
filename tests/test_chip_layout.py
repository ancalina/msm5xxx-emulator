import struct
import unittest
from unittest.mock import patch

from msm5xxx_emulator.detection.chip_layout import (chip_layout, display_family, _detect_layout,
                                                    _thumb_literal_roots,
                                                    _b0c_status_offset_evidence)
from msm5xxx_emulator.detection.fact_register_access_discovery import RegisterAccess


class ChipLayoutTests(unittest.TestCase):
    @staticmethod
    def image(address):
        # ldr r0, [pc, #0]; ldrb r1, [r0, #0]; literal
        return struct.pack('<HHI', 0x4800, 0x7801, address)

    def test_uart_literal_and_access(self):
        image = self.image(0x03000f14)
        result = chip_layout(image)
        self.assertEqual((result.uart.variant, result.uart.base), ('f0c', 0x03000f0c))
        self.assertEqual(result.uart.evidence[0].instruction, 2)
        self.assertEqual(result.irq.variant, 'unknown')
        self.assertIs(result, chip_layout(image))

    def test_overlapping_byte_pattern_does_not_hide_instruction(self):
        image = bytearray(0x128)
        struct.pack_into('<HH', image, 2, 0x4848, 0x7801)
        struct.pack_into('<I', image, 0x124, 0x03000f14)
        self.assertEqual(chip_layout(bytes(image)).uart.variant, 'f0c')

    def test_family_comes_from_both_blocks(self):
        image = self.image(0x030007b4) + self.image(0x03000620)
        self.assertEqual(chip_layout(image).family, 'MSM5000-style')
        self.assertEqual(chip_layout(self.image(0x030007b4)).family, 'unknown')

    def test_early_secondary_uart_needs_status_command_and_transfer(self):
        primary = self.image(0x030007b4)
        status = self.image(0x030003b4)
        command = struct.pack('<HHI', 0x4800, 0x7001, 0x030003bc)
        data = self.image(0x030003b8)
        for partial in (primary + status, primary + command + data,
                        status + command + data, primary + status + command):
            self.assertIsNone(chip_layout(partial).uart_secondary.base)
        masked = self.image(0x030003bc)
        mask_write = struct.pack('<HHI', 0x4800, 0x7001, 0x030003c0)
        irq = chip_layout(primary + status + command + masked + mask_write)
        self.assertEqual(irq.uart_secondary.base, 0x030003ac)
        layout = chip_layout(primary + status + command + data)
        self.assertEqual(layout.uart.base, 0x030007ac)
        self.assertEqual((layout.uart_secondary.variant, layout.uart_secondary.base),
                         ('3ac', 0x030003ac))

    def test_second_uart_on_later_pair(self):
        image = (struct.pack('<HHI', 0x4800, 0x7901, 0x03000b10) +
                 self.image(0x03000a80) + self.image(0x03000b94) +
                 struct.pack('<HHI', 0x4800, 0x7001, 0x03000b9c) +
                 self.image(0x03000b98))
        layout = chip_layout(image)
        self.assertEqual(layout.uart.base, 0x03000b0c)
        self.assertEqual((layout.uart_secondary.variant, layout.uart_secondary.base),
                         ('b8c', 0x03000b8c))

    def test_external_uart_linked_transmit_loop(self):
        image = bytearray(132)
        instructions = (0x481f, 0x1d01, 0x9000, 0x9101, 0x9a01,
                        0x7013, 0x9800, 0x7800, 0x0740, 0xd4f9)
        struct.pack_into('<10H', image, 0, *instructions)
        struct.pack_into('<I', image, 128, 0x03000b14)
        self.assertEqual(chip_layout(bytes(image)).uart.variant, 'b0c')
        struct.pack_into('<H', image, 10, 0x46c0)
        self.assertEqual(chip_layout(bytes(image)).uart.variant, 'unknown')

    def test_b0c_status_offset_evidence_requires_literal_base_and_offset(self):
        access = RegisterAccess(2, 'thumb', 0x03000b14, 1, 'read')
        image = struct.pack('<HHI', 0x4800, 0x7901, 0x03000b10)
        evidence = _b0c_status_offset_evidence(image, access)
        self.assertEqual((evidence.address, evidence.instruction, evidence.literal),
                         (0x03000b14, 0, 4))
        self.assertIsNone(_b0c_status_offset_evidence(
            self.image(0x03000b14), access))
        layout = chip_layout(image + self.image(0x03000a80))
        self.assertEqual((layout.family, layout.uart.variant, layout.irq.variant),
                         ('MSM6000-style', 'b0c', 'a80'))
        for chipset in ('MSM5000', 'MSM5100', 'MSM5105', 'MSM5500'):
            self.assertEqual(display_family(layout, image, chipset, 'high')[:2], (chipset, 'high'))
        competing = chip_layout(image + self.image(0x03000f14) +
                                self.image(0x03000a80))
        self.assertEqual((competing.family, competing.uart.variant),
                         ('MSM6000-style', 'b0c'))

    def test_scan_evidence_does_not_override_legacy_uart_path(self):
        image = b'\x14\x0b\x00\x03' + bytes(124)
        scan = (RegisterAccess(20, 'thumb', 0x03000f14, 4, 'read'),)
        with (patch('msm5xxx_emulator.detection.register_access.register_access',
                    return_value=scan),
              patch('msm5xxx_emulator.detection.chip_layout._thumb_literal_roots',
                    return_value=((8, 0, 64),)),
              patch('msm5xxx_emulator.detection.chip_layout._b0c_transmit',
                    return_value=True)):
            result = _detect_layout(image)
        self.assertEqual(result.uart.variant, 'b0c')

    def test_shared_later_layout_has_explicit_limit(self):
        image = self.image(0x03000f14) + self.image(0x03000c80)
        result = chip_layout(image)
        self.assertEqual(result.family, 'MSM5100-style')
        self.assertIn('indistinguishable', result.reason)
        image += struct.pack('<HHI', 0x4800, 0x46c0, 0x03000fb0)
        self.assertEqual(chip_layout(image).family, 'MSM5500-style')

    def test_access_can_cross_literal_high_halfword(self):
        image = struct.pack('<HHI', 0x4800, 0x6a41, 0x047ffffc)
        self.assertEqual(chip_layout(image).timer.base, 0x04800020)

    def test_ambiguous_controller_does_not_select_shared_family(self):
        image = self.image(0x03000f14) + self.image(0x03000c80) + self.image(0x03000620)
        self.assertEqual(chip_layout(image).family, 'unknown')

    def test_literal_without_access_is_unknown(self):
        result = chip_layout(struct.pack('<I', 0x03000f14))
        self.assertEqual(result.uart.variant, 'unknown')
        self.assertTrue(result.uart.reason)

    def test_thumb_literal_root_after_many_matches(self):
        image = bytearray(struct.pack('<I', 0x03000b14) * 8193)
        image += struct.pack('<HHI', 0x4800, 0x46c0, 0x03000b14) + bytes(4)
        roots = list(_thumb_literal_roots(bytes(image), 0x03000b14))
        self.assertIn((len(image) - 12, 0, len(image) - 8), roots)

    def test_conflicting_uart_evidence_is_unknown(self):
        result = chip_layout(self.image(0x030007b4) + self.image(0x03000f14))
        self.assertEqual(result.uart.variant, 'unknown')
        self.assertEqual(len(result.uart.evidence), 2)

    def test_computed_accesses_select_layout(self):
        words = (0xe3a00403, 0xe3800c0f, 0xe5d01014, 0xe12fff1e,
                 0xe3a00403, 0xe3800b03, 0xe5901080, 0xe12fff1e)
        result = chip_layout(struct.pack('<8I', *words))
        self.assertEqual((result.family, result.uart.variant, result.irq.variant),
                         ('MSM5100-style', 'f0c', 'c80'))
        self.assertIsNone(result.uart.evidence[0].literal)

    def test_computed_uart_write_is_not_controller_evidence(self):
        prefix = (0xe3a00403, 0xe3800c0f, 0xe5d01014, 0xe12fff1e,
                  0xe3a00403, 0xe3800c07)
        write = struct.pack('<8I', *prefix, 0xe5c010b4, 0xe12fff1e)
        read = struct.pack('<8I', *prefix, 0xe5d010b4, 0xe12fff1e)
        self.assertEqual(chip_layout(write).uart.variant, 'f0c')
        self.assertEqual(chip_layout(read).uart.variant, 'unknown')

    def test_computed_revision_bit_distinguishes_shared_layout(self):
        words = (0xe3a00403, 0xe3800c0f, 0xe5d01014, 0xe12fff1e,
                 0xe3a00403, 0xe3800b03, 0xe5901080, 0xe12fff1e,
                 0xe3a00403, 0xe3800c0f, 0xe1d01bb0, 0xe3110c01,
                 0xe12fff1e)
        self.assertEqual(chip_layout(struct.pack('<13I', *words)).family,
                         'MSM5500-style')

    def test_status_write_does_not_create_irq_conflict(self):
        image = self.image(0x03000f14) + self.image(0x03000c80)
        image += struct.pack('<HHI', 0x4800, 0x8001, 0x03000620)
        self.assertEqual(chip_layout(image).family, 'MSM5100-style')

    def test_early_controller_and_tick_timer(self):
        image = self.image(0x030007b4) + self.image(0x03000c40)
        image += self.image(0x030007a0)
        result = chip_layout(image)
        self.assertEqual((result.family, result.irq.variant, result.timer.variant),
                         ('MSM3100-style', 'c40', 'tick'))

    def test_gpio_and_sbi_offsets(self):
        result = chip_layout(self.image(0x03000674) + self.image(0x03000788))
        self.assertEqual((result.gpio.variant, result.sbi.variant), ('660', '780'))

    def test_later_controller_requires_uart_evidence(self):
        image = bytearray(132)
        instructions = (0x481f, 0x1d01, 0x9000, 0x9101, 0x9a01,
                        0x7013, 0x9800, 0x7800, 0x0740, 0xd4f9)
        struct.pack_into('<10H', image, 0, *instructions)
        struct.pack_into('<I', image, 128, 0x03000b14)
        image += self.image(0x03000a80)
        self.assertEqual(chip_layout(bytes(image)).family, 'MSM6000-style')
        struct.pack_into('<H', image, 10, 0x46c0)
        self.assertEqual(chip_layout(bytes(image)).family, 'unknown')

    def test_secondary_uart_and_third_irq_bank(self):
        image = self.image(0x030007b4) + self.image(0x03000f14)
        image += self.image(0x03000c80)
        self.assertEqual(chip_layout(image).family, 'MSM5100-style')
        image += struct.pack('<HHI', 0x4800, 0x6001, 0x03000cc4)
        self.assertEqual(chip_layout(image).family, 'MSM5100-style')
        image += struct.pack('<HHI', 0x4800, 0x6001, 0x03000ccc)
        self.assertEqual(chip_layout(image).family, 'MSM5500-style')

    def test_third_bank_pair_without_irq_does_not_promote_family(self):
        image = (self.image(0x03000f14) +
                 struct.pack('<HHI', 0x4800, 0x6001, 0x03000cc4) +
                 struct.pack('<HHI', 0x4800, 0x6001, 0x03000ccc))
        result = chip_layout(image)
        self.assertEqual(result.family, 'unknown')
        self.assertEqual({item.address for item in result.evidence} &
                         {0x03000cc4, 0x03000ccc},
                         {0x03000cc4, 0x03000ccc})

    def test_sbi_a00_read_and_write_width(self):
        self.assertEqual(chip_layout(self.image(0x03000a00)).sbi.variant, 'a00')
        word_store = struct.pack('<HHI', 0x4800, 0x6001, 0x03000a04)
        byte_store = struct.pack('<HHI', 0x4800, 0x7001, 0x03000a04)
        self.assertEqual(chip_layout(word_store).sbi.variant, 'a00')
        self.assertEqual(chip_layout(byte_store).sbi.variant, 'unknown')

    def test_800_window_uart_and_irq_dispatch(self):
        uart_base, status, data = 2, 3, 4
        uart = struct.pack('<6HI', 0x4800 | (uart_base << 8) | 2,
                           0x7800 | (4 << 6) | (uart_base << 3) | status,
                           (29 << 6) | (status << 3) | status, 0xd5fc,
                           0x7000 | (8 << 6) | (uart_base << 3) | data,
                           0x4770, 0x80000f10)
        irq_base = 3
        def access(op, offset, reg):
            return op | ((offset // 4) << 6) | (irq_base << 3) | reg
        irq = struct.pack('<12HI', 0x4800 | (irq_base << 8) | 5,
                          access(0x6800, 0, 0), access(0x6800, 4, 1),
                          access(0x6000, 0x14, 0), access(0x6000, 0x18, 1),
                          0x4790, 0x4770, 0, 0, 0, 0, 0, 0x80000c80)
        image = uart + irq
        result = chip_layout(image)
        self.assertEqual((result.family, result.uart.variant, result.irq.variant),
                         ('MSM6xxx-style', '800-f0c', '800-c80'))
        control = struct.pack('<3I', 0xee110f10, 0xe3800d40, 0xee010f10)
        for partial in (image, image + control[:-4], image + b' ' + control):
            self.assertEqual(display_family(result, partial, 'MSM5100', 'high')[0], 'MSM5100')
        family, confidence, evidence = display_family(result, image + control, 'MSM5100', 'high')
        self.assertEqual((family, confidence), ('MSM6xxx-class', 'medium'))
        self.assertIn('CP15', evidence)
        broken_uart = bytearray(image)
        struct.pack_into('<H', broken_uart, 6, 0xd500)
        self.assertEqual(chip_layout(bytes(broken_uart)).family, 'unknown')
        broken_irq = bytearray(image)
        struct.pack_into('<H', broken_irq, len(uart) + 10, 0x46c0)
        self.assertEqual(chip_layout(bytes(broken_irq)).family, 'unknown')
        self.assertEqual(chip_layout(image[:-3]).family, 'unknown')


if __name__ == '__main__':
    unittest.main()
