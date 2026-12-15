import struct
import unittest

from msm5xxx_emulator.detection.chip_layout import chip_layout


class ChipLayoutTests(unittest.TestCase):
    @staticmethod
    def image(address):
        # ldr r0, [pc, #0]; ldrb r1, [r0, #0]; literal
        return struct.pack('<HHI', 0x4800, 0x7801, address)

    def test_uart_literal_and_access(self):
        image = self.image(0x03000f14)
        result = chip_layout(image)
        self.assertEqual((result.uart.variant, result.uart.base), ('f0c', 0x03000f0c))
        self.assertEqual(result.uart.evidence[0].instruction, 0)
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

    def test_external_uart_linked_transmit_loop(self):
        image = bytearray(132)
        instructions = (0x481f, 0x1d01, 0x9000, 0x9101, 0x9a01,
                        0x7013, 0x9800, 0x7800, 0x0740, 0xd4f9)
        struct.pack_into('<10H', image, 0, *instructions)
        struct.pack_into('<I', image, 128, 0x03000b14)
        self.assertEqual(chip_layout(bytes(image)).uart.variant, 'b0c')
        struct.pack_into('<H', image, 10, 0x46c0)
        self.assertEqual(chip_layout(bytes(image)).uart.variant, 'unknown')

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

    def test_sbi_a00_read_and_write_width(self):
        self.assertEqual(chip_layout(self.image(0x03000a00)).sbi.variant, 'a00')
        word_store = struct.pack('<HHI', 0x4800, 0x6001, 0x03000a04)
        byte_store = struct.pack('<HHI', 0x4800, 0x7001, 0x03000a04)
        self.assertEqual(chip_layout(word_store).sbi.variant, 'a00')
        self.assertEqual(chip_layout(byte_store).sbi.variant, 'unknown')


if __name__ == '__main__':
    unittest.main()
