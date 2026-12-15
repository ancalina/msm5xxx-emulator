import struct
import unittest

from msm5xxx_emulator.detection.chip_layout import chip_layout


class ChipLayoutTests(unittest.TestCase):
    @staticmethod
    def image(address):
        # ldr r0, [pc, #0]; ldrb r1, [r0, #0]; literal
        return struct.pack('<HHI', 0x4800, 0x7801, address)

    def test_uart_literal_and_access(self):
        result = chip_layout(self.image(0x03000f14))
        self.assertEqual((result.uart.variant, result.uart.base), ('f0c', 0x03000f0c))
        self.assertEqual(result.uart.evidence[0].instruction, 0)
        self.assertEqual(result.irq.variant, 'unknown')
        self.assertIs(result, chip_layout(self.image(0x03000f14)))

    def test_overlapping_byte_pattern_does_not_hide_instruction(self):
        image = bytearray(0x128)
        struct.pack_into('<HH', image, 2, 0x4848, 0x7801)
        struct.pack_into('<I', image, 0x124, 0x03000f14)
        self.assertEqual(chip_layout(bytes(image)).uart.variant, 'f0c')

    def test_family_comes_from_both_blocks(self):
        image = self.image(0x030007b4) + self.image(0x03000620)
        self.assertEqual(chip_layout(image).family, 'MSM5000')
        self.assertEqual(chip_layout(self.image(0x030007b4)).family, 'unknown')

    def test_literal_without_access_is_unknown(self):
        result = chip_layout(struct.pack('<I', 0x03000f14))
        self.assertEqual(result.uart.variant, 'unknown')
        self.assertTrue(result.uart.reason)

    def test_conflicting_uart_evidence_is_unknown(self):
        result = chip_layout(self.image(0x030007b4) + self.image(0x03000f14))
        self.assertEqual(result.uart.variant, 'unknown')
        self.assertEqual(len(result.uart.evidence), 2)


if __name__ == '__main__':
    unittest.main()
