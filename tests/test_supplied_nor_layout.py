"""Supplied NOR coverage and reset-linked high-RAM layout constraints."""
import struct
import unittest
from msm5xxx_emulator.detection.facts import bind_facts, fact_scope
from msm5xxx_emulator.detection.image_view import ImageView
from msm5xxx_emulator.detection.layout_queries import high_ram_bootstrap_profile
from msm5xxx_emulator.detection.devices.memory.capture import capture_layout
from test_external_devices import _ram_readback_image, _reset_helper, put32


def supplied_nor_image():
    image = bytearray(_ram_readback_image(independent_terminal_helper=False))
    body = 0x1000
    # Supplied CX16PC02 readback body at 0x5b8..0x708; existing approved SHA.
    readback = bytes.fromhex(
        '54019fe5000090e50110a0e30020a0e3'
        '48319fe5003093e5004083e0001080e5'
        '002084e5003090e5010053e14500001a'
        '8110a0e1800c51e3f7ffffda0120a0e3'
        '1c319fe5003093e50020c3e50020a0e3'
        '0020c3e50f10a0e30010c0e5aa10a0e3'
        '0110c0e55510a0e30210c0e5f4109fe5'
        '001091e5001081e0031001e50420a0e3'
        'e0309fe5003093e50240e0e1004082e7'
        '8220a0e1030052e1faffffba0020d0e5'
        '0f0052e32700001a0120d0e5aa0052e3'
        '2400001a0220d0e5550052e32100001a'
        '0420a0e30240e0e1005092e7040055e1'
        '1c00001a8220a0e1030052e1f8ffffba'
        '032011e5010052e11600001a0030a0e3'
        '0330c0e570209fe5002092e5004090e5'
        '040052e10f00001a60209fe5002092e5'
        'b040d0e1040052e10a00001a50209fe5'
        '002092e5b240d0e1040052e10500001a'
        'aa20a0e30140d0e5040052e10100001a'
        '0000a0e30ef0a0e128009fe50ef0a0e1'
    )
    image[body:body + len(readback)] = readback
    table = body - 56
    descriptor = image[body - 28:body]
    image[body - 28:body] = bytes(28)
    image[table:table + 28] = descriptor
    for offset, field in ((0, 0), (0x10, 8), (0x40, 24), (0x6C, 4),
                          (0x80, 4), (0xF4, 12), (0x108, 16), (0x11C, 20)):
        word = struct.unpack_from('<I', image, body + offset)[0]
        pool = body + offset + 8 + (word & 0xFFF)
        put32(image, pool, table + field)
    put32(image, 0x38, 0xE3500000, 0x1A00000F, 0xE321F0DF,
          0xE3A0D551, 0xE321F0D3, 0xE59FD1EC)
    put32(image, 0x240, 0x143FFE00)
    _reset_helper(image, 0x60, 0x2001, 0x280)
    # CX16PC02 4ceb4e2a90b7, supplied instructions at 0x3c0..0x412.
    reader = bytes.fromhex(
        '38b5012067490870002008701f252d0500900098072810d204e00435009801300090'
        'f6e72868009989005f4a505001205c49087000200870efe75b480068431c03d05948'
        '4069431c03d0002038bc08bc1847')
    image[0x2000:0x2000 + len(reader)] = reader
    put32(image, 0x21A4, 0x030006D0, 0x14000000)
    image.extend(bytes(0x02000000 - len(image)))
    image[0x01F00000:0x01F0001C] = b'\xff' * 28
    return bytes(image)


class SuppliedNorLayoutTests(unittest.TestCase):
    def test_complete_nor_and_reset_consumers_select_the_existing_high_ram_map(self):
        image = supplied_nor_image()
        with fact_scope():
            self.assertEqual(high_ram_bootstrap_profile(image), (0x14000000, 0x800000))
            layout = capture_layout(image[:0x01000000], None, 'MSM5000', 0,
                                    None, None, 'firmware', [], supplied_image=image)
            self.assertEqual(layout[:2], (0x14000000, 0x800000))
            overridden = capture_layout(image[:0x01000000], None, 'MSM5000', 0,
                                        0x01000000, None, 'firmware', [], supplied_image=image)
            self.assertEqual(overridden[0], 0x01000000)

    def test_partial_sparse_or_changed_consumers_do_not_expand_the_map(self):
        image = supplied_nor_image()
        with fact_scope():
            self.assertIsNone(high_ram_bootstrap_profile(image[:-1]))
            bind_facts(image, ImageView.raw(image[:-1]))
            self.assertIsNone(high_ram_bootstrap_profile(image))
        for offset, word in ((0x200C, 0x251E), (0x240, 0x143FFC00), (0x1084, 0xE1A00000)):
            changed = bytearray(image)
            struct.pack_into('<H' if offset == 0x200C else '<I', changed, offset, word)
            with self.subTest(offset=offset), fact_scope():
                self.assertIsNone(high_ram_bootstrap_profile(bytes(changed)))


if __name__ == '__main__':
    unittest.main()
