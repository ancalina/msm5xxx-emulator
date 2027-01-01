"""Synthetic chip revision check."""
from types import SimpleNamespace
import unittest

from msm5xxx_emulator.detection.devices.boot import block
from msm5xxx_emulator.detection.devices.boot.revision_floor import find_revision_floor
from thumb_image import ThumbImage

def revision_image(floor=0x57, register=0x030007A0):
    image = ThumbImage(0x3000)
    image.code(0x1000, '0049004a0879002800d10120087100488089508550 8d0f21090301 40090af02303401b0219430007000f08435085508d7047'.replace(' ', ''))
    image.literal(0x100E, 0x1100, register)
    check = image.code(0x2000, '90b5')
    image.call(check, 0x1000)
    image.code(check + 4, f'004f{floor:02x}23388038881b02004c984205da00000000211caa2000000000')
    return bytes(image)


class RevisionFloorTests(unittest.TestCase):
    def test_property_uses_the_first_accepted_family(self):
        self.assertEqual(find_revision_floor(revision_image()), {'register': 0x030007AC, 'minimum': 0x5700})
        config = SimpleNamespace(board_revision_register=None)
        self.assertEqual(block.machine_properties(revision_image(), config), ['board-revision=30007ac:60'])
        config.board_revision_register = 0x0300075C
        self.assertEqual(block.machine_properties(revision_image(), config), [])

    def test_rejects_open_evidence(self):
        for image in (revision_image(floor=0), revision_image(floor=0xF1), revision_image(register=0x03000740),
                      revision_image()[:0x2010], revision_image()[0x1040:], b'', None):
            self.assertIsNone(find_revision_floor(image))


if __name__ == '__main__':
    unittest.main()
