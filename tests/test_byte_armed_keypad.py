import unittest

from msm5xxx_emulator.detection.devices.input.machine import byte_armed_rex_property


class ByteArmedKeypadTests(unittest.TestCase):
    def test_rex_route_reuses_an_existing_controller_owner(self):
        for owner in (
            'chip-irq-controller=3000c80:3',
            'rex-irq=3000620:3000628:30006e0:200:4c4b40',
            'rex-static-c80=existing',
            'rex-byte-armed-c80=existing',
        ):
            with self.subTest(owner=owner):
                self.assertIsNone(byte_armed_rex_property(
                    'msm5xxx-poc,' + owner, None, b'', None, None))
        self.assertIsNone(byte_armed_rex_property(
            'msm5xxx-poc', (0x03000c80, 3), b'', None, None))
