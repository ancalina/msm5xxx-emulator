"""Synthetic registration of a sound-chip handler on a GPIO pin; no firmware data is embedded."""
import struct
import unittest
from unittest import mock

from msm5xxx_emulator.detection.devices.audio import ma5_gpio_pin
from msm5xxx_emulator.detection.devices.audio.ma5_gpio_irq.contracts import _SPANS
from thumb_image import ThumbImage

SELECT, READ, HANDLER, REGISTRAR, INSTALL, TABLE = 0x200, 0x240, 0x300, 0x400, 0x500, 0x1000040
AUDIO = {'structural_evidence': {'transport_class': 'delay-table-readback-v1',
    'entries': {'select': SELECT, 'dataread': READ}}}


def _image(pin=5, edge=0, limit=0x2F, row=0x03000C88, select=SELECT):
    image = ThumbImage(b'\xc0\x46' * 0x800)
    code, calls, _, _ = _SPANS['chip_isr'][1]
    image.code(HANDLER, code)
    image.literal(HANDLER + 2, 0x380, 0x01002000)
    for number, offset in enumerate(calls):
        image.call(HANDLER + offset, (select, READ, select, READ, 0x260, select)[number])
    # push; mov r7,r0; cmp r7,#limit; ble; ldr r7,[table]
    image.code(REGISTRAR, f'f0b5 071c {limit:02x}2f 00dd 7047 004f 7047')
    image.literal(REGISTRAR + 10, REGISTRAR + 0x80, TABLE)
    image.code(INSTALL, f'{edge:02x}21 {pin:02x}20 004a')
    image.literal(INSTALL + 4, INSTALL + 0x20, HANDLER | 1)
    image.call(INSTALL + 6, REGISTRAR)
    # start-up row: source, target, size, zero start, zero size
    struct.pack_into('<5I', image, 0x100, 0x800, 0x1000000, 0x100, 0x1000100, 0x100)
    for bank in range(3):
        struct.pack_into('<4I4H', image, 0x840 + 24 * bank, row + 4 * bank, 0x03000CA4 + 4 * bank,
            0x03000CB0 + 4 * bank, 0x0300074C + 4 * bank, 0, 0xFFFF, 0, 0)
    return bytes(image)


def _find(image, layout=(0x03000C80, 2), audio=AUDIO):
    with mock.patch.object(ma5_gpio_pin, 'enabled_controller_layout', return_value=layout, create=True):
        return ma5_gpio_pin.find_ma5_gpio_pin(image, audio)


class MA5GpioPinTests(unittest.TestCase):
    def test_pin_comes_from_the_registration(self):
        for pin in (0, 5, 47):
            self.assertEqual(_find(_image(pin)), pin)

    def test_unproven_registrations_are_rejected(self):
        for change in ({'pin': 48}, {'edge': 1}, {'limit': 0x1F}, {'row': 0x03000C8C}, {'select': 0x280}):
            with self.subTest(change=change):
                self.assertIsNone(_find(_image(**change)))
        self.assertIsNone(_find(_image(), layout=(0x03000620, 2)))
        self.assertIsNone(_find(_image(), layout=None))
        self.assertIsNone(_find(_image(), audio={'static_status': 'rejected'}))

    def test_two_registrations_are_ambiguous(self):
        image = ThumbImage(_image())
        image.code(0x540, '0021 0620 004a')
        image.literal(0x544, 0x560, HANDLER | 1)
        image.call(0x546, REGISTRAR)
        self.assertIsNone(_find(bytes(image)))

    def test_truncated_images_are_rejected(self):
        for end in (0, 0x100, HANDLER + 0x20, REGISTRAR + 4, INSTALL + 8, 0x860):
            self.assertIsNone(_find(_image()[:end]))


if __name__ == '__main__':
    unittest.main()
