"""Synthetic MA5 driver with a fill routine, a switchable interrupt installer and a printing boot caller."""
import types
import unittest

from msm5xxx_emulator.detection.devices.audio.rules import find_ma5_readback_candidate
from msm5xxx_emulator.detection.devices.audio.transport_projection import qemu_ma5_temporary_auto_property
from msm5xxx_emulator.detection.registry import device_domain
from thumb_image import ThumbImage

ma5_gpio_irq = device_domain('audio.ma5_gpio_irq')
BASE, CONTEXT, DIRECTION = 0x02800000, 0x01002340, 0x01002380
INDEX, STATUS, WRITE, READ = 0x100, 0x114, 0x128, 0x178
EMPTY, WAIT, RESET, SELECT, READER, CHECK = 0x200, 0x240, 0x280, 0x300, 0x400, 0x500


def _driver(*, base=5, fill=0x7090, count=0x0A, first=0x60, context=CONTEXT, direction=DIRECTION):
    image = ThumbImage(b'\xc0\x46' * 0x800)
    shift = f'{base:02x}21 c905'
    image.code(INDEX, f'004a 0021 1160 {shift} 0870 7047')
    image.code(STATUS, f'0049 0120 0860 {base:02x}20 c005 0078 7047')
    image.code(WRITE, f'004a 0021 1160 {shift} 8870 7047')
    image.code(WRITE + 0x14, f'0029 09d0 004b 0022 1a60 {base:02x}22 d205 02e0 0378 0130 9370 0139 fad2 7047')
    image.code(WRITE + 0x34, f'0029 08d0 004b 0022 1a60 {base:02x}22 d205 01e0 {fill & 255:02x}{fill >> 8:02x} 0139 fbd2 7047')
    image.code(READ, f'0049 0120 0860 {base:02x}20 c005 8078 7047')
    for at, register in ((INDEX, 2), (STATUS, 1), (WRITE, 2), (WRITE + 0x18, 3), (WRITE + 0x38, 3), (READ, 1)):
        image.literal(at, 0x1C0 + 4 * (at >> 2 & 7), direction)
        image[at + 1] = 0x48 | register
    image.code(EMPTY, '00b5 0022 00000000 962a 01dd 08bc 1847 0132 4008 f6d3 0020 f8e7')
    image.call(EMPTY + 4, STATUS)
    image.code(WAIT, '90b5 071c 0024 00000000 3842 00d0 90bd')
    image.call(WAIT + 6, STATUS)
    image.code(RESET, f'0420 00000000 8020 00000000 0020 00000000 301c c046c046 00000000 071c 02d0 0135 {count:02x}2d ecd3')
    for offset, target in ((2, INDEX), (8, WRITE), (14, WRITE), (24, CHECK)):
        image.call(RESET + offset, target)
    image.code(SELECT, '004a 80b5 1168 0923 db01 c918 0f78 0870 1168 c918 4978 0129 01d1 4006 400e 00000000 381c 80bd')
    image.call(SELECT + 0x1E, INDEX)
    image.literal(SELECT, 0x380, context)
    image[SELECT + 1] = 0x4A
    image.code(READER, 'f0b5 071c 0048')
    image.literal(READER + 4, 0x4C0, context)
    image[READER + 5] = 0x48
    for offset, code in ((0x14, '0320'), (0x6C, '8020'), (0x72, '4020'), (0x84, '4120'), (0x8E, 'f0bd')):
        image.code(READER + offset, code)
    for offset, target in ((0x16, SELECT), (0x1A, EMPTY), (0x4A, WRITE), (0x54, WRITE), (0x5C, WRITE), (0x68, WRITE), (0x6E, WRITE),
                           (0x74, WAIT), (0x86, SELECT), (0x8A, READ)):
        image.call(READER + offset, target)
    image.code(CHECK, f'80b5 c027 c046c046 381c 00000000 c046c046c046c046 {first:02x}28 0cd1 0137 d02f f3d3'
                      'd027 381c 00000000 c046c046c046c046 3c28 03d0 0020 80bd c046c046 0137 e02f efd3 80bd')
    image.call(CHECK + 0x0A, READER)
    image.call(CHECK + 0x24, READER)
    return bytes(image)


class BlockFillDriverTests(unittest.TestCase):
    def test_fill_routine_is_a_second_block_writer(self):
        image = _driver()
        found = find_ma5_readback_candidate(image)
        self.assertEqual((found['static_status'], found.get('base'), found.get('data_offset')), ('candidate', BASE, 2))
        self.assertEqual(found['block_write_offsets'], [WRITE + 0x28, WRITE + 0x44])
        evidence = found['structural_evidence']
        self.assertEqual((evidence['context_pointer'], evidence['context_word_offset']), (CONTEXT, 0))
        config = types.SimpleNamespace(load_address=0, flash_size=len(image), ram_base=0x01000000,
                                       ram_size=0x01000000, audio_transport=found)
        value, reason = qemu_ma5_temporary_auto_property(image, config, audio_pcm=True)
        self.assertIsNone(reason)
        self.assertIn('audio-aperture=2800000:2:ma5', value)

    def test_similar_code_is_rejected(self):
        for change in ({'base': 6}, {'fill': 0x7050}, {'count': 0x0B}, {'first': 0x61}, {'context': 0x01002342}, {'direction': 0x02002380}):
            with self.subTest(change):
                self.assertEqual(find_ma5_readback_candidate(_driver(**change))['static_status'], 'rejected')
        for end in (CHECK + 0x20, READER, WRITE + 0x40):
            self.assertEqual(find_ma5_readback_candidate(_driver()[:end])['static_status'], 'rejected')


class SwitchInstallTests(unittest.TestCase):
    def test_installer_closes_callback_pin_and_flag(self):
        image = ThumbImage(0x800)
        entry = 0x100
        image.code(entry, '00b50049012807d1487800280ed1012048700021004a06e04878002806d0'
                          '002048700022012100200000000008bc1847')
        image.literal(entry + 2, 0x180, 0x01002000)
        image[entry + 3] = 0x49
        image.literal(entry + 0x14, 0x184, 0x341)
        image[entry + 0x15] = 0x4A
        image[entry + 0x26] = 22
        image.call(entry + 0x28, 0x300)
        result = ma5_gpio_irq._span(image, entry, 'install_switch')
        self.assertEqual((result['calls'][0x28], result['literals'][2], result['literals'][0x14], result['pins'][0x26]),
                         (0x300, 0x01002000, 0x341, 22))
        for offset in (0, 4, 0x10, 0x20):
            altered = ThumbImage(image)
            altered[entry + offset] ^= 0x10
            with self.assertRaises(ma5_gpio_irq._Reject):
                ma5_gpio_irq._span(altered, entry, 'install_switch')


class BootCallTests(unittest.TestCase):
    MESSAGE = '2088 0128 06dc 0048 3b1c 0022 0021 0030 00000000'

    def _image(self, message=MESSAGE):
        image = ThumbImage(0x800)
        image.call(0x100, 0x400)
        end = image.code(0x104, message)
        if message:
            image.call(end - 4, 0x600)
        image.call(end, 0x500)
        return bytes(image), end + 4 - 0x100

    def test_a_skippable_message_may_stand_between_the_calls(self):
        for message in ('', self.MESSAGE, self.MESSAGE.replace('0030 ', '').replace('06dc', '05dc')):
            image, size = self._image(message)
            self.assertEqual(ma5_gpio_irq.routing._boot_calls(image, 0x400, 0x500), [(0x100, size)])

    def test_other_code_between_the_calls_is_rejected(self):
        for message in (self.MESSAGE.replace('06dc', '04dc'), self.MESSAGE.replace('0128', '0129'), 'c046'):
            image, _ = self._image(message)
            self.assertEqual(ma5_gpio_irq.routing._boot_calls(image, 0x400, 0x500), [])
        image, _ = self._image()
        self.assertEqual(ma5_gpio_irq.routing._boot_calls(image[:0x112], 0x400, 0x500), [])


if __name__ == '__main__':
    unittest.main()
