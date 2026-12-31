"""Synthetic MA2 driver that saves every index it selects, with its interrupt route."""
from types import SimpleNamespace
import unittest

from msm5xxx_emulator.detection.devices.audio.rules.saved_index_ma2 import SOURCE_CLASS, find_saved_index_ma2
from msm5xxx_emulator.detection.devices.audio.rules.transport import find_audio_transport
from msm5xxx_emulator.detection.devices.audio.transport_projection import qemu_audio_aperture, qemu_audio_irq_property
from thumb_fixtures import ThumbImage

DELAY, WRITER, BLOCK, READER, PAGE, RESTORE = 0x100, 0x200, 0x280, 0x300, 0x380, 0x400
STATUS, DISPATCH, ADD, INSTALL, START, CALLBACK = (0x480, 0x500), 0x600, 0x800, 0x900, 0xA00, 0xB00
STATE, SLOTS, TABLE = 0x01000130, 0x01000200, 0x01000400
ROW = TABLE + 3 * 0x1C


def image(*, base='0522d205', read_base='0527ff05', second='0c20', delay=DELAY, page=PAGE, mask=2, status=0x03000624,
          slots=SLOTS, add_state=STATE + 16):
    call = '00000000'
    p = ThumbImage(0x4000)
    p.code(DELAY, '7047')
    p.code(WRITER, f'00b5{base}004b107058739170{call}00bd', ((0xE, DELAY),), ((6, STATE),))
    p.code(BLOCK, f'b0b5141c0f1c0525ed05004928704873{call}002005e039780137a97001300004000ca042f7dbb0bd', ((0x10, delay),), ((10, STATE),))
    p.code(READER, f'80b5{read_base}004938704873{call}b87880bd', ((0xC, DELAY),), ((6, STATE),))
    p.code(PAGE, f'80b5c707ff0f0f20391c{call}0048077780bd', ((10, WRITER),), ((14, STATE - 16),))
    p.code(RESTORE, f'80b5004fb87b{call}f87b0521c9057873787b087080bd', ((6, PAGE),), ((2, STATE),))
    for at, (first, last) in zip(STATUS, (('0820', '0920'), ('0b20', second))):
        p.code(at, f'80b50020{call}{first}{call}071c{last}{call}390208430004000c80bd', ((4, page), (10, READER), (18, READER)))
    p.code(DISPATCH, f'f0b50024004ffd1d1935687800282ad0{call}0020{call}004e002708e0b8003058002801d0{call}781c07063f0e68788742f3db'
           f'601c0106090e201c0c1c0a280adc{call}a979004f0840e4d1{call}b98c0840dfd10120{call}{call}f0bd',
           ((0x10, DELAY), (0x16, DELAY), (0x28, DELAY), (0x46, STATUS[1]), (0x52, STATUS[0]), (0x5E, DELAY), (0x62, RESTORE)),
           ((4, STATE - 16), (0x1A, SLOTS), (0x4C, STATE - 16)))
    p.code(ADD, 'b0b5011c004c00236778db43042f0fdc004a002085005559002d04d18300d150791c6170', (), ((4, add_state), (0x10, slots)))
    p.code(INSTALL, '1c206043004940184761', (), ((4, TABLE),))
    p.code(START, f'0049 0320 {call} 0048 {call} 7047'.replace(' ', ''), ((4, INSTALL), (10, ADD)),
           ((0, DISPATCH | 1), (8, CALLBACK | 1)))
    p.startup_copy(0x1000, 0x2000, 0x01000000, 0x800)
    p.words(0x2000 + ROW - 0x01000000, status, status + 8, mask, 0x010003C0, 0x010003C4, 0x101, 0)
    return bytes(p.data)


CONFIG = SimpleNamespace(load_address=0, flash_size=0x4000, ram_base=0x01000000, ram_size=0x200000,
                         rex_irq_status_address=None, rex_irq_enable_address=None)


class SavedIndexMa2Tests(unittest.TestCase):
    def test_port_and_interrupt(self):
        audio = find_audio_transport(image())
        self.assertEqual((audio['source_class'], audio['family'], audio['base'], audio['data_offset']),
                         (SOURCE_CLASS, 'ma2', 0x02800000, 2))
        self.assertIsNotNone(qemu_audio_aperture(audio))
        self.assertEqual(qemu_audio_irq_property(audio, CONFIG),
                         (f'audio-irq-route={ROW:x}:3000624:300062c:2:10003c0:10003c4:{DISPATCH:x}:{STATE + 12:x}:{SLOTS:x}:{CALLBACK:x}:2', None))

    def test_other_ports_are_rejected(self):
        for changes in ({'read_base': '0527bf05'}, {'second': '0d20'}, {'delay': READER}, {'page': WRITER}, {'base': '0522d204'}):
            with self.subTest(changes):
                self.assertIsNone(find_saved_index_ma2(image(**changes)))
        for size in (0, WRITER + 10, READER + 8, STATUS[1] + 6):
            with self.subTest(size=size):
                self.assertIsNone(find_saved_index_ma2(image()[:size]))

    def test_an_open_interrupt_route_keeps_only_the_port(self):
        for changes in ({'mask': 3}, {'status': 0x03000600}, {'slots': SLOTS + 4}, {'add_state': STATE}):
            with self.subTest(changes):
                self.assertNotIn('irq_controller_candidate', find_saved_index_ma2(image(**changes)))
        for size in (DISPATCH + 8, ADD + 0x20, START + 4, 0x2000):
            with self.subTest(size=size):
                self.assertNotIn('irq_controller_candidate', find_saved_index_ma2(image()[:size]))


if __name__ == '__main__':
    unittest.main()
