"""Synthetic MA5 driver whose ports wait through a delay table; no firmware data is embedded."""
import struct
import types
import unittest

from msm5xxx_emulator.detection.devices.audio.rules import find_ma5_readback_candidate
from msm5xxx_emulator.detection.devices.external_bus.observations.lcd import has_lcd029_output
from msm5xxx_emulator.detection.devices.audio.transport_projection import (
    qemu_ma5_temporary_auto_property)

BASE, STATE = 0x02a00000, 0x01002340
ENTRY = {'delay': 0x100, 'long': 0x120, 'watchdog': 0x140, 'select': 0x200, 'status': 0x280, 'write': 0x300,
    'block': 0x380, 'read': 0x400, 'wait': 0x480, 'reader': 0x500, 'wrapper': 0x580, 'check': 0x600,
    'index': 0x680, 'release': 0x6c0}
WAITS = 0x700


def _emit(image, name, items):
    """Assemble halfwords, ('bl', name), ('b', opcode, label), ('ldr', reg, value) and 'label:' items."""
    entry, at, labels = ENTRY[name], ENTRY[name], {}
    for item in items:
        if isinstance(item, str):
            labels[item[:-1]] = at
        else:
            at += 4 if isinstance(item, tuple) and item[0] == 'bl' else 2
    pool = at = (at + 3) & ~3
    at, sites = entry, {}
    for item in items:
        if isinstance(item, str):
            continue
        if isinstance(item, int):
            words = (item,)
        elif item[0] == 'bl':
            delta = ENTRY[item[1]] - at - 4
            words = (0xf000 | delta >> 12 & 0x7ff, 0xf800 | delta >> 1 & 0x7ff)
        elif item[0] == 'b':
            delta = labels[item[2]] - at - 4 >> 1
            words = (item[1] | delta & (0x7ff if item[1] == 0xe000 else 0xff),)
        else:
            struct.pack_into('<I', image, pool, item[2])
            words = (0x4800 | item[1] << 8 | pool - (at + 4 & ~3) >> 2,)
            pool += 4
        sites[item] = at
        struct.pack_into(f'<{len(words)}H', image, at, *words)
        at += 2 * len(words)
    return sites


def _driver(base=BASE, first=0x60, wait_bit=0x40, delay=0x4770, stored=2, waits=None, released=0x80):
    image = bytearray(b'\xc0\x46' * 0x800)
    shift = [0x2000 | base >> 20, 0x0500]  # movs r0, #base>>20; lsls r0, r0, #20
    delayed = [('ldr', 3, STATE), 0x6818, ('bl', 'delay')]  # ldr r0, [r3]
    leave = [0xbc08, 0x4718]  # pop {r3}; bx r3
    index, served, checked = 'select', [], []
    if waits is not None:
        # count = table[state]: one stub call up to 1, two at 2, else the timed wait
        struct.pack_into('<2I', image, WAITS, *waits)
        delayed = [('ldr', 3, STATE), 0x6818, ('ldr', 3, WAITS), 0x0080, 0x5818, 0x2801, ('b', 0xd800, 'more'),
            'stub:', ('bl', 'delay'), ('b', 0xe000, 'ready'), 'more:', 0x2802, ('b', 0xd800, 'timed'),
            ('bl', 'delay'), ('b', 0xe000, 'stub'), 'timed:', ('bl', 'long'), 'ready:']
        _emit(image, 'long', [0x2000, 0x4770])
        _emit(image, 'watchdog', [0x4770])
        # The index goes through a wrapper, a failed wait selects 0x80 again and the wait feeds the watchdog.
        _emit(image, 'index', [0xb500, ('bl', 'select'), *leave])
        _emit(image, 'release', [0xb500, 0x2000 | released, ('bl', 'index'), *leave])
        index, served = 'index', [('bl', 'watchdog')]
        checked = [0x2800, ('b', 0xda00, 'ok'), ('bl', 'release'), 'ok:']
    struct.pack_into('<H', image, ENTRY['delay'], delay)
    sites = {'write_0': [_emit(image, 'select', [0xb500, 0x1c02, 0x2903, ('b', 0xd000, 'out'),
        *delayed, *shift, 0x7000 | stored, 'out:', *leave])[0x7000 | stored]]}
    sites['read_0'] = [_emit(image, 'status', [0xb500, *delayed, *shift, 0x7800, *leave])[0x7800]]
    sites['write_2'] = [_emit(image, 'write', [0xb500, 0x1c01, *delayed, *shift, 0x7081, *leave])[0x7081],
        _emit(image, 'block', [0xb480, 0x1c02, 0x2700 | base >> 20, 0x053f, ('b', 0xe000, 'next'),
            'loop:', 0x7810, 0x3201, 0x70b8, 'next:', 0x3901, ('b', 0xd200, 'loop'), 0xbc80, 0x4770])[0x70b8]]
    sites['read_2'] = [_emit(image, 'read', [0xb500, *delayed, *shift, 0x7880, *leave])[0x7880]]
    _emit(image, 'wait', [0xb510, 0x1c04, 'poll:', *served, ('bl', 'status'), 0x4020, ('b', 0xd000, 'poll'),
        0x2000, 0xbc10, *leave])
    _emit(image, 'reader', [0xb580, 0x1c07, 0x2101, 0x2003, ('bl', index), 0x1c38, ('bl', 'write'),
        0x2080, ('bl', 'write'), 0x2080, ('bl', 'write'), 0x2000 | wait_bit, ('bl', 'wait'), *checked,
        0x2102, 0x2041, ('bl', index), ('bl', 'read'), 0xbc80, *leave])
    _emit(image, 'wrapper', [0xb500, ('bl', 'reader'), *leave])
    _emit(image, 'check', [0xb580, 0x27c0,
        'one:', 0x1c38, ('bl', 'wrapper'), 0x2800 | first, ('b', 0xd100, 'out'), 0x3701, 0x2fd0,
        ('b', 0xd300, 'one'), 0x27d0,
        'two:', 0x1c38, ('bl', 'wrapper'), 0x283c, ('b', 0xd100, 'out'), 0x3701, 0x2fe0,
        ('b', 0xd300, 'two'), 0x2000, 'out:', 0xbc80, *leave])
    return bytes(image), sites


class MA5DelayTableTests(unittest.TestCase):
    def test_ports_and_sites_come_from_the_code(self):
        for base in (0x02900000, BASE):
            image, sites = _driver(base)
            self.assertFalse(has_lcd029_output(image, 0x01000000, 0x800000))
            found = find_ma5_readback_candidate(image)
            self.assertEqual((found['static_status'], found.get('base'), found.get('data_offset')),
                ('candidate', base, 2))
            self.assertEqual(found['sites'], sites)
            self.assertEqual(found['ram_dependencies'], [(STATE, 4)])

    def test_a_delay_that_waits_and_saves_lr_is_accepted(self):
        image, sites = _driver(delay=0xb5f0)
        found = find_ma5_readback_candidate(image)
        self.assertEqual((found['static_status'], found.get('sites')), ('candidate', sites))

    def test_projects_the_native_aperture(self):
        image, sites = _driver()
        config = types.SimpleNamespace(load_address=0, flash_size=len(image), ram_base=0x01000000,
            ram_size=0x01000000, audio_transport=find_ma5_readback_candidate(image))
        value, reason = qemu_ma5_temporary_auto_property(image, config, audio_pcm=True)
        self.assertIsNone(reason)
        self.assertEqual(value,
            'audio-aperture=2a00000:2:ma5,experimental-ma5-byte-ns=1000,'
            'experimental-ma5-target-rate-hz=48000')
        self.assertEqual(qemu_ma5_temporary_auto_property(image, config, audio_pcm=False),
            (value + ",audio-pcm=off", None))
        self.assertEqual(qemu_ma5_temporary_auto_property(_driver(wait_bit=1)[0], config, audio_pcm=False),
            (None, None))
        config.ram_size = 0x1000  # The delay state is outside RAM.
        self.assertEqual(qemu_ma5_temporary_auto_property(image, config, audio_pcm=True),
            (None, 'consumer-state-unmapped'))

    def test_table_that_never_reaches_the_timed_wait(self):
        image, sites = _driver(waits=(1, 1))
        found = find_ma5_readback_candidate(image)
        self.assertEqual((found['static_status'], found.get('base'), found.get('sites')), ('candidate', BASE, sites))
        for change in ({'waits': (1, 3)}, {'waits': (1, 1), 'released': 0x81}):
            with self.subTest(change=change):
                self.assertEqual(find_ma5_readback_candidate(_driver(**change)[0])['static_status'], 'rejected')

    def test_similar_code_is_rejected(self):
        for change in ({'first': 0x61}, {'wait_bit': 0x20}, {'delay': 0x2000}, {'stored': 1}):
            with self.subTest(change=change):
                self.assertEqual(find_ma5_readback_candidate(_driver(**change)[0])['static_status'], 'rejected')

    def test_a_second_unowned_port_access_is_rejected(self):
        image = bytearray(_driver()[0])
        ENTRY['extra'] = 0x780
        self.addCleanup(ENTRY.pop, 'extra')
        _emit(image, 'extra', [0x2000 | BASE >> 20, 0x0500, 0x7001, 0x4770])
        self.assertEqual(find_ma5_readback_candidate(bytes(image))['static_status'], 'rejected')

    def test_truncated_images_are_rejected(self):
        image, _ = _driver()
        for end in range(0, ENTRY['check'] + 0x2e, 2):  # Up to the last instruction.
            self.assertEqual(find_ma5_readback_candidate(image[:end])['static_status'], 'rejected')


if __name__ == '__main__':
    unittest.main()
