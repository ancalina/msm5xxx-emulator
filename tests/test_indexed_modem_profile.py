import struct
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from msm5xxx_emulator.detection.registry import device_domain
from msm5xxx_emulator.qemu.virtual_cell import virtual_cell_scenario

from msm5xxx_emulator.detection.devices.baseband.rules import find_indexed_modem_profile
from msm5xxx_emulator.detection.devices.baseband.rules.traffic import (
    _indexed_consumer_at, _find_indexed_low_writer,
)


def _literal(image, pc, register, value, pool):
    base = (pc + 4) & ~3
    if (pool - base) & 3:
        raise ValueError('unaligned literal')
    image[pc:pc + 2] = struct.pack('<H', 0x4800 | register << 8 | ((pool - base) >> 2))
    struct.pack_into('<I', image, pool, value)


def make_indexed_modem_image():
    image = bytearray(0x4000)
    pools = iter(range(0xb00, 0xb40, 4))

    # Six-word search writer, with two distinct bounded coefficient tables.
    writer = 0x200
    table_i, table_q = 0x1800, 0x1c00
    for index in range(512):
        struct.pack_into('<H', image, table_i + 2 * index, index + 1)
        struct.pack_into('<H', image, table_q + 2 * index, index + 1025)
    _literal(image, writer - 18, 1, table_i, 0x4f4)
    _literal(image, writer - 12, 1, table_q, 0x4f8)
    _literal(image, writer, 1, 0x030002a0, 0x5fc)
    struct.pack_into('<H', image, writer + 2, 0x3920)
    for offset in range(4, 16, 2):
        struct.pack_into('<H', image, writer + offset, 0x8289)

    # Second indexed search-result consumer.
    consumer = 0x300
    _literal(image, consumer, 3, 0x030002a0, 0x60c)
    for offset, opcode in ((2, 0x3b20), (4, 0x8b99), (6, 0x8b9b),
                           (8, 0x0055), (10, 0x182d), (12, 0x8729),
                           (14, 0x862b)):
        struct.pack_into('<H', image, consumer + offset, opcode)

    # C80 callback descriptor rows 1, 6 and 30.
    descriptor = 0x2400
    for row, mask in ((1, 0x100), (6, 0x10), (7, 0x80), (30, 0x200)):
        struct.pack_into('<III', image, descriptor + (row - 7) * 28,
                         0x03000c80, 0x03000c94, mask)

    # D00 FIFO consumer and helper path.
    reader = 0x400
    _literal(image, reader, 2, 0x03000d40, 0x610)
    struct.pack_into('<7H', image, reader + 4, 0x2100, 0x8311, 0, 0,
                     0x2206, 0x3830, 0xf000)
    target = 0x560
    struct.pack_into('<H', image, reader + 18, 0xf800 | (target - reader - 20) // 2)
    struct.pack_into('<H', image, target + 6, 0x8804)
    struct.pack_into('<H', image, target + 14, 0x53cc)

    # D00 sync and paging mode setters.
    sync, paging = 0x800, 0x840
    _literal(image, sync, 4, 0x03000d00, 0x900)
    _literal(image, paging, 5, 0x03000d00, 0x904)
    struct.pack_into('<H', image, sync + 4, 0x2240)
    struct.pack_into('<H', image, sync + 12, 0x8121)
    struct.pack_into('<H', image, paging + 4, 0x2220)
    struct.pack_into('<H', image, paging + 12, 0x8129)

    # Linked 14-byte low request writer.
    low = 0xa00
    low_stores = ((4, 0x7008), (10, 0x7111), (18, 0x7011),
                  (26, 0x7311), (52, 0x7111), (162, 0x7208),
                  (166, 0x7308), (182, 0x7010), (186, 0x7110),
                  (188, 0x7211), (192, 0x7310), (198, 0x7014),
                  (202, 0x7110), (206, 0x7210))
    for delta, opcode in low_stores:
        struct.pack_into('<H', image, low + delta, opcode)
    for delta, opcode in ((16, 0x3a30), (24, 0x3a10), (50, 0x3a40),
                          (0xa0, 0x3930), (0xb4, 0x3a20),
                          (0xc4, 0x3a10)):
        struct.pack_into('<H', image, low + delta, opcode)
    for delta, reg in ((0, 1), (6, 2), (14, 2), (22, 2), (0x30, 2),
                       (0x9c, 1), (0xb2, 2), (0xc2, 2)):
        _literal(image, low + delta, reg, 0x03000040, next(pools))

    struct.pack_into('<II', image, 0x3500, 0x6030b9c7, 0x0b105aa5)
    return bytes(image), {'writer': writer, 'consumer': consumer,
                          'descriptor': descriptor, 'reader': reader,
                          'sync_mode': sync, 'paging_mode': paging,
                          'low_writer': low}


class IndexedModemProfileTests(unittest.TestCase):
    def test_synthetic_indexed_profile(self):
        image, offsets = make_indexed_modem_image()
        result = find_indexed_modem_profile(image)
        self.assertTrue(result['accepted'], result.get('reject_reason'))
        for key in ('writer', 'consumer', 'descriptor', 'decoder', 'sync_mode',
                    'paging_mode', 'low_writer'):
            self.assertIn(key, result)
        self.assertEqual(result['low_writer'], offsets['low_writer'])

    def test_second_mask_load_and_fixed_halfword_encoder(self):
        image, offsets = make_indexed_modem_image()
        data = bytearray(image)
        writer = offsets['writer']
        struct.pack_into('<H', data, writer - 12, 0)
        _literal(data, writer - 14, 1, struct.unpack_from('<I', data, 0x4f8)[0], 0x4f8)
        self.assertTrue(find_indexed_modem_profile(bytes(data))['accepted'])
        descriptor = offsets['descriptor']
        struct.pack_into('<III', data, descriptor - 56, 0x03000c80, 0x03000c94, 8)
        # ARM literal and relative tail branch into a synthetic post-index loop.
        struct.pack_into('<III', data, 0x3000, 0xe59f0000, 0xea00000d, 0x03000484)
        struct.pack_into('<6I', data, 0x3040,
                         0xe4d13001, 0xe4d14001, 0xe1833404,  # read and pack bytes
                         0xe1c030b0, 0xe1510002, 0xbafffff9)  # STRH, CMP, BLT
        profile = find_indexed_modem_profile(bytes(data))
        self.assertTrue(profile.get('encoder'), profile)
        for site in (descriptor - 48, 0x3007, 0x3008, 0x3048, 0x304e, 0x3054):
            broken = data.copy()
            broken[site] ^= 1
            self.assertFalse(find_indexed_modem_profile(bytes(broken)).get('encoder'), site)
        projection = device_domain('baseband.transport_projection')
        config = SimpleNamespace(load_address=0, image_offset=0,
                                 chip_layout=SimpleNamespace(family='MSM5100-style'))
        scenario = virtual_cell_scenario(True)
        with patch.object(projection, 'c80_rex_irq_profile', return_value='enabled'):
            props, reason = projection.qemu_virtual_cell_property(bytes(data), config, scenario)
            self.assertEqual(reason, 'indexed-access-only')
            self.assertIn('access-response-probe=on', props)
            self.assertIn('tx-init-probe=f4240:1312d00', props)
            self.assertNotIn('access-assignment-code', props)
            strict = dict(scenario, allow_receive_only=False)
            self.assertEqual(projection.qemu_virtual_cell_property(bytes(data), config, strict),
                             (None, 'indexed-access-only'))
            props, reason = projection.qemu_virtual_cell_property(image, config, scenario)
            self.assertEqual(reason, 'legacy-receive-only')
            self.assertNotIn('tx-init-probe', props)
            config.chip_layout = None
            self.assertIsNone(projection.qemu_virtual_cell_property(bytes(data), config, scenario)[0])

    def test_indexed_consumer_and_low_writer_reject_changed_action(self):
        image, offsets = make_indexed_modem_image()
        consumer = offsets['consumer']
        self.assertTrue(_indexed_consumer_at(image, consumer))
        broken = bytearray(image)
        struct.pack_into('<H', broken, consumer + 14, 0x8629)
        self.assertFalse(_indexed_consumer_at(bytes(broken), consumer))
        self.assertEqual(_find_indexed_low_writer(image), offsets['low_writer'])
        for position, replacement in ((206, 0x7208), (50, 0x3a3c), (8, 0x2200)):
            broken = bytearray(image)
            struct.pack_into('<H', broken, offsets['low_writer'] + position, replacement)
            self.assertIsNone(_find_indexed_low_writer(bytes(broken)))


if __name__ == '__main__':
    unittest.main()
