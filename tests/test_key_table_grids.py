"""Synthetic data-only key grid candidates."""
import unittest
import struct
from types import SimpleNamespace
from unittest.mock import patch

from msm5xxx_emulator.detection.devices.input.key_table_grids import (
    GridCandidate, dmss_key_name, find_consecutive_halfword_grids, find_grids,
)
from msm5xxx_emulator.detection.devices.input.key_table_finder import (
    _data_key_findings, find_key_tables, select_scanner_key_table,
)
from msm5xxx_emulator.detection.devices.input.key_table_index import (
    discover_scanner_entries, gpio_scan_evidence, indexed_grid_candidates, input_path_evidence,
    indexed_table_references, references_input_path, scanner_grid_candidates,
)
from msm5xxx_emulator.detection.facts import bind_facts, fact_scope
from msm5xxx_emulator.detection.image_view import ImageView
from test_generic_key_table import fixture
from thumb_fixture import _ThumbImage


class KeyTableGridTests(unittest.TestCase):
    def test_large_matrix_across_conditional_index_and_long_cfg(self):
        a = _ThumbImage(size=0x3000)
        a.at(0x100)
        a.words(0xb5b0)
        a.ldr(5, 'port')
        a.words(0x2400)
        a.label('row')
        a.words(0x7828, 0x2809)
        a.bcond(2, 'next')
        a.words(0x2321)
        a.ldr(1, 'table')
        a.words(0x4358, 0x1840, 0x5d07)
        a.label('next')
        a.words(0x3401, 0x2c21)
        a.bcond(11, 'row')
        a.b('tail')
        a.at(0x200)
        a.pool('port', 0x03000100)
        a.pool('table', 0x2000)
        a.label('tail')
        a.words(*([0x46c0] * 2050))
        a.ldr(1, 'later')
        a.words(0x2304, 0x435a, 0x1852)
        late_load = a.position
        a.words(0x5d17, 0xbdb0)
        a.at((a.position + 3) & ~3)
        a.pool('later', 0x2200)
        a.image[0x2000:0x200a] = b'0123456789'
        a.image[0x2021] = ord("9")
        image = a.finish()
        self.assertIn(late_load, {site for site, *_ in indexed_table_references(image, 0x100)})
        profile = dict(rows=33, columns=9, sense_site=a.labels['row'], senses=list(range(9)))
        candidates = scanner_grid_candidates(image, profile)
        self.assertEqual([(g.column_major, g.geometry_source) for _, g in candidates],
                         [(True, 'flow')])
        profile['senses'][1] = 2
        self.assertIsNone(select_scanner_key_table(image, profile, None))

    def test_stack_search_uses_copied_senses_and_row_bound(self):
        a = _ThumbImage(size=0x500)
        a.at(0x100)
        a.words(0xb5fc)
        a.ldr(1, 'columns')
        a.words(0x4668, 0xc90c, 0xc00c)
        a.ldr(5, 'port')
        a.words(0x2400)
        a.label('row')
        a.words(0x7828, 0x2100)
        a.label('search')
        a.words(0x466a, 0x5c52, 0x4282)
        a.bcond(0, 'found')
        a.words(0x3101, 0x0609, 0x0e09, 0x2904)
        a.bcond(11, 'search')
        a.label('found')
        a.words(0x0088)
        a.ldr(1, 'table')
        a.words(0x1840, 0x5d07, 0x3401, 0x2c04)
        a.bcond(11, 'row')
        a.words(0xbdfc)
        a.at(0x200)
        a.pool('port', 0x03000100)
        a.pool('table', 0x300)
        a.pool('columns', 0x320)
        a.image[0x300:0x310] = b'0123456789*#ABCD'
        a.image[0x320:0x324] = bytes((7, 11, 13, 14))
        image = a.finish()
        profile = dict(entry=0x100, rows=4, columns=4, sense_site=a.labels['row'],
                       senses=[7, 11, 13, 14], dependencies=[(0x320, 8)])
        result = select_scanner_key_table(image, profile, None)
        self.assertEqual(result['codes'], list(image[0x300:0x310]))
        profile['dependencies'] = []
        self.assertIsNone(select_scanner_key_table(image, profile, None))

    def test_arm_indexed_reference(self):
        image = bytearray(0x500)
        code = bytes.fromhex('10402de9 311ea0e3 0430a0e3 0000d1e7 101041e2 '
                             '930000e0 010080e0 0470d0e7 1080bde8')
        image[0x100:0x100 + len(code)] = code
        self.assertEqual(indexed_table_references(bytes(image), 0x100, 'arm'),
                         ((0x11c, 0x300, 1, (1, 4), (0x10c,)),))
        self.assertEqual(indexed_table_references(bytes(image), 0x102, 'arm'), ())
        literal_code = bytes.fromhex('10402de9 18109fe5 0430a0e3 0000d1e7 101041e2 '
                                     '930000e0 010080e0 0470d0e7 1080bde8 10030000')
        image[0x100:0x100 + len(literal_code)] = literal_code
        image[0x300:0x30c] = bytes(range(0x30, 0x3a)) + b'XY'
        entries = tuple(discover_scanner_entries(bytes(image), 'arm'))
        self.assertIn(0x100, entries)
        self.assertEqual(entries, tuple(sorted(set(entries))))
        self.assertTrue(indexed_grid_candidates(bytes(image), 0x100, ((4, 3),), isa='arm'))
        scanner = {'rows': 4, 'columns': 3, 'sense_site': 0x10c}
        self.assertTrue(any(grid.isa == 'arm' for _, grid in scanner_grid_candidates(bytes(image), scanner)))
        adr_code = bytes.fromhex('10402de9 7d1f8fe2 0430a0e3 930000e0 '
                                 '010080e0 0470d0e7 1080bde8')
        image[0x100:0x100 + len(adr_code)] = adr_code
        self.assertIn(0x100, discover_scanner_entries(bytes(image), 'arm'))
        self.assertIn((0x114, 0x300, 1, (1, 4), ()), indexed_table_references(bytes(image), 0x100, 'arm'))
        mov_code = bytes.fromhex('10402de9 001300e3 001040e3 0430a0e3 '
                                 '930000e0 010080e0 0470d0e7 1080bde8')
        image[0x100:0x100 + len(mov_code)] = mov_code
        self.assertIn(0x100, discover_scanner_entries(bytes(image), 'arm'))
        self.assertIn((0x118, 0x300, 1, (1, 4), ()), indexed_table_references(bytes(image), 0x100, 'arm'))

    def test_shifted_halfword_index(self):
        a = _ThumbImage(size=0x500)
        a.at(0x100)
        a.words(0xb510)
        a.ldr(1, 'decoder')
        a.words(0x2308, 0x5c08, 0x3910, 0x4358, 0x1840)
        load = a.position
        a.words(0xf830, 0x7014, 0xbd10)
        a.at(0x200)
        a.pool('decoder', 0x310)
        image = a.finish()
        self.assertIn((load, 0x300, 2, (2, 8), (0x106,)), indexed_table_references(image, 0x100))

    def test_confidence_tiers_keep_data_only_separate(self):
        image, profile, config, _ = fixture()
        proven = next(find_key_tables(image, profile, config))
        self.assertEqual((proven.tier, proven.grid.address), ('proven', 0x300))
        image = bytearray(image)
        struct.pack_into('<H', image, 0x112, 0x2304)
        struct.pack_into('<H', image, 0x116, 0x3910)
        image[0x2f8:0x304] = bytes(range(0x30, 0x3a)) + b'XY'
        profile.update(rows=4, columns=3)
        referenced = next(find_key_tables(bytes(image), profile, config))
        self.assertEqual((referenced.tier, referenced.grid.address), ('code-referenced', 0x2f8))
        table = select_scanner_key_table(bytes(image), profile, config)
        self.assertIsNotNone(table)
        self.assertEqual((table['tier'], table['rows'], table['columns']),
                         ('code-referenced', 4, 3))
        self.assertEqual(table['codes'], list(bytes(image[0x2f8:0x304])))
        only_data = list(find_key_tables(bytes(image[0x2f8:0x304])))
        self.assertTrue(only_data)
        self.assertTrue(all(finding.tier == 'data-only' for finding in only_data))
        self.assertIsNone(select_scanner_key_table(
            bytes(image[0x2f8:0x304]), profile, config))
        sample = bytes(image[0x2f8:0x304])
        with fact_scope():
            bind_facts(sample, ImageView.sparse(((0, sample[:4]), (5, sample[5:]))))
            self.assertEqual(list(find_key_tables(sample)), [])

    def test_data_scan_uses_overlapped_bounded_windows(self):
        image = bytearray(2048)
        image[127:139] = bytes(range(ord('0'), ord('9') + 1)) + b'*#'
        source = ImageView.raw(bytes(image))

        class TrackingView:
            def __init__(self, view):
                self.view = view
                self.sizes = []

            def contiguous_ranges(self, **kwargs):
                return self.view.contiguous_ranges(**kwargs)

            def read(self, address, size, **kwargs):
                self.sizes.append(size)
                return self.view.read(address, size, **kwargs)

        view = TrackingView(source)
        findings = list(_data_key_findings(view, set(), chunk_size=128))
        matches = [finding for finding in findings
                   if finding.grid.address == 127 and finding.grid.rows == 4
                   and finding.grid.columns == 3]
        self.assertTrue(matches)
        self.assertEqual(len({(item.grid.address, item.grid.width, item.grid.stride,
                               item.grid.column_major) for item in matches}), len(matches))
        self.assertGreater(len(view.sizes), 1)
        self.assertLessEqual(max(view.sizes), 128 + 2 * 512)

    def test_gpio_scan_links_input_to_table(self):
        a = _ThumbImage(size=0x500)
        a.at(0x100)
        a.words(0xb570)
        a.ldr(5, 'sense')
        a.ldr(6, 'drive')
        a.words(0x2400)
        a.label('row')
        a.words(0x7034, 0x7828, 0x2304)
        a.ldr(1, 'table')
        a.words(0x4358, 0x1840)
        load = a.position
        a.words(0x5d07, 0x3401, 0x2c04)
        a.bcond(11, 'row')
        a.words(0xbd70)
        a.at(0x200)
        a.pool('sense', 0x03000694)
        a.pool('drive', 0x03000720)
        a.pool('table', 0x300)
        a.image[0x300:0x30c] = bytes(range(0x30, 0x3a)) + b'XY'
        image = a.finish()
        reference = next(r for r in indexed_table_references(image, 0x100) if r[0] == load)
        self.assertTrue(gpio_scan_evidence(image, 0x100, load, reference[4]))
        self.assertEqual(gpio_scan_evidence(image, 0x100, load, ()), ())
        duplicate = reference[:4] + ((),)
        self.assertTrue(input_path_evidence(image, 0x100, (reference, duplicate), ())[(load, 0x300)])
        unrelated = bytearray(image)
        struct.pack_into('<I', unrelated, 0x200, 0x03000698)
        self.assertEqual(gpio_scan_evidence(bytes(unrelated), 0x100, load, reference[4]), ())
        finding = next(find_key_tables(image))
        self.assertEqual((finding.tier, finding.grid.address, finding.load_site),
                         ('code-referenced', 0x300, load))
        finding = next(find_key_tables(image, {}))
        self.assertEqual((finding.tier, finding.grid.address, finding.load_site),
                         ('code-referenced', 0x300, load))

    def test_input_consumer_call(self):
        image, _, config, labels = fixture()
        self.assertTrue(references_input_path(image, 0x100, 0x11c, (labels['queue'],)))
        self.assertEqual(references_input_path(image, 0x100, 0x11c, (0x1a0,)), ())
        self.assertEqual(references_input_path(image, 0x100, 0x300, (labels['queue'],)), ())
        image = bytearray(image)
        struct.pack_into('<H', image, 0x112, 0x2304)
        struct.pack_into('<H', image, 0x116, 0x3910)
        image[0x2f8:0x304] = bytes(range(0x30, 0x3a)) + b'XY'
        with patch('msm5xxx_emulator.detection.devices.input.rules.detect_input_profile',
                   return_value=('input', labels['queue'], None)):
            finding = next(find_key_tables(bytes(image), config=config))
        self.assertEqual((finding.tier, finding.grid.address), ('code-referenced', 0x2f8))

    def test_discover_literal_near_digit_grid(self):
        image, _, _, _ = fixture()
        image = bytearray(image)
        struct.pack_into('<H', image, 0x112, 0x2304)
        struct.pack_into('<H', image, 0x116, 0x3910)
        image[0x2f8:0x304] = bytes(range(0x30, 0x3a)) + b'XY'
        self.assertIn(0x100, discover_scanner_entries(bytes(image)))
        found = indexed_grid_candidates(bytes(image), 0x100, ((4, 3), (5, 4)))
        self.assertTrue(any(g.address == 0x2f8 and g.rows == 4 and g.columns == 3 for _, g in found))
        image[0x2f8:0x304] = bytes(12)
        self.assertEqual(tuple(discover_scanner_entries(bytes(image))), ())
        image[0x2d0:0x2e4] = b''.join(code.to_bytes(2, 'little') for code in range(0x120, 0x12a))
        self.assertIn(0x100, discover_scanner_entries(bytes(image)))

    def test_standard_and_vendor_names(self):
        self.assertEqual([dmss_key_name(x) for x in (0x30, 0x2a, 0x23, 0x50, 0x51, 0x52, 0x54, 0x65)],
                         ['0', '*', '#', 'send', 'end', 'clear', 'up', 'left'])
        self.assertEqual(dmss_key_name(0x9b), 'vendor-0x9b')
        self.assertEqual(dmss_key_name(0x09), 'vendor-0x09')
        self.assertEqual(dmss_key_name(0x0a), 'vendor-0x0a')
        self.assertEqual(dmss_key_name(0xff), 'vendor-0xff')
        self.assertEqual(dmss_key_name(0x123), 'vendor-0x0123')
        standard = GridCandidate(0, 4, 3, 1, 4, True, (0x50, 0x09), encoding='dmss-ascii')
        unknown = GridCandidate(0, 4, 3, 2, 8, True, (0x50, 0x120), encoding='consecutive-halfword-unverified')
        self.assertEqual(standard.names, ('send', 'vendor-0x09'))
        self.assertEqual(unknown.names, ('vendor-0x0050', 'vendor-0x0120'))
        with self.assertRaises(ValueError):
            dmss_key_name(-1)

    def test_mov_pair_reference(self):
        image = bytearray(0x500)
        image[0x100:0x118] = bytes.fromhex(
            '10b5 40f20831 c0f20001 0423 085c 1039 5843 4018 075d 10bd'
        )
        image[0x2f8:0x304] = bytes(range(0x30, 0x3a)) + b'XY'
        self.assertIn((0x114, 0x2f8, 1, (1, 4), (0x10c,)), indexed_table_references(bytes(image), 0x100))
        self.assertIn(0x100, discover_scanner_entries(bytes(image)))
        code = bytes(image[0x100:0x118])
        image[0x100:0x11a] = code[:6] + b'\x00\xbf' + code[6:]
        self.assertIn(0x100, discover_scanner_entries(bytes(image)))
        self.assertIn((0x116, 0x2f8, 1, (1, 4), (0x10e,)), indexed_table_references(bytes(image), 0x100))
        image[0x102:0x106] = b'\x00\xbf\x00\xbf'
        self.assertEqual(indexed_table_references(bytes(image), 0x100), ())
        image = bytearray(0x1000)
        code = bytes.fromhex('10b5 40f60831 c0f20001 0423 085c 1039 5843 4018 075d 10bd')
        image[0x100:0x100 + len(code)] = code
        image[0xaf8:0xb04] = bytes(range(0x30, 0x3a)) + b'XY'
        self.assertIn(0x100, discover_scanner_entries(bytes(image)))
        self.assertIn((0x114, 0xaf8, 1, (1, 4), (0x10c,)), indexed_table_references(bytes(image), 0x100))

    def test_adr_reference(self):
        a = _ThumbImage(size=0x500)
        a.at(0x100)
        a.words(0xb510, 0xa17f, 0x2304, 0x4358, 0x1840, 0x5d07, 0xbd10)
        a.image[0x300:0x30c] = bytes(range(0x30, 0x3a)) + b'XY'
        image = a.finish()
        self.assertIn(0x100, discover_scanner_entries(image))
        self.assertTrue(indexed_grid_candidates(image, 0x100, ((4, 3),)))
        config = SimpleNamespace(load_address=0x10000000, flash_size=len(image))
        self.assertIn(0x100, discover_scanner_entries(image, runtime_base=config.load_address))
        relocated = indexed_grid_candidates(image, 0x100, ((4, 3),), config)
        self.assertTrue(any((grid.address, grid.runtime_address) == (0x300, 0x10000300)
                            for _, grid in relocated))
        scanner = {'rows': 4, 'columns': 3, 'sense_site': 0x10000104}
        self.assertTrue(any(grid.address == 0x300 for _, grid in scanner_grid_candidates(image, scanner, config)))

    def test_scanner_geometry_and_indexed_grid(self):
        image, profile, _, _ = fixture()
        image = bytearray(image)
        struct.pack_into('<H', image, 0x112, 0x2304)
        struct.pack_into('<H', image, 0x116, 0x3910)
        image[0x2f8:0x304] = bytes(range(0x30, 0x3a)) + b'XY'
        profile.update(rows=4, columns=3)
        found = scanner_grid_candidates(bytes(image), profile)
        self.assertEqual(len(found), 1)
        self.assertEqual((found[0][0], found[0][1].address, found[0][1].codes),
                         (0x11c, 0x2f8, tuple(image[0x2f8:0x304])))
        self.assertEqual(found[0][1].geometry_source, 'index')
        self.assertEqual(scanner_grid_candidates(bytes(image[:0x300]), profile), ())
        image = bytes(image)
        with fact_scope():
            bind_facts(image, ImageView.sparse(((0, image[:0x2fa]), (0x2fb, image[0x2fb:]))))
            self.assertEqual(scanner_grid_candidates(image, profile), ())

    def test_reset_copy_maps_runtime_table(self):
        image, profile, config, _ = fixture()
        image = bytearray(image)
        struct.pack_into('<H', image, 0x112, 0x2304)
        struct.pack_into('<H', image, 0x116, 0x3910)
        struct.pack_into('<I', image, 0x200, 0x1000010)
        image[0x2f8:0x304] = bytes(range(0x30, 0x3a)) + b'XY'
        profile.update(rows=4, columns=3)
        copy = SimpleNamespace(source_address=lambda address, size: 0x2f8)
        with patch('msm5xxx_emulator.detection.devices.input.startup_copy.reset_linked_input_copy',
                   return_value=copy):
            found = scanner_grid_candidates(bytes(image), profile, config)
        self.assertEqual((found[0][1].address, found[0][1].runtime_address), (0x2f8, 0x1000000))
        with patch('msm5xxx_emulator.detection.devices.input.startup_copy.reset_linked_input_copy',
                   return_value=None):
            self.assertEqual(scanner_grid_candidates(bytes(image), profile, config), ())

    def test_row_major_byte_grid(self):
        digits = tuple(range(0x30, 0x3a))
        image = bytes(digits + (0x5a, 0x5b))
        candidates = find_grids(image, digits)
        self.assertTrue(any((g.address, g.rows, g.columns, g.stride, g.column_major)
                            == (0, 4, 3, 3, False) for g in candidates))
        all_addresses = {g.address for g in find_grids(image, digits)}
        once = list(find_grids(image, digits, addresses_only=True))
        self.assertEqual({g.address for g in once}, all_addresses)
        self.assertEqual(len(once), len(all_addresses))

    def test_switched_row_and_active_low_bit_search(self):
        a = _ThumbImage(size=0x500)
        a.at(0x100)
        a.words(0xb5b0, 0x2400)
        a.label('row')
        a.words(0x2c07)
        a.bcond(2, 'done')
        # Dispatch the seven row arms to a shared sense read.
        a.words(0xa302, 0x5d1b, 0x005b, 0x449f)
        a.image[0x114:0x11b] = bytes([7] * 7)
        a.at(0x120)
        a.ldr(5, 'port')
        a.label('sense')
        a.words(0x782a, 0x2000)
        a.label('bit')
        a.words(0x2101, 0x4081, 0x4391)  # (1 << column) & ~sense
        a.bcond(0, 'advance')
        a.words(0x00c1, 0x1a09)  # column * 8 - column
        a.ldr(2, 'table')
        a.words(0x1889)
        a.label('load')
        a.words(0x5d0b)
        a.label('advance')
        a.words(0x3001, 0x2804)
        a.bcond(11, 'bit')
        a.words(0x3401, 0x2c07)
        a.bcond(11, 'row')
        a.label('done')
        a.words(0xbdb0)
        a.at(0x200)
        a.pool('port', 0x03000100)
        a.pool('table', 0x300)
        for column in range(4):
            a.image[0x300 + 7 * column:0x304 + 7 * column] = b'0123456789*#ABCD'[4 * column:4 * column + 4]
        image = a.finish()
        profile = dict(rows=7, columns=4, row_counter_register=4, row_loop=a.labels['row'],
                       sense_site=a.labels['sense'], senses=[14, 13, 11, 7],
                       event_load_site=a.labels['load'], event_table=0x300)
        result = select_scanner_key_table(image, profile, None)
        self.assertEqual(result['codes'], list(image[0x300:0x31c]))
        profile['row_counter_register'] = 3
        self.assertIsNone(select_scanner_key_table(image, profile, None))

    def test_thumb_switch_reaches_indexed_load(self):
        source, _, _, _ = fixture()
        image = bytearray(0x100) + bytearray(source)
        struct.pack_into('<H', image, 0x212, 0x2304)
        struct.pack_into('<H', image, 0x216, 0x3910)
        for at, instruction in ((0x100, 0x2802), (0x102, 0xd215),
                                (0x104, 0xa302), (0x106, 0x5c1b),
                                (0x108, 0x005b), (0x10a, 0x449f),
                                (0x130, 0x4770)):
            struct.pack_into('<H', image, at, instruction)
        image[0x110:0x112] = bytes((0x79, 0x79))
        self.assertIn((0x21c, 0x2f8, 1, (1, 4), (0x206, 0x214)), indexed_table_references(bytes(image), 0x100))
        struct.pack_into('<H', image, 0x102, 0x46c0)
        self.assertEqual(indexed_table_references(bytes(image), 0x100), ())

    def test_indexed_literal_base(self):
        image, _, _, _ = fixture()
        image = bytearray(image)
        struct.pack_into('<H', image, 0x112, 0x2304)
        struct.pack_into('<H', image, 0x116, 0x3910)
        self.assertEqual(indexed_table_references(bytes(image), 0x100), ((0x11c, 0x2f8, 1, (1, 4), (0x106, 0x114)),))
        cancelled = bytearray(image)
        struct.pack_into('<H', cancelled, 0x116, 0x1a49)
        self.assertEqual(indexed_table_references(bytes(cancelled), 0x100), ())
        struct.pack_into('<H', image, 0x11a, 0x46c0)
        self.assertEqual(indexed_table_references(bytes(image), 0x100), ())
        self.assertEqual(indexed_table_references(bytes(image[:0x11d]), 0x100), ())

    def test_column_major_padded_and_halfword(self):
        digits = tuple(range(0x120, 0x12a))
        columns = ((digits[0], digits[1], digits[2], digits[3]),
                   (digits[4], digits[5], digits[6], digits[7]),
                   (digits[8], digits[9], 0x150, 0x151))
        data = b''.join(b''.join(x.to_bytes(2, 'little') for x in col) + b'\xee\xee' for col in columns)
        candidates = find_grids(data, digits, 2)
        self.assertTrue(any((g.address, g.rows, g.columns, g.stride, g.column_major, g.codes)
                            == (0, 4, 3, 10, True, sum(columns, ())) for g in candidates))
        odd = b''.join(b''.join(x.to_bytes(2, 'little') for x in col) + b'\xee' for col in columns)
        self.assertTrue(any((g.address, g.rows, g.columns, g.stride, g.column_major, g.codes)
                            == (0, 4, 3, 9, True, sum(columns, ())) for g in find_grids(odd, digits, 2)))
        self.assertTrue(any((g.address, g.rows, g.columns, g.stride, g.column_major, g.codes)
                            == (0, 4, 3, 9, True, sum(columns, ()))
                            for g in find_consecutive_halfword_grids(odd)))
        self.assertEqual(next(find_consecutive_halfword_grids(odd)).encoding, 'consecutive-halfword-unverified')
        self.assertEqual(tuple(find_grids(data[:-12], digits, 2)), ())
        self.assertEqual(tuple(find_grids(data, digits[:-1], 2)), ())
        self.assertEqual(tuple(find_grids(data, digits, True)), ())


if __name__ == '__main__':
    unittest.main()
