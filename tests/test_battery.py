import threading
import struct
import unittest
from unittest.mock import Mock

from corpus import snippet, firmware_path
from msm5xxx_emulator.detection.devices.sbi.battery import find_battery_profile, raw_for_level, dc0_raw_for_level, a00_raw_for_level, validate_level
from msm5xxx_emulator.detection.contracts import loaded_source_matches
from msm5xxx_emulator.qemu.transport import Transport


class BatteryTests(unittest.TestCase):
    def test_flag_policy_binds_sampler_queries_literals_and_loaded_code(self):
        image = bytearray(0x200000)
        for name, start, end in (('reader', 0x1005c, 0x100f8), ('sampler', 0x10186, 0x10256),
                                 ('setter', 0x506d4, 0x50858), ('getter', 0x50858, 0x5095a),
                                 ('bar', 0x107c30, 0x107d40), ('bias', 0x11f08c, 0x11f0b8),
                                 ('producer', 0x11f0b8, 0x11f25c)):
            image[start:end] = snippet('test_battery', 'flags_' + name)
        pools = snippet('test_battery', 'flags_literals')
        for offset in range(0, len(pools), 8):
            address, value = struct.unpack_from('<II', pools, offset)
            struct.pack_into('<I', image, address, value)
        original = bytes(image)
        profile = find_battery_profile(original, 0x1000000, 0x800000)
        self.assertEqual([profile[k] for k in ('empty', 'bar1', 'bar2', 'margin_address')],
                         [0x1236e1b, 0x12413ea, 0x12413eb, 0x123eb61])
        self.assertEqual(profile['source_bias'],
                         (0x123716f, 0x1181af0, 0x1235cd4, 0x1235ce9, 0x118afb8, 0x11c1de2))
        self.assertEqual(profile['raw_bounds'], (90, 255))
        self.assertTrue(loaded_source_matches(profile, original, original))
        for pc in (0x11f0d0, 0x101b6, 0x50858 + 58, 0x506d4 + 51):
            changed = bytearray(original)
            changed[pc] ^= 1
            self.assertIsNone(find_battery_profile(bytes(changed), 0x1000000, 0x800000))
        for pc, target in ((0x107c58, 0x506d4), (0x101c4, 0x10050), (0x11f184, 0x50858)):
            changed = bytearray(original)
            delta = target - pc - 4
            struct.pack_into('<HH', changed, pc, 0xf000 | (delta >> 12 & 0x7ff), 0xf800 | (delta >> 1 & 0x7ff))
            self.assertIsNone(find_battery_profile(bytes(changed), 0x1000000, 0x800000))
        for start, _ in (*profile['code_intervals'], *profile['literal_intervals']):
            changed = bytearray(original)
            changed[start] ^= 1
            self.assertFalse(loaded_source_matches(profile, original, bytes(changed)))
        image[-1] ^= 1
        self.assertEqual(find_battery_profile(bytes(image), 0x1000000, 0x800000), profile)
        self.assertIsNone(find_battery_profile(original, 0x14000000, 0x800000))

    def test_live_flag_curve_tracks_margin_bias_pending_and_default(self):
        transport = object.__new__(Transport)
        transport._battery_lock = threading.Lock()
        transport._battery_profile = dict(selector=0x40, margin=13, margin_address=0x100, raw_bounds=(90, 255))
        transport._battery_level, transport._battery_raw = -1, 194
        transport._battery_default_raw = 194
        transport._battery_pending, transport._battery_error = False, ''
        transport._network_monitor = Mock()
        transport._network_monitor.battery_curve.side_effect = [
            (164, 178, 187, 8), (164, 178, 187, 13), (151, 165, 174, 13), (0, 0, 0, 0), (151, 165, 174, 13)]
        self.assertEqual(transport.set_battery_level(100)['raw'], 196)
        transport._apply_battery()
        self.assertEqual(transport.battery_state()['raw'], 201)
        transport._apply_battery()
        self.assertEqual(transport.battery_state()['raw'], 188)
        transport._apply_battery()
        self.assertTrue(transport.battery_state()['pending'])
        self.assertEqual(transport._network_monitor.set_battery_input.call_count, 3)
        transport._apply_battery()
        self.assertFalse(transport.battery_state()['pending'])
        self.assertEqual(transport._network_monitor.set_battery_input.call_count, 4)
        self.assertEqual(transport.set_battery_level(-1)['raw'], 194)
        transport._network_monitor.set_battery_input.assert_called_with(0x40, None)
        self.assertEqual(transport._network_monitor.battery_curve.call_count, 5)

    def test_a00_inverse_and_live_descriptor_retargeting(self):
        self.assertEqual([a00_raw_for_level(n, 0, 255, 172, 202) for n in (-1, 0, 50, 100)],
                         [194, 172, 187, 202])
        self.assertEqual([a00_raw_for_level(n, 129, 69, 172, 202) for n in (0, 50, 100)],
                         [175, 180, 184])
        for calibration in ((0, 0, 172, 202), (True, 255, 172, 202), (250, 255, 172, 202)):
            with self.assertRaisesRegex(ValueError, 'not ready'):
                a00_raw_for_level(50, *calibration)
        transport = object.__new__(Transport)
        transport._battery_lock = threading.Lock()
        transport._battery_profile = dict(bus='a00', selector=0, scaled_low=172, scaled_full=202)
        transport._battery_level, transport._battery_raw = -1, 194
        transport._battery_default_raw = 194
        transport._battery_pending, transport._battery_error = False, ''
        transport._network_monitor = Mock()
        transport._network_monitor.battery_curve.side_effect = [(0, 255, 0x42), (0, 255, 0x44), (0, 255, 0x44)]
        self.assertEqual(transport.set_battery_level(50)['raw'], 187)
        transport._network_monitor.set_battery_input.assert_called_with(0x42, 187, bus='a00')
        transport._apply_battery()
        transport._network_monitor.set_battery_input.assert_called_with(0x44, 187, bus='a00')
        transport._apply_battery()
        self.assertEqual(transport._network_monitor.set_battery_input.call_count, 2)
        transport.set_battery_level(-1)
        transport._network_monitor.set_battery_input.assert_called_with(0, None, bus='a00')

    def test_a00_profile_binds_adc_consumer_and_external_ram(self):
        cases = (('Audiovox/CDM-8910/T115VM3M01C2.169_JTAG/T115VM3M01C2.169_JTAG.bin', 172, 202),
                 ('Pantech/PN-300/D0300VEM01_1.238_JTAG/D0300VEM01_1.238_JTAG.bin', 165, 216))
        for name, low, full in cases:
            with self.subTest(name=name):
                image = firmware_path('incoming-msm5xxx-all-manufacturers-20260726', name).read_bytes()
                profile = find_battery_profile(image, 0x14000000, 0x800000)
                self.assertEqual((profile['bus'], profile['scaled_low'], profile['scaled_full']),
                                 ('a00', low, full))
                self.assertTrue(loaded_source_matches(profile, image, image))
                self.assertIsNone(find_battery_profile(image, 0x1000000, 0x800000))
                changed = bytearray(image)
                changed[profile['code_intervals'][2][0] + 4] ^= 1
                self.assertIsNone(find_battery_profile(bytes(changed), 0x14000000, 0x800000))
                self.assertFalse(loaded_source_matches(profile, image, bytes(changed)))

    def test_dc0_source_inverse_live_setting_and_exact_default(self):
        self.assertEqual([dc0_raw_for_level(n, 24, 220, 0) for n in (-1, 0, 50, 100)],
                         [255, 215, 227, 255])
        self.assertEqual([dc0_raw_for_level(n, 24, 220, 8) for n in (0, 50, 100)],
                         [208, 220, 255])
        for calibration in ((0, 0, 0), (True, 220, 0), (24, 220, 256), (24, 220, 42)):
            with self.assertRaisesRegex(ValueError, 'not ready'):
                dc0_raw_for_level(50, *calibration)
        transport = object.__new__(Transport)
        transport._battery_lock = threading.Lock()
        transport._battery_profile = dict(bus='dc0', selector=2)
        transport._battery_level, transport._battery_raw = -1, 255
        transport._battery_default_raw = 255
        transport._battery_pending, transport._battery_error = False, ''
        transport._network_monitor = Mock()
        transport._network_monitor.battery_curve.return_value = (24, 220, 0)
        self.assertEqual(transport.set_battery_level(50)['raw'], 227)
        transport._network_monitor.set_battery_input.assert_called_with(2, 227, bus='dc0')
        transport._network_monitor.battery_curve.return_value = (24, 220, 8)
        transport._apply_battery()
        self.assertEqual(transport.battery_state()['raw'], 220)
        transport.set_battery_level(-1)
        transport._network_monitor.set_battery_input.assert_called_with(2, 255, bus='dc0')

    def test_dc0_profile_binds_calibration_filter_and_loaded_sources(self):
        image = firmware_path('KTFT_X3500_verX3p56.73.0_riffdump_clean.bin').read_bytes()
        profile = find_battery_profile(image, 0x1000000, 0x1000000)
        self.assertEqual((profile['bus'], profile['minimum'], profile['span'], profile['default_raw']),
                         ('dc0', 0x100570e, 0x1005710, 255))
        self.assertTrue(loaded_source_matches(profile, image, image))
        changed = bytearray(image)
        changed[profile['code_intervals'][-1][0] + 4] ^= 1
        self.assertIsNone(find_battery_profile(bytes(changed), 0x1000000, 0x1000000))
        self.assertFalse(loaded_source_matches(profile, image, bytes(changed)))
        self.assertIsNone(find_battery_profile(image, 0x14000000, 0x1000000))

    def test_firmware_curve_default_endpoints_and_validation(self):
        self.assertEqual([raw_for_level(n, 174, 190, 200, 13) for n in (-1, 0, 50, 100)],
                         [194, 173, 194, 214])
        self.assertEqual(raw_for_level(100, 174, 192, 202, 7), 210)
        self.assertEqual(raw_for_level(0, 80, 100, 120, 7), 79)
        self.assertEqual([raw_for_level(n, 124, 156, 176, 24) for n in (0, 50, 100)],
                         [123, 162, 201])
        self.assertEqual([raw_for_level(n, 166, 181, 190, 7, (10, 10), (90, 245))
                          for n in (0, 40, 100)], [155, 176, 208])
        for value in (True, None, 1.5, -2, 101):
            with self.assertRaises(ValueError):
                validate_level(value)
        for curve in ((0, 0, 0, 0), (174, 170, 200, 13), (174, 190, 250, 13)):
            with self.assertRaisesRegex(ValueError, 'not ready'):
                raw_for_level(50, *curve)
        for adc_margin, bounds in ((None, (0, 255)), ((True, 0), (0, 255)),
                                   ((0, 0), (True, 255)), ((0, 0), (245, 90)),
                                   ((10, 10), (90, 200)), ((10, 10), (160, 245))):
            with self.assertRaisesRegex(ValueError, 'not ready'):
                raw_for_level(50, 166, 181, 190, 7, adc_margin, bounds)

    def test_source_signature_binds_literals_and_rejects_mutated_policy(self):
        image = bytearray(0x200000)
        image[0x10050:0x100e8] = snippet('test_battery', 'reader')
        image[0x10a550:0x10a638] = snippet('test_battery', 'bars')
        profile = find_battery_profile(bytes(image), 0x1000000, 0x800000)
        self.assertEqual({key: profile[key] for key in ('entry', 'empty', 'bar1', 'bar2', 'margin')},
                         dict(entry=0x10a550, empty=0x11f50f2, bar1=0x11872f7, bar2=0x11872f8, margin=13))
        relocated = bytearray(image)
        relocated[0x10a556] ^= 1
        self.assertEqual(profile['selector'], 0x40)
        self.assertFalse(loaded_source_matches(profile, bytes(image), bytes(relocated)))
        self.assertIsNone(find_battery_profile(bytes(image), 0x14000000, 0x800000))
        image[0x10a566] ^= 1
        self.assertIsNone(find_battery_profile(bytes(image), 0x1000000, 0x800000))

    def test_conditional_icon_writer_uses_its_channel_two_mux(self):
        image = bytearray(0x200000)
        image[0x1005c:0x100f8] = snippet('test_battery', 'x7500_reader')
        image[0xeb12c:0xeb214] = snippet('test_battery', 'x7500_bars')
        profile = find_battery_profile(bytes(image), 0x1000000, 0x800000)
        self.assertEqual({key: profile[key] for key in ('empty', 'bar1', 'bar2', 'margin', 'selector')},
                         dict(empty=0x10cedfc, bar1=0x126db4a, bar2=0x126db4b, margin=7, selector=0x20))

    def test_strict_bar_thresholds_bind_their_own_calibration_literal(self):
        image = bytearray(0x400000)
        image[0x10050:0x100f8] = snippet('test_battery', 'x700_reader')
        image[0xfd614:0xfd6f8] = snippet('test_battery', 'x700_bars')
        image[0x14aff0:0x14b230] = snippet('test_battery', 'x700_correction')
        profile = find_battery_profile(bytes(image), 0x1000000, 0x800000)
        self.assertEqual((profile['empty'], profile['bar_adjustment'], profile['margin']),
                         (0x12ae9fb, -1, 24))
        self.assertEqual(profile['correction'], 0x12cfa1c)
        changed = bytearray(image)
        changed[0x14aff0 + 68] ^= 1
        self.assertFalse(loaded_source_matches(profile, bytes(image), bytes(changed)))
        changed[0x14aff0 + 12] ^= 1
        self.assertIsNone(find_battery_profile(bytes(changed), 0x1000000, 0x800000))
        # The alert flag literal is adjacent in RAM but does not own empty calibration.
        pool = ((0xfd614 + 154 + 4) & ~3) + image[0xfd614 + 154] * 4
        image[pool:pool + 4] = (int.from_bytes(image[pool:pool + 4], 'little') + 256).to_bytes(4, 'little')
        self.assertEqual(find_battery_profile(bytes(image), 0x1000000, 0x800000)['empty'], 0x12ae9fb)

    def test_ring_filter_binds_its_producer_and_adc_input_bounds(self):
        image = bytearray(0x400000)
        image[0x10050:0x100ec] = snippet('test_battery', 'x430_reader')
        image[0xfc4f8:0xfc5d8] = snippet('test_battery', 'x430_bars')
        image[0xf5208:0xf5328] = snippet('test_battery', 'x430_producer')
        profile = find_battery_profile(bytes(image), 0x1000000, 0x800000)
        self.assertEqual((profile['adc_margin'], profile['raw_bounds'], profile['selector']),
                         ((10, 10), (90, 245), 0x40))
        changed = bytearray(image)
        changed[0xf5228] = 4  # The source's charging adjustment is three.
        self.assertIsNone(find_battery_profile(bytes(changed), 0x1000000, 0x800000))
        self.assertFalse(loaded_source_matches(profile, bytes(image), bytes(changed)))

    def test_live_update_waits_for_calibration_and_restores_exact_default(self):
        transport = object.__new__(Transport)
        transport._battery_lock = threading.Lock()
        transport._battery_profile = {'empty': 1, 'bar1': 2, 'bar2': 3, 'margin': 13, 'selector': 0x40}
        transport._battery_level, transport._battery_raw = -1, 194
        transport._battery_default_raw = 194
        transport._battery_pending, transport._battery_error = False, ''
        transport._network_monitor = Mock()
        transport._network_monitor.battery_curve.side_effect = [(0, 0, 0), (174, 190, 200)]
        self.assertTrue(transport.set_battery_level(100)['pending'])
        transport._network_monitor.set_battery_input.assert_not_called()
        transport._apply_battery()
        self.assertEqual(transport.battery_state()['raw'], 214)
        self.assertFalse(transport.battery_state()['pending'])
        transport.set_battery_level(-1)
        transport._network_monitor.set_battery_input.assert_called_with(0x40, None)
        transport._network_monitor.set_battery_input.side_effect = RuntimeError('native failure')
        self.assertEqual(transport.set_battery_level(-1)['error'], 'native failure')
        self.assertEqual(transport.battery_state()['raw'], 194)
        transport._network_monitor.set_battery_input.side_effect = None
        transport._battery_default_raw = 220
        transport.set_battery_level(-1)
        transport._network_monitor.set_battery_input.assert_called_with(0x40, None)
        self.assertEqual(transport.battery_state()['raw'], 220)

    def test_transport_tracks_calibration_without_rewriting_stable_input(self):
        transport = object.__new__(Transport)
        transport._battery_lock = threading.Lock()
        transport._battery_profile = {'margin': 24, 'selector': 0x20}
        transport._battery_level, transport._battery_raw = -1, 194
        transport._battery_default_raw = 194
        transport._battery_pending, transport._battery_error = False, ''
        transport._network_monitor = Mock()
        transport._network_monitor.battery_curve.side_effect = [
            (124, 156, 176)] + [(119, 151, 171)] * 4
        self.assertEqual(transport.set_battery_level(0)['raw'], 123)
        transport._apply_battery()
        self.assertEqual(transport.battery_state()['raw'], 118)
        transport._apply_battery()
        self.assertEqual(transport._network_monitor.set_battery_input.call_count, 2)
        transport._network_monitor.set_battery_input.side_effect = RuntimeError('native failure')
        self.assertEqual(transport.set_battery_level(0)['error'], 'native failure')
        transport._network_monitor.set_battery_input.side_effect = None
        transport._apply_battery()
        self.assertEqual(transport._network_monitor.set_battery_input.call_count, 4)
        self.assertEqual(transport.battery_state()['error'], '')
        transport.set_battery_level(-1)
        transport._apply_battery()
        transport._network_monitor.set_battery_input.assert_called_with(0x20, None)
        self.assertEqual(transport._network_monitor.battery_curve.call_count, 5)
