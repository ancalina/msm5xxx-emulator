"""Synthetic Thumb scanner and driver event posts."""
import struct
import unittest
from types import SimpleNamespace

from msm5xxx_emulator.detection.devices.input.key_observation import observation_point
from test_qemu_input_transport import _thumb_bl_bytes


def words(*values):
    return struct.pack("<" + "H" * len(values), *values)


class KeyObservationTests(unittest.TestCase):
    def setUp(self):
        self.config = SimpleNamespace(load_address=0x1000, flash_size=0x80)

    def test_validated_enqueue_requires_matching_byte_store(self):
        profile = dict(raw_enqueue_store=0x1010, raw_enqueue_register=7,
                       raw_ring=0x2000, raw_dequeue=0x1020, raw_task_entry=0x1030)
        image = bytes(16) + words(0x7007)  # strb r7, [r0]
        self.assertEqual(observation_point(image, profile, self.config), (0x1010, 7))
        for bad in (dict(profile, raw_enqueue_register=0), dict(profile, raw_task_entry=None),
                    dict(profile, raw_enqueue_store=0x1030)):
            self.assertIsNone(observation_point(image, bad, self.config))

    def test_event_passed_to_byte_queue(self):
        # ldrb r4, [r0, r1]; adds r0, r4, #0; bl post; bx lr
        caller = words(0x5c44, 0x1c20) + _thumb_bl_bytes(4, 12) + words(0x4770, 0x46c0)
        profile = dict(event_load_site=0, event_register=4)
        post = words(0x7008, 0x4770)  # strb r0, [r1]; bx lr
        self.assertEqual(observation_point(caller + post, profile, self.config), (0x1004, 0))
        self.assertIsNone(observation_point(caller + words(0x4770), profile, self.config))
        self.assertIsNone(observation_point(caller + post, dict(profile, event_register=1), self.config))

    def test_active_row_appends_to_scanner_buffer_without_a_table(self):
        # Released low nibble jumps over ldrb r2, [r1, r4] and the
        # stack-relative indexed byte store. The row counter is r4.
        image = words(0x46c0, 0x8800, 0x0700, 0x0f00, 0x280f, 0xd002,
                      0x5d0a, 0xab01, 0x541a,
                      0x3401, 0x2c06, 0xdbf3, 0x4770) + bytes(24)
        profile = dict(sense_site=2, rows=6, row_loop=0, row_counter={"register": 4})
        self.assertEqual(observation_point(image, profile, self.config), (0x1010, 2))
        self.assertIsNone(observation_point(image, dict(profile, rows=5), self.config))
        self.assertIsNone(observation_point(image[:16] + words(0x5419) + image[18:], profile, self.config))

    def test_shared_queue_accepts_press_and_high_bit_release(self):
        # A second scanner may use the same event post. Prefer the post
        # over a store to the per-scan buffer.
        image = (words(0x46c0, 0x8800, 0x0700, 0x0f00, 0x280f, 0xd002,
                       0x5d0a, 0xab01, 0x541a, 0x3401, 0x2c06, 0xdbf3,
                       0xa801, 0x5d05, 0x1c28)
                 + _thumb_bl_bytes(30, 48)
                 + words(0x3080, 0x0600, 0x0e00) + _thumb_bl_bytes(40, 48)
                 + words(0x4770, 0x46c0, 0x7008, 0x4770))
        profile = dict(sense_site=2, rows=6, row_loop=0, row_counter={"register": 4})
        self.assertEqual(observation_point(image, profile, self.config), (0x1030, 0))

    def test_proven_post_and_external_latch_press(self):
        image = _thumb_bl_bytes(0, 8) + words(0x4770, 0x46c0, 0x7008, 0x4770)
        press = dict(auxiliary_value=0, call_site=0, handler=8, event_register=0)
        self.assertEqual(observation_point(image, dict(event_handlers=[press]), self.config),
                         (0x1000, 0))
        self.assertEqual(observation_point(image, dict(producer=dict(event_store=8, dequeue=4)),
                                           self.config), (0x1008, 0))
        self.assertEqual(observation_point(image, dict(event_sink=0x1008, event_sink_callsite=0x1000,
                         event_sink_validation="required-queue-features"), self.config), (0x1008, 0))

    def test_debounced_press_and_release_reach_one_sink(self):
        # Spill the result to [sp], branch to either release or reload.
        image = (words(0x5c40, 0xab00, 0x7018, 0xd003, 0x20ff)
                 + _thumb_bl_bytes(10, 28) + words(0x4770, 0xab00, 0x7818)
                 + _thumb_bl_bytes(20, 28) + words(0x4770, 0x46c0, 0x7008, 0x4770))
        profile = dict(event_load_site=0, event_register=0)
        self.assertEqual(observation_point(image, profile, self.config), (0x101c, 0))
        self.assertIsNone(observation_point(image[:16] + words(0xab01) + image[18:],
                                           profile, self.config))

    def test_proven_scanner_handoff_matches_the_release_helper(self):
        image = (words(0x5c44, 0xd002, 0x20ff) + _thumb_bl_bytes(6, 18)
                 + words(0x1c20) + _thumb_bl_bytes(12, 18) + words(0x4770, 0x4770))
        profile = dict(event_load_site=0, event_register=4, event_sink_site=10)
        self.assertEqual(observation_point(image, profile, self.config), (0x1012, 0))
        self.assertIsNone(observation_point(image[:6] + _thumb_bl_bytes(6, 16) + image[10:],
                                           profile, self.config))

    def test_pair_dispatch_uses_event_byte_and_rejects_split_consumers(self):
        image = words(0xb510, 0x7800) + _thumb_bl_bytes(4, 12) + words(0xbd10, 0x46c0, 0x4770)
        pair = dict(consumer_target=0)
        profile = dict(event_pair_sources=[pair, pair])
        self.assertEqual(observation_point(image, profile, self.config), (0x1004, 0))
        profile["event_pair_sources"][1] = dict(consumer_target=12)
        self.assertIsNone(observation_point(image, profile, self.config))
        profile["event_pair_sources"][1] = pair
        self.assertIsNone(observation_point(words(0xb510, 0x7840) + image[4:], profile, self.config))
