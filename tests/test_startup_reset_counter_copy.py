"""Data-loss guards for the source-matched pulsed initializer."""
import unittest

from msm5xxx_emulator.detection.startup_reset_counter_copy import _validated_copies


class CounterCopyTests(unittest.TestCase):
    def test_copy_ranges_keep_earlier_data_and_the_active_stack(self):
        words = [0x400, 0x1000000, 8, 0x1000008, 8,
                 0x500, 0x1000100, 8, 0x1000108, 8,
                 0x600, 0x1000200, 8, 0x1000208, 4,
                 0x700, 0x03800000, 8]
        def check(values):
            return _validated_copies(values, 0x1000000, 0x100000, 0x1000, 0x10ffffc)
        self.assertEqual(check(words), ((0x400, 0x1000000, 8),
                         (0x500, 0x1000100, 8), (0x600, 0x1000200, 8),
                         (0x700, 0x03800000, 8)))
        earlier_zero = words.copy()
        earlier_zero[4] = 0x108
        self.assertTrue(check(earlier_zero))  # Later initialized data restores it.
        for index, value in ((0, 0x401), (1, 0x1000001), (2, 7), (2, 0),
                             (0, 0xffc), (1, 0x1100000), (3, 0x100000c),
                             (4, 3), (4, 0x100000), (6, 0x1000000),
                             (16, 0x04000000), (16, 0x10ffff8), (0, True)):
            with self.subTest(index=index, value=value):
                bad = words.copy()
                bad[index] = value
                self.assertEqual(check(bad), ())
        late_zero = words.copy()
        late_zero[1], late_zero[3] = 0x1000200, 0x1000208
        late_zero[11], late_zero[13] = 0x1000400, 0x1000408
        late_zero[9] = 0x100
        self.assertEqual(check(late_zero), ())
