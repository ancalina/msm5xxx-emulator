"""Synthetic sleep routine that waits on an MSM counter byte."""
import unittest

from msm5xxx_emulator.detection.devices.rex.sleep_counter import find_sleep_counter_wait


def image(counter=0x03000740, retry='00ab0220185e0028f8d0'):
    reader = bytearray.fromhex('90b5104b071c18780f4c01222270197822701a78')
    reader = reader.ljust(0x44, bytes(1))
    reader[0x44:] = counter.to_bytes(4, 'little')
    # bl back to the reader at offset 0, then the retry test
    caller = bytes.fromhex('fff7daff' + retry)
    return bytes(reader) + caller


class SleepCounterTests(unittest.TestCase):
    def test_needs_the_counter_literal_and_the_zero_retry(self):
        self.assertEqual(find_sleep_counter_wait(image()), 0x03000740)
        self.assertEqual(find_sleep_counter_wait(image(counter=0x03000750)), 0x03000750)
        self.assertIsNone(find_sleep_counter_wait(image(counter=0x01000740)))
        for cut in (0, 20, 0x46, len(image()) - 2):
            self.assertIsNone(find_sleep_counter_wait(image()[:cut]))
        self.assertIsNone(find_sleep_counter_wait(image(retry='00ab0220185e0028f8d1')))


if __name__ == '__main__':
    unittest.main()
