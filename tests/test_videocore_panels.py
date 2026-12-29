import unittest

from msm5xxx_emulator.devices.display.videocore_panels import VideocorePanels

PORT = 0x02800000
MAIN, SUB = PORT + 0x100000, PORT + 0x200000


class VideocorePanelTests(unittest.TestCase):
    def setUp(self):
        self.panel = VideocorePanels(8, 4, PORT, 6, 4)

    def test_pairs_land_at_their_place_and_show_when_finished(self):
        self.assertEqual(self.panel.write(MAIN + (8 + 2) * 2, 4, 0x001FF800), (True, None))
        handled, frame = self.panel.write(MAIN, 2, 0)
        self.assertTrue(handled)
        self.assertEqual(frame[30:36], b'\xff\0\0\0\0\xff')
        self.assertEqual(sum(map(bool, frame)), 2)

    def test_outside_panel_is_separate(self):
        self.panel.write(SUB, 4, 0xFFFFFFFF)
        self.assertFalse(self.panel.secondary_snapshot()['qualified'])
        self.assertEqual(self.panel.write(SUB, 2, 0), (True, None))
        snapshot = self.panel.secondary_snapshot()
        self.assertTrue(snapshot['qualified'])
        self.assertEqual(snapshot['frame'][:7], b'\xff' * 6 + b'\0')
        self.assertFalse(any(self.panel.write(MAIN, 2, 0)[1]))

    def test_rejects_foreign_out_of_range_and_unaligned_writes(self):
        self.assertEqual(self.panel.write(PORT, 2, 1), (False, None))
        for address, size in ((MAIN + 8 * 4 * 2, 4), (MAIN + 2, 4), (MAIN + 4, 2), (MAIN, 1)):
            self.assertEqual(self.panel.write(address, size, 0xFFFFFFFF), (True, None))
        self.assertFalse(any(self.panel.write(MAIN, 2, 0)[1]))

    def test_rejects_invalid_geometry(self):
        for size in ((0, 4), (7, 4), (258, 4)):
            with self.assertRaises(ValueError):
                VideocorePanels(*size, PORT, 6, 4)


if __name__ == '__main__':
    unittest.main()
