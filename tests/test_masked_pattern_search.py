"""Masked halfword search remains exhaustive with interior literal anchors."""
import random
import unittest

from msm5xxx_emulator.detection.registry import device_domain

detector = device_domain('audio.qdsp')


def reference(image, mask):
    _, values = detector._pattern(mask)
    return [at for at in range(0, len(image) - len(values) + 1, 2)
            if all(value is None or image[at + index] == value
                   for index, value in enumerate(values))]


class PatternSearchTests(unittest.TestCase):
    def test_boundaries_alignment_and_overlapping_anchors(self):
        for image in (b'', bytes(9), b'\x01' * 12,
                      bytes.fromhex('0102010201020102')):
            for mask in ('', '??', '????', '00', '??00', '00??',
                         '??0101', '0101??', '??01??0101??', '??0102',
                         '01 ?? 02', '0101010101010101010101010101'):
                with self.subTest(image=image, mask=mask):
                    self.assertEqual(detector._find(image, mask), reference(image, mask))

    def test_seeded_mask_matches_and_nonmatches(self):
        rng = random.Random(419)
        for _ in range(1200):
            image = bytes(rng.randrange(5) for _ in range(rng.randrange(80)))
            mask = ''.join('??' if rng.randrange(3) == 0 else f'{rng.randrange(5):02x}'
                           for _ in range(rng.randrange(20)))
            self.assertEqual(detector._find(image, mask), reference(image, mask))

    def test_all_current_masks_and_truncated_matches(self):
        masks = [value for name, value in vars(detector).items()
                 if name.startswith('_') and name.isupper() and isinstance(value, str)]
        for mask in masks:
            _, values = detector._pattern(mask)
            match = bytes(0x9d if value is None else value for value in values)
            for pad in (0, 1, 2, 3):
                for suffix in (match, match[:-1], match + match):
                    image = bytes(pad) + suffix + bytes(3)
                    with self.subTest(mask=mask, pad=pad, size=len(suffix)):
                        self.assertEqual(detector._find(image, mask), reference(image, mask))


if __name__ == '__main__':
    unittest.main()
