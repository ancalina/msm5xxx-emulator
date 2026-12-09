"""Thumb startup word-copy loops and their bounded scatter records."""
from __future__ import annotations

import re
import struct

_COPY = re.compile(rb'.\x48.\x4f\x03\x68\x3f\x68\xde\x19.\x4b\x1d\x68\x04\x68'
                   rb'\x01\xe0\x01\xcd\x01\xc4\xb4\x42\xfb\xd3', re.S)


def _literal(image: bytes, at: int) -> int | None:
    if not 0 <= at < len(image):
        return None
    pool = ((at + 4) & ~3) + 4 * image[at]
    if pool > len(image) - 4:
        return None
    return struct.unpack_from('<I', image, pool)[0]


def thumb_word_copy_rows(image: bytes):
    """Yield scatter rows referenced by the matching word-copy loop."""
    for match in _COPY.finditer(image):
        at = match.start()
        if at & 1:
            continue
        target_field, size_field, row = (_literal(image, at + off) for off in (0, 2, 10))
        if (row is None or target_field != row + 4 or size_field != row + 8
                or row & 3 or not 0 <= row <= len(image) - 12):
            continue
        source, target, size = struct.unpack_from('<3I', image, row)
        if (not size or (source | target | size) & 3 or source + size > len(image)
                or target + size >= 0x100000000):
            continue
        yield row, source, target, size
