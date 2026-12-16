"""Thumb startup word-copy loops and their bounded scatter records."""
from __future__ import annotations

import re
import struct

_COPY = re.compile(rb'.\x48.\x4f\x03\x68\x3f\x68\xde\x19.\x4b\x1d\x68\x04\x68'
                   rb'\x01\xe0\x01\xcd\x01\xc4\xb4\x42\xfb\xd3', re.S)

# The unoptimised form reloads the record fields and keeps both pointers in
# callee-saved registers: end=target+size; for each word *r4++ = *r5++. The
# large data copy also feeds the watchdog once per 128 KiB.
_SLOW_COPY = re.compile(rb'.\x48\x00\x68.\x49\x09\x68\x40\x18\x06\x1c.\x48\x00\x68\x05\x1c.\x48\x00\x68\x04\x1c'
                        rb'\xb4\x42[\x08\x0f]\xd2\x04\xe0\x28\x1d\x05\x1c\x20\x1d\x04\x1c\xf7\xe7\x28\x68\x20\x60'
                        rb'(?:\xf7\xe7|\xe0\x03\xf6\xd1\x01\x20.\x49\x08\x70\x00\x20\x08\x70\xf0\xe7)', re.S)


def _literal(image: bytes, at: int) -> int | None:
    if not 0 <= at < len(image):
        return None
    pool = ((at + 4) & ~3) + 4 * image[at]
    if pool > len(image) - 4:
        return None
    return struct.unpack_from('<I', image, pool)[0]


def thumb_word_copy_rows(image: bytes):
    """Yield scatter rows referenced by the matching word-copy loop."""
    loops = [(match.start(), (0, 2, 10)) for match in _COPY.finditer(image)]
    loops += [(match.start(), (0, 4, 12)) for match in _SLOW_COPY.finditer(image)
              if _literal(image, match.start() + 18) == _literal(image, match.start())]
    for at, fields in loops:
        if at & 1:
            continue
        target_field, size_field, row = (_literal(image, at + off) for off in fields)
        if (row is None or target_field != row + 4 or size_field != row + 8
                or row & 3 or not 0 <= row <= len(image) - 12):
            continue
        source, target, size = struct.unpack_from('<3I', image, row)
        if (not size or (source | target | size) & 3 or source + size > len(image)
                or target + size >= 0x100000000):
            continue
        yield row, source, target, size
