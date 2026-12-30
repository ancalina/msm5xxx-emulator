"""Thumb startup word-copy loops and their bounded scatter records."""
from __future__ import annotations

import re
import struct

from .arm import thumb_literal_value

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


def thumb_word_copy_tables(image: bytes):
    """Yield the loop and referenced table before resolving sparse flash."""
    loops = [(match.start(), (0, 2, 10)) for match in _COPY.finditer(image)]
    loops += [(match.start(), (0, 4, 12)) for match in _SLOW_COPY.finditer(image)
              if _literal(image, match.start() + 18) == _literal(image, match.start())]
    for at, fields in loops:
        if at & 1:
            continue
        target_field, size_field, row = (_literal(image, at + off) for off in fields)
        if (row is None or target_field != row + 4 or size_field != row + 8
                or row & 3):
            continue
        yield at, row


def thumb_word_copy_rows(image: bytes, *, source_limit: int | None = None):
    """Yield scatter rows referenced by the matching word-copy loop."""
    if source_limit is None:
        source_limit = len(image)
    for _, row in thumb_word_copy_tables(image):
        if row > len(image) - 12:
            continue
        source, target, size = struct.unpack_from('<3I', image, row)
        if (not size or (source | target | size) & 3 or source + size > source_limit
                or target + size >= 0x100000000):
            continue
        yield row, source, target, size


def split_word_copy_rows(image: bytes):
    """The startup loop pauses halfway through the data section to feed the watchdog."""
    # Resolve *size >> 1, *target and *source before the first loop, then
    # require the same cursors and the full extent in the second loop.
    loop = struct.pack('<11H', 0x42B4, 0xD208, 0xE004, 0x1D28, 0x1C05, 0x1D20,
                       0x1C04, 0xE7F7, 0x6828, 0x6020, 0xE7F7)
    at = image.find(loop)
    while at >= 0:
        start = at - 26
        at = image.find(loop, at + 2)
        if start < 0 or start & 1 or image[start + 70:start + 92] != loop:
            continue
        first = struct.unpack_from('<13H', image, start)
        second = struct.unpack_from('<11H', image, start + 48)
        if (first[1:3] != (0x6800, 0x0840) or first[4:7] != (0x6809, 0x1840, 0x1C06)
                or first[8:10] != (0x6800, 0x1C05) or first[11:] != (0x6800, 0x1C04)
                or second[0] != 0x2001 or second[1] >> 8 != 0x49
                or second[2:5] != (0x7008, 0x2000, 0x7008)
                or second[6] != 0x6800 or second[8:] != (0x6809, 0x1840, 0x1C06)):
            continue
        row = thumb_literal_value(image, start + 14, 0)
        if (row is None or row & 3 or row + 12 > len(image)
                or any(thumb_literal_value(image, start + offset, register) != row + field
                       for offset, register, field in ((0, 0, 8), (6, 1, 4), (20, 0, 4),
                                                       (58, 0, 4), (62, 1, 8)))):
            continue
        source, target, size = struct.unpack_from('<3I', image, row)
        if size and not (source | target | size) & 3 and source + size <= len(image) and target + size < 1 << 32:
            yield row, source, target, size
