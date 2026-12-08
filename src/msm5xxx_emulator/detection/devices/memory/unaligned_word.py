"""Packed 7-byte table reader that needs LDR to read an unaligned word."""
from __future__ import annotations

import re

# index * 7; ldrb type, [p]; ldr offset, [p + 1]; ldrh length, [p + 5].
# An odd stride puts the word at every alignment, so rotation cannot yield the offset.
_READER = re.compile(rb'\xe9\x00\x49\x1b\x08\x18.\x90\x01\x78\x01\x30\x02\x1d.\x90.\x92'
                     rb'\x93\x1c\x00\x68.\x93\x17\x88', re.S)


# The same table's record header: ldr r7, [r2] before two word compares.
_HEADER = re.compile(rb'\x13\x1d.\x93\x17\x68\x03\x68\xb2\x68\x93\x42', re.S)
# Palette entries at any byte address: ldr r5, [r3, r5], then split into RGB fields.
_PALETTE = re.compile(rb'.\x9b\x9b\x68.\x9d\xad\x00\x5d\x59\x2e\x1c\x1f\x23\xdb\x04\x2b\x40', re.S)


def find_unaligned_word_loads(image: bytes) -> tuple[int, ...] | None:
    """Offsets of the three LDRs, only when each of their routines is unique."""
    loads = []
    for pattern, load in ((_READER, 20), (_HEADER, 4), (_PALETTE, 8)):
        found = [match.start() for match in pattern.finditer(image) if not match.start() & 1]
        if len(found) != 1:
            return None
        loads.append(found[0] + load)
    return tuple(loads)


def runtime_address(offset: int, load_address: int, overlays) -> int:
    """Address the code runs at: its RAM copy when a boot overlay holds it."""
    for overlay in overlays:
        if overlay.source <= offset < overlay.source + overlay.size:
            return overlay.target + offset - overlay.source
    return load_address + offset
