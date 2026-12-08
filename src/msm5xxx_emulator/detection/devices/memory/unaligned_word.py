"""Packed 7-byte table reader that needs LDR to read an unaligned word."""
from __future__ import annotations

import re

# index * 7; ldrb type, [p]; ldr offset, [p + 1]; ldrh length, [p + 5].
# An odd stride puts the word at every alignment, so rotation cannot yield the offset.
_READER = re.compile(rb'\xe9\x00\x49\x1b\x08\x18.\x90\x01\x78\x01\x30\x02\x1d.\x90.\x92'
                     rb'\x93\x1c\x00\x68.\x93\x17\x88', re.S)


def find_unaligned_word_load(image: bytes) -> int | None:
    """Offset of the unaligned LDR in the only such reader."""
    found = [match.start() for match in _READER.finditer(image) if not match.start() & 1]
    return found[0] + 20 if len(found) == 1 else None
