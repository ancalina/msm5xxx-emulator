"""Packed header and seven-byte table reader with unaligned word loads."""
from __future__ import annotations

import re

from msm5xxx_emulator.detection.arm import _thumb_function_start, _thumb_reachable
from msm5xxx_emulator.detection.startup_word_copy import thumb_word_copy_rows

# Header: advance the byte cursor by four, then load two words.
_HEADER = re.compile(rb'\x13\x1d.\x93\x17\x68\x03\x68\xb2\x68\x93\x42', re.S)
# index * 7; ldrb type, [p]; ldr offset, [p + 1]; ldrh length, [p + 5].
_READER = re.compile(rb'\xe9\x00\x49\x1b\x08\x18.\x90\x01\x78\x01\x30\x02\x1d.\x90.\x92'
                     rb'\x93\x1c\x00\x68.\x93\x17\x88', re.S)


def find_unaligned_word_reader(image: bytes) -> tuple[int, int] | None:
    """Return the bounded reader region containing the packed word loads."""
    candidates = []
    for reader in _READER.finditer(image):
        if reader.start() & 1:
            continue
        entry = _thumb_function_start(image, reader.start())
        # shortcut: the matched header and table reader must fit within 1 KiB;
        # upgrade the function-boundary proof for longer readers.
        for header in _HEADER.finditer(image, max(0, reader.start() - 0x400), reader.start()):
            if header.start() & 1 or _thumb_function_start(image, header.start()) != entry:
                continue
            reachable = _thumb_reachable(image, entry, reader.end())
            if (reader.start() + 22 - (header.start() + 4) <= 0x400
                    and all(site in reachable for site in (header.start() + 4, header.start() + 6,
                                                           reader.start() + 20))):
                start, end = header.start() + 4, reader.start() + 22
                copies = [(source, target) for _, source, target, size in thumb_word_copy_rows(image)
                          if source <= start < end <= source + size]
                if len(copies) == 1:
                    source, target = copies[0]
                    candidates.append((target + start - source, target + end - source))
    return candidates[0] if len(candidates) == 1 else None
