"""Readers whose packed data needs unaligned word loads: a seven-byte table and an LZ image decoder."""
from __future__ import annotations

import re

from msm5xxx_emulator.detection.arm import _thumb_function_start, _thumb_reachable
from msm5xxx_emulator.detection.startup_word_copy import thumb_word_copy_rows

# Header: advance the byte cursor by four, then load two words.
_HEADER = re.compile(rb'\x13\x1d.\x93\x17\x68\x03\x68\xb2\x68\x93\x42', re.S)
# index * 7; ldrb type, [p]; ldr offset, [p + 1]; ldrh length, [p + 5].
_READER = re.compile(rb'\xe9\x00\x49\x1b\x08\x18.\x90\x01\x78\x01\x30\x02\x1d.\x90.\x92'
                     rb'\x93\x1c\x00\x68.\x93\x17\x88', re.S)

# LZ bit-stream decoder: ldm r0!,{size}; ldm r0!,{field widths}; the stream
# pointer then only moves by whole words, so it keeps the header's alignment.
_LZ_HEAD = bytes.fromhex('f3b508c802c886b00c0c0d042d0c0194071c202400953a68661b0596019c202600202021341b04947ee0')
_LZ_REFILL = re.compile(rb'\x04\x37[\x39\x3a]\x68')
_LZ_TAIL = bytes.fromhex('079e451b755d35540130013c002cf6d8984200d27de708b0f0bc08bc1847')
_LZ_SIZE, _LZ_REFILLS = 0x136, 7


def _lz_readers(image: bytes):
    """Yield (start, end) of every complete LZ decoder."""
    start = image.find(_LZ_HEAD)
    while start >= 0:
        end = start + _LZ_SIZE
        if (not start & 1 and image[end - len(_LZ_TAIL):end] == _LZ_TAIL
                and sum(not match.start() & 1 for match in _LZ_REFILL.finditer(image, start, end)) == _LZ_REFILLS):
            yield start, end
        start = image.find(_LZ_HEAD, start + 1)


def find_unaligned_word_reader(image: bytes) -> tuple[int, int] | None:
    """Return the bounded reader region containing the packed word loads."""
    candidates = [(target + start - source, target + end - source) for start, end in _lz_readers(image)
                  for _, source, target, size in thumb_word_copy_rows(image) if source <= start < end <= source + size]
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
