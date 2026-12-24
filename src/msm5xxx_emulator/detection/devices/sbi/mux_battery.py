"""PMIC ADC reader that selects its input by a mux byte from a channel table."""
from __future__ import annotations

import re
import struct

from msm5xxx_emulator.detection.facts import facts_for

# push; mov r7, r0; ...; ldr r1, =channels; row pointer; mux = byte0 | byte1 | 3
_READER = re.compile(rb'[\xbe\xfe]\xb5\x07\x1c.{4}\x05\x04\x2d\x0c\x01\x21\x01\x20.{4}(.)\x49\xf8\x00\x40\x18\x40\x68'
                     rb'\x00\xab\x01\x78\x40\x78.\x4c\x08\x43\x03\x21\x08\x43', re.S)
# channel to r1; return zero while the row's busy byte is set; else call the reader
_GATE = re.compile(rb'\x01\x1c\x00\x20.\x4b\xca\x00\x00\xb5\x9a\x5c\x00\x2a\x02\xd1\x08\x1c', re.S)
# boot power check: movs r0, #channel; bl gate; cmp r0, #minimum; bge
_CHECK = re.compile(rb'(?=(.)\x20(.{4})(.)\x28.\xda)', re.S)
# or three reads of one channel, the last one scaled: r3 = r0 << 8; ldr r1; r0 = r3 - r0; r1 += r0
_SCALED_CHECK = re.compile(rb'(?=(.)\x20.{4}\1\x20.{4}\1\x20.{4}\x07\x1c\x03\x02.\x49\x18\x1a\x41\x18)', re.S)


def find_mux_battery_selector(image: bytes) -> int | None:
    """Mux byte of the channel that the boot power check reads repeatedly."""
    readers = [match for match in _READER.finditer(image) if not match.start() & 1]
    if len(readers) != 1:
        return None
    reader = readers[0].start()
    at = readers[0].start(1)
    literal = ((at + 4) & ~3) + 4 * image[at]
    table = int.from_bytes(image[literal:literal + 4], 'little')
    facts = facts_for(image)
    gates = {match.start() for match in _GATE.finditer(image)
             if facts.thumb_call_target(match.end()) == reader}
    checks = {}
    for match in _CHECK.finditer(image):
        at = match.start()
        if not at & 1 and facts.thumb_call_target(at + 2) in gates:
            checks.setdefault((match[1][0], match[3][0]), []).append(at)
    channels = {channel for (channel, _), sites in checks.items()
                if len(sites) == 2 and sites[1] - sites[0] <= 32}
    channels |= {match[1][0] for match in _SCALED_CHECK.finditer(image)
                 if not match.start() & 1
                 and all(facts.thumb_call_target(match.start() + offset) in gates for offset in (2, 8, 14))}
    if len(channels) != 1:
        return None
    channel = channels.pop()
    # The table is initialised data: rows of {0, descriptor pointer} two bytes apart,
    # stored after the descriptors in the same load block.
    for count, lead in ((4, 0x10), (3, 0x08)):
        rows = b''.join(struct.pack('<II', 0, table - lead + 2 * index) for index in range(count))
        copy = image.find(rows)
        if channel < count and copy >= lead and image.find(rows, copy + 1) < 0:
            descriptor = copy - lead + 2 * channel
            return image[descriptor] | image[descriptor + 1] | 3
    return None
