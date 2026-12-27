"""PMIC ADC reader that selects its input by a mux byte from a channel table."""
from __future__ import annotations

import re
import struct

from msm5xxx_emulator.detection.facts import facts_for

# push; mov r7, r0; ...; ldr r1, =channels; row pointer; mux = byte0 | byte1 | 3
_READER_BODY = (rb'\x07\x1c.{4}\x05\x04\x2d\x0c\x01\x21\x01\x20.{4}(.)\x49\xf8\x00\x40\x18\x40\x68'
                rb'\x00\xab\x01\x78\x40\x78.\x4c\x08\x43\x03\x21\x08\x43')
_READER = re.compile(rb'[\xbe\xfe]\xb5' + _READER_BODY, re.S)
# channel to r1; return zero while the row's busy byte is set; else call the reader
_GATE = re.compile(rb'\x01\x1c\x00\x20.\x4b\xca\x00\x00\xb5\x9a\x5c\x00\x2a\x02\xd1\x08\x1c', re.S)
# boot power check: movs r0, #channel; bl gate; cmp r0, #minimum; bge
_CHECK = re.compile(rb'(?=(.)\x20(.{4})(.)\x28.\xda)', re.S)
# battery level: store one reading, then look it up among seven thresholds
_LEVEL = re.compile(rb'(.)\x20.{4}\x07\x1c\xa0\x71.{4}\x00\x28.\xd0.\x4a.\x4b\x01\x20\x19\x18\x89\x18\xc9\x7a'
                    rb'\xb9\x42.\xdc.{26}\x01\x30\x00\x06\x00\x0e\x07\x28.\xdb', re.S)

# or its calibration: raw = gate(channel); 255 * (raw - minimum) / span
_SCALE = re.compile(rb'(.)\x20(.{4})(?:\xb8\x71\x79\x88|\x38\x72\xb8\x70\xb9\x88)\x88\x42\x03\xdc\x00\x20.{6}'
                    rb'\x40\x1a\x01\x02\x09\x1a[\xb8\xf8]\x88', re.S)

# or the same scale after the limits that depend on the load: raw = r7, minimum = r0
_LOADED_SCALE = re.compile(rb'(.)\x20(.{4})\x07\x1c\xa0\x71.{120,200}?\x87\x42\x03\xdc\x00\x20.{6}\x38\x1a\x01\x02\x09\x1a\xa0\x88', re.S)


# or three reads of one channel, the last one scaled: r3 = r0 << 8; ldr r1; r0 = r3 - r0; r1 += r0
_SCALED_CHECK = re.compile(rb'(?=(.)\x20.{4}\1\x20.{4}\1\x20.{4}\x07\x1c\x03\x02.\x49\x18\x1a\x41\x18)', re.S)

def adc_gates(image: bytes, reader_pattern: re.Pattern) -> tuple[int, set[int]] | None:
    """Channel table address and the gates in front of the only matching reader."""
    readers = [match for match in reader_pattern.finditer(image) if not match.start() & 1]
    if len(readers) != 1:
        return None
    reader = readers[0].start()
    at = readers[0].start(1)
    literal = ((at + 4) & ~3) + 4 * image[at]
    if literal + 4 > len(image):
        return None
    table = int.from_bytes(image[literal:literal + 4], 'little')
    facts = facts_for(image)
    gates = {match.start() for match in _GATE.finditer(image)
             if not match.start() & 1 and facts.thumb_call_target(match.end()) == reader
             and facts.thumb_literal_value(match.start() + 4, 3) == table}
    return (table, gates) if gates else None


def channel_mux(image: bytes, table: int, channel: int, *, triple_read=False) -> int | None:
    """Mux byte of a channel, from the flash copy of the channel table."""
    # The table is initialised data: rows of {0, descriptor pointer} two bytes apart,
    # stored after the descriptors in the same load block.
    # Longer tables also match from their third row on, so the earliest start wins.
    for count, gap in ((4, 0x10), (4, 0xc), (3, 8)):
        # Require every pointer through the requested descriptor, including
        # charger inputs beyond the first four rows.
        if not 0 <= channel < gap // 2 or table < gap or (count == 3 and not triple_read):
            continue
        count = max(count, channel + 1)
        rows = b''.join(struct.pack('<II', 0, table - gap + 2 * index) for index in range(count))
        # A second build's data may follow the first; its descriptor must agree.
        copies = [match.start() - gap for match in re.finditer(re.escape(rows), image)]
        if copies:
            if copies[0] < 0:
                return None
            muxes = {image[copy + 2 * channel] | image[copy + 2 * channel + 1] | 3 for copy in copies}
            return muxes.pop() if len(muxes) == 1 else None
    return None


def find_mux_battery_selector(image: bytes) -> int | None:
    """Mux byte of the channel selected by the boot check or battery level lookup."""
    linked = adc_gates(image, _READER)
    if linked is None:
        return None
    table, gates = linked
    facts = facts_for(image)
    levels = {match[1][0] for match in _LEVEL.finditer(image)
              if not match.start() & 1 and facts.thumb_call_target(match.start() + 2) in gates}
    if levels:
        if len(levels) != 1:
            return None
        return channel_mux(image, table, levels.pop())
    checks = {}
    for match in _CHECK.finditer(image):
        at = match.start()
        if not at & 1 and facts.thumb_call_target(at + 2) in gates:
            checks.setdefault((match[1][0], match[3][0]), []).append(at)
    channels = {channel for (channel, _), sites in checks.items()
                if len(sites) == 2 and sites[1] - sites[0] <= 32}
    if not checks:
        channels = {match[1][0] for pattern in (_SCALE, _LOADED_SCALE) for match in pattern.finditer(image)
                    if not match.start() & 1 and facts.thumb_call_target(match.start(2)) in gates}
    triple = {match[1][0] for match in _SCALED_CHECK.finditer(image)
                 if not match.start() & 1
                 and all(facts.thumb_call_target(match.start() + offset) in gates for offset in (2, 8, 14))}
    channels |= triple
    if len(channels) != 1:
        return None
    return channel_mux(image, table, channels.pop(), triple_read=bool(triple))
