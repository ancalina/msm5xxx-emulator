"""Polled 5x5 keypad with an active-high power key and a folder switch on GPIO pins."""
from __future__ import annotations

import re
import struct

from msm5xxx_emulator.core.board_inputs import BoardStatusInput, board_properties
from msm5xxx_emulator.detection.facts import facts_for
from msm5xxx_emulator.detection.startup_word_copy import thumb_word_copy_rows
from .transport_projection.contacts import qemu_halfword_wire_property

SENSE, DRIVE, POWER, FOLD = 0x0300072C, 0x03000728, 0x03000724, 0x03000720
_SENSES = (30, 29, 27, 23, 15)
# UI key numbers named by what the running firmware does with them: menu, up, clear, send, left, OK,
# right, volume down, down, volume up; the extras are the right soft key, web and wallet.
_KEYS = {0: 0x09, 1: 0x54, 2: 0x52, 3: 0x50, 4: 0x83, 5: 0x0D, 6: 0x84, 8: 0x86, 9: 0x55, 10: 0x85,
         23: 0x0A, 24: 0x0C, 25: 0x87}

# port[0x14] bit 8 high reports the power key (0x6f) ahead of the scan
_POWER = re.compile(rb"(.)\x4d\x68\x69\x00\x88\x40\x0a\x01\xd3\x6f\x27", re.S)
# port[0x20] line 4 - r4 low, five sense pins of port[0x34], event = table[decode[sense] * 5 + r4]
_LOOP = re.compile(
    rb"\x10\x22\xe2\x40\x12\x06\x12\x0e\xd2\x43\x32\x40\x11\x43\xa9\x85\xa9\x8d\x2a\x6a\x11\x80\x00\x28\x01\xd1.{4}"
    rb"\x68\x6b\x00\x88\xc0\x06\xc0\x0e\x1f\x28.\xd0(?P<decode>.\x49)\x08\x5c\x83\x00\x18\x18\x19\x39\x40\x18\x07\x5d"
    rb"\x04\xe0\x01\x34\x24\x06\x24\x0e\x05\x2c", re.S)
# port[4] bit 4 high posts 6 (open), low posts 8 (closed)
_FOLD = re.compile(rb"(.)\x4d\x01\x20\x69\x68\x09\x88\x49\x09\x00\xd2\x00\x20\x05\x06.{12}"
                   rb"\x75\x71.{4}\x00\x04\x00\x0c\x00\x90\x06\x20\x00\x2d\x00\xd1\x08\x20", re.S)


def _only(pattern: re.Pattern, image: bytes) -> re.Match | None:
    matches = [match for match in pattern.finditer(image) if not match.start() & 1]
    return matches[0] if len(matches) == 1 else None


def power_pin_row_property(image: bytes) -> tuple[str | None, dict | None]:
    """Machine properties and host profile, or (None, None)."""
    loop, power, fold = (_only(pattern, image) for pattern in (_LOOP, _POWER, _FOLD))
    if None in (loop, power, fold) or not power.end() < loop.start() < power.end() + 0x100:
        return None, None
    literal = facts_for(image).thumb_literal_value
    descriptor, decode = literal(power.start(), 5), literal(loop.start("decode"), 1)
    if (descriptor is None or literal(fold.start(), 5) != descriptor
            or decode is None or not 25 <= decode <= len(image) - 32):
        return None, None
    # The startup copy supplies the GPIO pointers of the RAM descriptor.
    sources = {source + descriptor - target for _, source, target, size in thumb_word_copy_rows(image)
               if target <= descriptor and descriptor + 0x38 <= target + size}
    if len(sources) != 1:
        return None, None
    source = sources.pop()
    if any(struct.unpack_from("<I", image, source + offset)[0] != port
           for offset, port in ((4, FOLD), (0x14, POWER), (0x20, DRIVE), (0x34, SENSE))):
        return None, None
    columns = [image[decode + sense] for sense in _SENSES]
    if sorted(columns) != list(range(5)):
        return None, None
    keys = image[decode - 25:decode]
    named = sorted(keys) == sorted((*b"0123456789*#", *_KEYS.values()))
    profile = {"grammar": "halfword-five-column-rows-v1", "sense_address": SENSE, "rows": 5, "columns": 5,
               "senses": _SENSES, "no_key": 31, "row_wire_order": [4, 3, 2, 1, 0],
               "event_codes": [keys[column * 5 + row] for column in columns for row in range(5)],
               "handset_key_events": _KEYS if named else {},
               "end_status_levels": (1, 0), "board_pins": (POWER + 1, 1, 0),
               "fold_peer": {"address": FOLD, "mask": 0x10, "default": 0x10}}
    # Power key released, folder open.
    pins = [BoardStatusInput(POWER + 1, 1, 0, "end", "power pin scan", 1),
            BoardStatusInput(FOLD, 0x10, 0x10, "fold", "power pin scan", 1)]
    return (qemu_halfword_wire_property([DRIVE], [0x1F], five_columns=True, row_wire_order=profile["row_wire_order"],
                                        senses=_SENSES) + "," + ",".join(board_properties(pins))), profile
