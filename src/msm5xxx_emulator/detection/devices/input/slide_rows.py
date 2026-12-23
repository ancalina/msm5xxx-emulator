"""Polled 4x6 halfword keypad of a slide phone, with end, slide, headset and charger pins."""
from __future__ import annotations

import re
import struct

from msm5xxx_emulator.detection.facts import facts_for
from .descriptor import _descriptor_mmio_provenance
from .transport_projection.contacts import qemu_halfword_wire_property, qemu_matrix_contact_property

SENSE, LINES, PORT = 0x0300072C, 0x03000728, 0x03000720
# Host key bit to event, by what the running firmware does with each: menu, up, left,
# select, right, volume down, down, volume up.
_KEYS = {0: 0x09, 1: 0x5D, 4: 0x5F, 5: 0x0A, 6: 0x60, 8: 0x55, 9: 0x5E, 10: 0x54}

# end key = port[0x34] bit 4, low; all lines low; any of port[0x34] bits 0-3 low means a key is down.
_SCAN = re.compile(
    rb"(.)\x4d\x00\x27\x68\x6b\x00\x88\x40\x09\x01\xd2(.)\x27.\xe0.{4}\x68\x6b\x00\x88\x00\x07\x00\x0f\x0f\x28.{20}"
    # line n of 0-4: shadow[0x2C] = ~(1 << n) & 0x1F and the last line's shadow[0xC] bit high
    rb"\x00\x24\x1f\x26\x05\x2c.\xda.{4}\xa9\x8d\x49\x09\x49\x01\x01\x22\xa2\x40\x12\x06\x12\x0e\xd2\x43\x32\x40\x11\x43"
    rb"\xa9\x85\xa9\x8d\x2a\x6a\x11\x80\x00\x28\x01\xd1.{8}\xa9\x89(.)\x22\x11\x43\xa9\x81\xa9\x89\x2a\x68\x11\x80\x00\x28.\xd1.\xe0"
    # line 5: the other way round
    rb".{4}\xa9\x8d\x31\x43\xa9\x85\xa9\x8d\x2a\x6a\x11\x80\x00\x28\x01\xd1.{8}\xa9\x89\3\x23\x99\x43\xa9\x81\xa9\x89\x2a\x68\x11\x80"
    rb"\x00\x28\x01\xd1.{4}"
    # code = table[row_of[sense] * 6 + line], row_of being the 24 table bytes further on
    rb"\x68\x6b\x00\x88\x00\x07\x00\x0f\x0f\x28.\xd0(.)\x49\x06\x23\x08\x5c\x18\x39\x58\x43\x40\x18\x07\x5d.\xe0"
    rb"\x01\x34\x24\x06\x24\x0e\x06\x2c.\xdb", re.S)
# Poll of port[4]: a low pin posts 0x86 (0x87 when high again) for the charger ...
_CHARGER = re.compile(rb"(.)\x49\x01\x20\x49\x68\x09\x88(..)\x00\xd3\x00\x20.{8}.\xd0\x86\x20\x00\x2d\x00\xd1\x87\x20", re.S)
# ... and 0x82 (0x83) for the headset;
_HEADSET = re.compile(rb"(.)\x48\x01\x21\x40\x68\x00\x88(..)\x00\xd3\x00\x21.{10}.\xd0.{10}\x82\x20\x00\x2d\x00\xd1\x83\x20", re.S)
# a high slide pin posts 6 (open), a low one 8 (closed).
_SLIDE = re.compile(rb"(.)\x4e\x01\x21\x70\x68\x0a\x1c\x05\x88(..)\x00\xd2\x00\x22\x15\x06", re.S)
_SLIDE_POST = re.compile(rb"\x85\x42.\xd0\xf5\x71.{8}\x06\x20\x00\x2d\x00\xd1\x08\x20", re.S)


def _only(pattern: re.Pattern, image: bytes, start: int = 0, end: int | None = None) -> re.Match | None:
    matches = [match for match in pattern.finditer(image, start, len(image) if end is None else end) if not match.start() & 1]
    return matches[0] if len(matches) == 1 else None


def find_slide_keypad(image: bytes) -> dict | None:
    """Return the keypad profile, or None unless the scan and its board pins are closed."""
    scan = _only(_SCAN, image)
    if scan is None:
        return None
    facts = facts_for(image)
    descriptor = facts.thumb_literal_value(scan.start(), 5)
    row_of = facts.thumb_literal_value(scan.start(4), 1)
    line = scan[3][0]
    if (descriptor is None or descriptor & 3 or row_of is None or not 24 <= row_of <= len(image) - 16
            or line & line - 1 or not line):
        return None
    # The startup copy supplies the GPIO pointers of the RAM descriptor.
    provenance = _descriptor_mmio_provenance(image, descriptor)
    if provenance is None or struct.unpack_from("<I", image, provenance["source"] + 4)[0] != PORT:
        return None
    pins = []
    for pattern, register in ((_CHARGER, 1), (_HEADSET, 0), (_SLIDE, 6)):
        read = _only(pattern, image, scan.end(), scan.end() + 0x500)
        if read is None or facts.thumb_literal_value(read.start(), register) != descriptor:
            return None
        # LSRS #n+1 moves bit n into the carry flag.
        shift = int.from_bytes(read[2], "little")
        if shift & 0xF800 != 0x0800 or not 1 <= (shift >> 6 & 31) <= 8:
            return None
        pins.append(1 << (shift >> 6 & 31) - 1)
    if len({line, *pins}) != 4 or _only(_SLIDE_POST, image, scan.end(), scan.end() + 0x500) is None:
        return None
    rows = image[row_of:row_of + 16]
    senses = sorted((15 ^ 1 << bit for bit in range(4)), key=lambda sense: rows[sense])
    codes = image[row_of - 24:row_of]
    if [rows[sense] for sense in senses] != [0, 1, 2, 3] or any(codes.count(code) != 1 for code in b"0123456789*#"):
        return None
    return {"line_mask": line, "senses": senses, "codes": codes, "end_event": scan[2][0], "end_site": scan.start() + 4,
            "board_mask": sum(pins), "slide_mask": pins[2]}


def slide_row_property(image: bytes) -> tuple[str | None, dict | None]:
    """Machine options and host profile of the keypad, or (None, None)."""
    keypad = find_slide_keypad(image)
    if keypad is None:
        return None, None
    order, levels = list(range(6)), keypad["board_mask"]
    named = all(keypad["codes"].count(code) == 1 for code in _KEYS.values())
    value = ",".join((
        qemu_halfword_wire_property([LINES, PORT], [0x1F, keypad["line_mask"]], row_wire_order=order, senses=keypad["senses"]),
        qemu_matrix_contact_property(SENSE),
        # Slide open, no headset and no charger.
        f"board-status-input={PORT:x}:{levels:x}:{levels:x}"))
    return value, {
        "grammar": "halfword-offset-six-row-v1", "rows": 6, "columns": 4, "no_key": 15, "sense_address": SENSE,
        "single_key_column_sense": keypad["senses"], "row_wire_order": order, "event_codes": list(keypad["codes"]),
        "handset_key_events": _KEYS if named else {},
        "fold_mask": keypad["slide_mask"], "board_pins": (PORT, levels, levels),
        "released_contact": {"status_site": keypad["end_site"]},
        "sideband_input": {"register": SENSE, "register_width": 1, "mask": 0x10, "polarity": "active-low",
                           "event": keypad["end_event"]}}
