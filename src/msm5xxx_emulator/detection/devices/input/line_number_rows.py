"""Polled 7x4 keypad whose GPIO pins carry the number of the driven line."""
from __future__ import annotations

import re
import struct

from msm5xxx_emulator.detection.facts import facts_for
from msm5xxx_emulator.detection.startup_word_copy import thumb_word_copy_rows
from .polled_halfword_rows import GRAMMAR
from .transport_projection.contacts import qemu_halfword_wire_property, qemu_matrix_contact_property

SENSE, SELECT, FOLD, HEADSET = 0x0300072C, 0x03000728, 0x03000720, 0x03000724
_LINES = 7
# handset key order: menu, up, clear, send, left, ok, right, volume down, down, volume up
_KEYS = {0: 0x5B, 1: 0x63, 2: 0x52, 3: 0x50, 4: 0x65, 5: 0x53, 6: 0x66, 8: 0x55, 9: 0x64, 10: 0x54}

# switch (line) through a byte table of halfword offsets
_SWITCH = re.compile(rb"\x07\x2e\x00\xd3.\xe0\x01\xa3\x9b\x5d\x5b\x00\x9f\x44", re.S)
# shadow[0x2C] = shadow[0x2C] & ~7 | number, then *port[0x20] = shadow[0x2C]
_NUMBER = re.compile(rb"(.)\x4a(?:\x91\x8d\xc9\x08\xc9\x00([\x01-\x06])\x23|(\x07)\x23\x91\x8d)"
                     rb"\x19\x43\x91\x85\x91\x8d\x12\x6a\x11\x80", re.S)
# *port[0x34] & 15 back at 15 names the line; key = table[row_of[sense] * 7 + line]
_LOOKUP = re.compile(rb"(.)\x4a\x50\x6b\x00\x88\x00\x07\x00\x0f\x0f\x28.\xd1(.)\x48\x00\x99\x40\x5c(.)\x49"
                     rb"\xc3\x00\x18\x1a\x1c\x39\x40\x18\x84\x5d", re.S)
# end key = *port[0x34] bit 4, low
_END = re.compile(rb"(.)\x48\x40\x6b\x00\x88\x10\x21\x01\x40", re.S)
_END_EVENT = b"\x51\x24"
# fold = *port[4] bit 1, high posts 0x5F and low posts 0x60
_FOLD = re.compile(rb"(.)\x48\x40\x68\x00\x88\x02\x22\x02\x40", re.S)
_FOLD_EVENTS = re.compile(rb"\x5f\x27.{1,140}?\x60\x27", re.S)
# headset = *port[0x14] bit 0, low
_HEADSET = re.compile(rb"(.)\x48\xf0\xb5\x41\x69\x00\x27\x08\x88\xc5\x07\xed\x0f", re.S)


def find_line_number_keypad(image: bytes) -> dict | None:
    """Return the keypad profile, or None unless every pin and table is proven."""
    if not isinstance(image, bytes):
        return None
    literal, found = facts_for(image).thumb_literal_value, []
    for switch in _SWITCH.finditer(image):
        table = switch.end()
        lookup = _LOOKUP.search(image, table, table + 0x140)
        end = _END.search(image, max(0, switch.start() - 0x140), switch.start())
        if switch.start() & 1 or None in (lookup, end) or len(image) < table + _LINES:
            continue
        numbers, pools = [], {literal(lookup.start(1), 2), literal(end.start(1), 0)}
        for offset in image[table:table + _LINES]:
            # The switch adds twice the byte to the pc of its own jump.
            case = table + 2 + 2 * offset
            number = _NUMBER.match(image, case + 4)
            if number is None:
                break
            numbers.append((number[2] or number[3])[0])
            pools.add(literal(number.start(1), 2))
        descriptor, row_of = pools.pop(), literal(lookup.start(2), 0)
        if (sorted(numbers) != list(range(1, _LINES + 1)) or pools or descriptor is None or descriptor & 3
                or _END_EVENT not in image[end.end():switch.start()]
                or row_of != literal(lookup.start(3), 1) or row_of is None
                or not 4 * _LINES <= row_of <= len(image) - 16):
            continue
        # The startup copy supplies the GPIO pointers of the RAM descriptor.
        sources = [source + descriptor - target for _, source, target, size in thumb_word_copy_rows(image)
                   if target <= descriptor and descriptor + 0x38 <= target + size]
        if len(sources) != 1 or any(
                struct.unpack_from("<I", image, sources[0] + offset)[0] != address for offset, address in
                ((0x04, FOLD), (0x14, HEADSET), (0x20, SELECT), (0x34, SENSE))):
            continue
        folds = [fold for fold in _FOLD.finditer(image) if literal(fold.start(1), 0) == descriptor
                 and _FOLD_EVENTS.search(image, fold.end(), fold.end() + 0x100)]
        headsets = [plug for plug in _HEADSET.finditer(image) if literal(plug.start(1), 0) == descriptor]
        senses = [next((15 ^ 1 << bit for bit in range(4) if image[row_of + (15 ^ 1 << bit)] == row), None)
                  for row in range(4)]
        if len(folds) != 1 or len(headsets) != 1 or None in senses:
            continue
        keys = row_of - 4 * _LINES
        found.append({"numbers": numbers, "senses": senses,
                      # One entry per contact, ordered by the number on the select pins.
                      "events": [image[keys + row * _LINES + numbers.index(number)]
                                 for row in range(4) for number in range(1, _LINES + 1)],
                      "dependencies": ((end.start(), lookup.end() - end.start()), (keys, 4 * _LINES + 16), (sources[0], 0x38),
                                       (folds[0].start(), 0x100), (headsets[0].start(), 14))})
    return found[0] if len(found) == 1 else None


def line_number_property(image: bytes, config) -> tuple[str | None, dict | None]:
    """Machine options and host profile of the keypad, or (None, None)."""
    if getattr(config, "load_address", None) != 0 or getattr(config, "board_status_input", None) is not None:
        return None, None
    keypad = find_line_number_keypad(image)
    if keypad is None:
        return None, None
    events = keypad["events"]
    value = (f"{qemu_halfword_wire_property([SELECT], [7])},matrix-line-decoder=on,{qemu_matrix_contact_property(SENSE)},"
             # Fold open, no headset plug.
             f"board-status-input={FOLD:x}:2:2,board-status-input-peer={HEADSET:x}:1:1")
    return value, {"grammar": GRAMMAR, "rows": _LINES, "columns": 4, "single_key_column_sense": keypad["senses"], "no_key": 15,
                   "sense_address": SENSE, "register_width": 2, "row_wire_order": list(range(_LINES)), "event_codes": events,
                   "board_pins": (FOLD, 2, 2),
                   "handset_key_events": dict(_KEYS) if all(events.count(event) == 1 for event in _KEYS.values()) else {},
                   "sideband_input": {"register": SENSE, "register_width": 1, "mask": 0x10, "polarity": "active-low", "event": 0x51},
                   "dependencies": keypad["dependencies"]}
