"""Polled 4x6 keypad on byte GPIO ports with halfword key codes, a side key and a fold pin."""
from __future__ import annotations

import re
import struct

from msm5xxx_emulator.core.board_inputs import BoardStatusInput, board_properties
from msm5xxx_emulator.detection.facts import facts_for
from .polled_halfword_rows import DIGIT_CODES, GRAMMAR, column_senses, host_events

SENSE, LINES, FOLD_PORT, SIDE_PORT = 0x03000694, 0x03000660, 0x0300066C, 0x03000688

# end key = port 0x694 bit 4, low (0x13B); side key = port 0x688 bit 1, low (0x15C)
_CONTACTS = re.compile(rb"(?P<state>.\x4d)\x28\x7d\x00\x28.\xd1.\x48\x04\x21.{4}\xff\x27\x2e\x37(?P<sense>.\x4c)\x10\x23\x20\x79\x18\x40\x01\x26\x00\x28\x02\xd1"
                       rb"\xff\x27\x3c\x37.\xe0(?P<side>.\x48)\x00\x7a\x80\x08\x02\xd2\xff\x27\x5d\x37.\xe0", re.S)
# line n: port 0x660 = shadow & ~0x3F | ~(1 << n) & 0x3F, then read port 0x694 bits 0-3
# code = table[row_of[sense] * 6 + n], row_of being 0x30 bytes past the table
_SCAN = re.compile(rb"\x00\x24.{4}(?P<shadow>.\x4a)\x11\x78\x89\x09\x89\x01\x33\x1c\xa3\x40\xdb\x43\x9b\x06\x9b\x0e\x19\x43\x11\x70\x11\x78"
                   rb"(?P<lines>.\x4a)\x11\x70\x00\x28\x01\xd1.{4}(?P<read>.\x48)\x00\x79\x00\x07\x00\x0f\x0f\x28\x08\xd0"
                   rb"(?P<rows>.\x49)\x0c\x23\x08\x56\x30\x39\x58\x43\x40\x18\x61\x00\x47\x5a\x04\xe0\x60\x1c\x04\x06\x24\x16\x06\x2c\xd7\xdb", re.S)
# level = port 0x66C bit 2, compared with the level the scanner's state holds
_FOLD_READ = re.compile(rb"(?P<port>.\x4a)\x01\x26\x10\x7b\x04\x23\x18\x40\x04\x28\x00\xd0\x00\x26\x35\x06\x2d\x0e(?P<state>.\x48)\x40\x7d\x85\x42", re.S)
# a settled change is stored back, high posting 0x1F5 and low 0x1F6
_FOLD_EVENT = re.compile(rb"\x00\x21(?P<state>.\x48).{2}\x45\x75.{4}\x06\x04\x36\x0c\xff\x20\xf6\x30\x01\x1c\x00\x2d\x01\xd1\xff\x21\xf7\x31", re.S)


def _fold_poll(image: bytes, facts, state: int) -> tuple[int, int] | None:
    """The one fold poll that shares the scanner's state."""
    found = []
    for read in _FOLD_READ.finditer(image):
        event = _FOLD_EVENT.search(image, read.end(), read.end() + 0x80)
        if (not read.start() & 1 and event is not None and not event.start() & 1
                and facts.thumb_literal_value(read.start("port"), 2) == FOLD_PORT - 12
                and facts.thumb_literal_value(read.start("state"), 0) == state
                and facts.thumb_literal_value(event.start("state"), 0) == state):
            found.append((read.start(), event.end() - read.start()))
    return found[0] if len(found) == 1 else None


def find_polled_byte_keypad(image: bytes) -> dict | None:
    """Return the keypad's codes and wiring, or None unless the whole scan is closed."""
    if not isinstance(image, bytes):
        return None
    facts = facts_for(image)
    found = []
    for scan in _SCAN.finditer(image):
        start = scan.start()
        contacts = [match for match in _CONTACTS.finditer(image, max(0, start - 0xA0), start) if not match.start() & 1]
        if start & 1 or len(contacts) != 1:
            continue
        literal = facts.thumb_literal_value
        row_of = literal(scan.start("rows"), 1)
        if (literal(contacts[0].start("sense"), 4) != SENSE - 4 or literal(contacts[0].start("side"), 0) != SIDE_PORT - 8
                or literal(scan.start("lines"), 2) != LINES or literal(scan.start("read"), 0) != SENSE - 4
                or literal(scan.start("shadow"), 2) is None
                or row_of is None or not 0x30 <= row_of <= len(image) - 16):
            continue
        state = literal(contacts[0].start("state"), 5)
        fold = _fold_poll(image, facts, state) if state is not None else None
        senses = column_senses(image, row_of)
        codes = struct.unpack_from("<24H", image, row_of - 0x30)
        if fold is None or senses is None or any(codes.count(code) != 1 for code in DIGIT_CODES):
            continue
        found.append({"codes": codes, "senses": senses,
                      "dependencies": ((contacts[0].start(), scan.end() - contacts[0].start()), (row_of - 0x30, 0x40), fold)})
    return found[0] if len(found) == 1 else None


def polled_byte_row_property(image: bytes, config) -> tuple[str | None, dict | None]:
    """Machine options and host profile of the keypad, or (None, None)."""
    if getattr(config, "load_address", None) != 0 or getattr(config, "board_status_input", None) is not None:
        return None, None
    keypad = find_polled_byte_keypad(image)
    if keypad is None:
        return None, None
    # Fold open, side key released.
    pins = [BoardStatusInput(FOLD_PORT, 4, 4, "fold", "polled byte scanner", 1),
            BoardStatusInput(SIDE_PORT, 2, 2, "side key", "polled byte scanner", 0)]
    value = ",".join((f"matrix-gpio={SENSE:x}:{LINES:x}:3f:0:0:0:0:10", *board_properties(pins)))
    events, keys = host_events(keypad["codes"])
    return value, {"grammar": GRAMMAR, "rows": 6, "columns": 4, "single_key_column_sense": keypad["senses"], "no_key": 15,
                   "sense_address": SENSE, "register_width": 1, "row_wire_order": [0, 1, 2, 3, 4, 5], "event_codes": events,
                   "board_pins": (FOLD_PORT, 4, 4), "handset_key_events": keys,
                   "sideband_input": {"register": SENSE, "register_width": 1, "mask": 0x10, "polarity": "active-low", "event": 0x51},
                   "dependencies": keypad["dependencies"]}
