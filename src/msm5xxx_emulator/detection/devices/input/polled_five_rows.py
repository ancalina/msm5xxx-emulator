"""Polled five-by-five byte scanner with its end key on the drive port and a fold switch."""
from __future__ import annotations

import re

from ...facts import facts_for

# release the drive lines, pull line r4 low, read the five sense pins,
# then event = table[decode[sense] * 5 + r4]
_LOOP = re.compile(
    rb'\x29\x78\x49\x09\x49\x01\x01\x22\xa2\x40\x12\x06\x12\x0e\xd2\x43\x32\x40\x11\x43\x29\x70\x29\x78'
    rb'(?P<drive>.\x4a)\x11\x70\x00\x28\x01\xd1.{4}(?P<sense>.\x48)\x30\x30\x00\x79.\x49\xc0\x06\xc9\x7d\xc0\x0e'
    rb'\x00\x29\x01\xd1\x18\x21\x08\x43\x1f\x28.\xd0(?P<decode>.\x49)\x08\x5c\x83\x00\x18\x18\x19\x39\x40\x18\x07\x5d'
    rb'.{2}(?:.{4})?\x01\x34\x24\x06\x24\x0e\x05\x2c', re.S)
# port[0] bit 5 low reports the end key (0x6f) ahead of the scan
_END = re.compile(rb'\x20\x78\x26\x1c\x80\x09\x01\xd2\x6f\x27', re.S)
# state[0x17] = port[4] bit 5; a new high level posts the opened event
_FOLD = re.compile(rb'(?P<port>.\x49)\x01\x20\x09\x79\x89\x09\x00\xd2\x00\x20.{14}[\xc0-\xff]\x75.{26}\x84\x20', re.S)
_SENSES = (30, 29, 27, 23, 15)
# Host keys and their handset events: menu, up, clear, send, left, right, volume, down, phone book.
_KEYS = {0: 0x5b, 1: 0x54, 2: 0x52, 3: 0x50, 4: 0x0c, 6: 0x0b, 8: 0x88, 9: 0x55, 10: 0x87, 24: 0x57}


def _only(pattern, image):
    matches = [match for match in pattern.finditer(image) if not match.start() & 1]
    return matches[0] if len(matches) == 1 else None


def polled_five_row_property(image: bytes):
    """Machine properties and host profile, or (None, None)."""
    loop = _only(_LOOP, image)
    fold = _only(_FOLD, image) if loop is not None else None
    if fold is None:
        return None, None
    end = _END.search(image, max(0, loop.start() - 0x80), loop.start())
    literal = facts_for(image).thumb_literal_value
    decode = literal(loop.start('decode'), 1)
    if (end is None or end.start() & 1
            or literal(loop.start('drive'), 2) != 0x03000660
            or literal(loop.start('sense'), 0) != 0x03000660
            or literal(fold.start('port'), 1) != 0x03000660
            or decode is None or not 0x19 <= decode <= len(image) - 0x20):
        return None, None
    columns = [image[decode + sense] for sense in _SENSES]
    if sorted(columns) != list(range(5)):
        return None, None
    keys = image[decode - 0x19:decode]
    events = [keys[column * 5 + row] for column in columns for row in range(5)]
    # Name the function keys only when the table holds the whole set once.
    named = _KEYS if all(events.count(event) == 1 for event in _KEYS.values()) else {}
    profile = {'grammar': 'halfword-five-column-rows-v1', 'sense_address': 0x03000694, 'rows': 5, 'columns': 5,
               'senses': _SENSES, 'no_key': 31, 'row_wire_order': list(range(5)),
               'event_codes': events, 'handset_key_events': dict(named),
               'end_status_levels': (0, 0x20)}
    # End key released, fold open.
    return ('matrix-gpio-five-senses=3000694:3000660:1f,board-status-input=3000660:20:20,'
            'board-status-input-peer=3000664:20:20'), profile
