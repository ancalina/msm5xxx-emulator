"""Polled 4x6 halfword keypad whose key codes start at 0x12E, with fold and ear-mic pins."""
from __future__ import annotations

import re
import struct

from msm5xxx_emulator.detection.facts import facts_for
from msm5xxx_emulator.detection.startup_word_copy import thumb_word_copy_rows

GRAMMAR = "polled-halfword-six-line-v1"
SENSE, LINES, PORT = 0x0300072C, 0x03000728, 0x03000724
_NO_KEY = 0x12D
_FOLD, _EAR_PLUG, _EAR_BUTTON = 8, 4, 0x20
# Host tokens. The digits follow the firmware's own code order; the others are
# named by what the running firmware does with them.
_DIGITS = dict(zip(range(_NO_KEY + 1, _NO_KEY + 13), b"0123456789*#"))
_CLEAR, _OK, _LEFT, _RIGHT, _UP, _DOWN, _SEND = 0x13A, 0x13C, 0x13D, 0x13E, 0x13F, 0x140, 0x158
_HANDSET = {_CLEAR: 0x52, _SEND: 0x50, _OK: 0x53, _UP: 0x63, _DOWN: 0x64, _LEFT: 0x65, _RIGHT: 0x66}
# UI key numbers: menu shares the left key, which opens it from the idle screen.
_KEYS = {0: 0x65, 1: 0x63, 2: 0x52, 3: 0x50, 4: 0x65, 5: 0x53, 6: 0x66, 9: 0x64}

# fold level = port[0x14] bit 3 (posts 0x1F6 / 0x1F7 after a change)
_FOLD_READ = re.compile(rb"(.)\x4c\xff\x27\x61\x69\x2e\x37\x09\x88\x01\x20\x09\x09\x00\xd2\x00\x20", re.S)
# end key = port[0x34] bit 4, low; ear-mic button = port[0x14] bit 5, low;
# all lines low; any of port[0x34] bits 0-3 low means a key is down.
_PRESCAN = re.compile(rb"\x60\x6b(\x00\x88\x40\x09\x01\xd2\xff\x27\x3c\x37)\x60\x69\x00\x88\x80\x09\x05\xd2.\x4e\xb0\x7a\x00\x28"
                      rb"\x01\xd0.\x4f.\xe0(....)\x60\x6b\x25\x1c(\x00\x88)\x00\x07\x00\x0f\x0f\x28", re.S)
# line n: shadow[0x2C] = ~(1 << n) & 0x1F, shadow[0x1C] bit 14 high; line 5 the other way round.
_LINE = re.compile(rb"\x00\x24\x1f\x26\x05\x2c\x20\xda....\xa9\x8d\x49\x09\x49\x01\x01\x22\xa2\x40\x12\x06\x12\x0e\xd2\x43\x32\x40\x11\x43"
                   rb"\xa9\x85\xa9\x8d\x2a\x6a\x11\x80\x00\x28\x01\xd1........\xa9\x8b\x01\x22\x92\x03\x11\x43\xa9\x83\xa9\x8b\x2a\x69\x11\x80"
                   rb"\x00\x28\x1a\xd1\x17\xe0....\xa9\x8d\x31\x43\xa9\x85\xa9\x8d\x2a\x6a\x11\x80\x00\x28\x01\xd1........"
                   rb"\xa9\x8b\x01\x23\x9b\x03\x99\x43\xa9\x83\xa9\x8b\x2a\x69\x11\x80\x00\x28\x01\xd1....", re.S)
# code = table[row_of[sense] * 6 + line], row_of being 0x30 bytes past the table.
_LOOKUP = re.compile(rb"\x68\x6b(\x00\x88)\x00\x07\x00\x0f\x0f\x28\x08\xd0(.)\x49\x0c\x23\x08\x56\x30\x39\x58\x43\x40\x18\x61\x00\x47\x5a"
                     rb"\x04\xe0\x01\x34\x24\x06\x24\x16\x06\x2c\xae\xdb", re.S)


def _drives_low(image: bytes, entry: int, facts) -> bool:
    """The helper clears shadow[0x2C] bits 0-4 and shadow[0x1C] bit 14."""
    body = image[entry:entry + 0x40]
    return (re.search(rb"\xb9\x8d\x49\x09\x49\x01\xb9\x85\xb9\x8d\x3a\x6a\x11\x80", body) is not None
            and re.search(rb"\xb9\x8b\x01\x23\x9b\x03\x99\x43\xb9\x83\xb9\x8b\x3a\x69\x11\x80", body) is not None
            and any(facts.thumb_literal_value(at, 7) is not None for at in range(entry, entry + 12, 2)))


def find_sky_keypad(image: bytes) -> dict | None:
    """Return the keypad profile, or None unless the whole scan is closed."""
    if not isinstance(image, bytes):
        return None
    facts = facts_for(image)
    found = []
    for prescan in _PRESCAN.finditer(image):
        start = prescan.start()
        fold = _FOLD_READ.search(image, max(0, start - 0x80), start)
        line = _LINE.search(image, prescan.end(), prescan.end() + 0xA0)
        if start & 1 or fold is None or line is None:
            continue
        lookup = _LOOKUP.match(image, line.end())
        helper = facts.thumb_call_target(prescan.start(2))
        if lookup is None or helper is None or not _drives_low(image, helper, facts):
            continue
        descriptor = facts.thumb_literal_value(fold.start(), 4)
        row_of = facts.thumb_literal_value(lookup.start(2), 1)
        if descriptor is None or descriptor & 3 or row_of is None or not 0x30 <= row_of <= len(image) - 16:
            continue
        # The startup copy supplies the GPIO pointers of the RAM descriptor.
        sources = [source + descriptor - target for _, source, target, size in thumb_word_copy_rows(image)
                   if target <= descriptor and descriptor + 0x38 <= target + size]
        if len(sources) != 1 or any(
                struct.unpack_from("<I", image, sources[0] + offset)[0] != address for offset, address in
                ((0x08, SENSE), (0x10, PORT), (0x14, PORT), (0x20, LINES), (0x34, SENSE))):
            continue
        rows = struct.unpack_from("<16b", image, row_of)
        senses = tuple(15 ^ 1 << bit for bit in range(4))
        if sorted(rows[sense] for sense in senses) != [0, 1, 2, 3]:
            continue
        table = row_of - 0x30
        senses = tuple(sorted(senses, key=lambda sense: rows[sense]))
        codes = struct.unpack_from("<24H", image, table)
        # One entry per contact, grouped by sense row as the host expects.
        if any(codes.count(code) != 1 for code in _DIGITS):
            continue
        found.append({"descriptor": descriptor, "presence_site": prescan.start(3), "sense_site": lookup.start(1),
                      "contact_site": prescan.start(1), "codes": codes, "senses": senses,
                      "dependencies": ((fold.start(), lookup.end() - fold.start()), (table, 0x40), (sources[0], 0x38), (helper, 0x40))})
    return found[0] if len(found) == 1 else None


def sky_row_property(image: bytes, config) -> tuple[str | None, dict | None]:
    """Machine options and host profile of the keypad, or (None, None)."""
    if getattr(config, "load_address", None) != 0 or getattr(config, "board_status_input", None) is not None:
        return None, None
    keypad = find_sky_keypad(image)
    if keypad is None:
        return None, None
    levels = _FOLD | _EAR_PLUG | _EAR_BUTTON
    value = (f"matrix-halfword-wires={keypad['descriptor']:x}:{keypad['presence_site']:x}:{keypad['sense_site']:x}:"
             f"{PORT:x}:4000:{LINES:x}:1f,experimental-matrix-contact={keypad['contact_site']:x}:10,"
             # Fold open, no ear-mic plug, its button released.
             f"board-status-input={PORT:x}:{levels:x}:{levels:x}")
    codes = keypad["codes"]
    named = {**_DIGITS, **_HANDSET}
    # A repeated code keeps its name on the first contact; the rest stay raw.
    events = [named[code] if code in named and code not in codes[:index] else 0x80 | index for index, code in enumerate(codes)]
    if any(code not in codes for code in _HANDSET):
        named = {}
    profile = {"grammar": GRAMMAR, "rows": 6, "columns": 4, "single_key_column_sense": list(keypad["senses"]), "no_key": 15,
               "sense_address": SENSE, "register_width": 2,
               # Line 5 is the pin of the lower port, which the device counts first.
               "row_wire_order": [1, 2, 3, 4, 5, 0], "event_codes": events, "fold_mask": _FOLD, "board_pins": (PORT, levels, levels),
               "handset_key_events": _KEYS if named else {},
               "sideband_input": {"register": SENSE, "register_width": 1, "mask": 0x10, "polarity": "active-low", "event": 0x51},
               "dependencies": keypad["dependencies"]}
    return value, profile
