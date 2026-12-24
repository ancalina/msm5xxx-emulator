"""Polled 4x6 halfword keypads with fold, ear-mic and side key pins."""
from __future__ import annotations

import re
import struct

from msm5xxx_emulator.detection.facts import facts_for
from msm5xxx_emulator.detection.startup_word_copy import thumb_word_copy_rows
from .transport_projection.contacts import qemu_halfword_wire_property, qemu_matrix_contact_property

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

# UI key numbers of the byte-coded scan, named by what the running firmware does
# with them. Menu is the left soft key; the shortcuts are web, camera and wallpaper.
_BYTE_KEYS = {0: 0xF3, 1: 0x54, 2: 0x52, 3: 0x50, 4: 0xF1, 5: 0xF6, 6: 0xF2, 9: 0x55,
              23: 0xF3, 24: 0xF4, 25: 0xF5, 26: 0x09, 27: 0x0A}

# fold level = port[0x14] bit 3 (posts 0x1F6 / 0x1F7 after a change)
_FOLD_READ = re.compile(rb"(.)\x4c\xff\x27\x61\x69\x2e\x37\x09\x88\x01\x20\x09\x09\x00\xd2\x00\x20", re.S)
# end key = port[0x34] bit 4, low; ear-mic button = port[0x14] bit 5, low;
# all lines low; any of port[0x34] bits 0-3 low means a key is down.
_PRESCAN = re.compile(rb"\x60\x6b\x00\x88\x40\x09\x01\xd2\xff\x27\x3c\x37\x60\x69\x00\x88\x80\x09\x05\xd2.\x4e\xb0\x7a\x00\x28"
                      rb"\x01\xd0.\x4f.\xe0(....)\x60\x6b\x25\x1c\x00\x88\x00\x07\x00\x0f\x0f\x28", re.S)
# line n: shadow[0x2C] = ~(1 << n) & 0x1F, shadow[0x1C] bit 14 high; line 5 the other way round.
_LINE = re.compile(rb"\x00\x24\x1f\x26\x05\x2c\x20\xda....\xa9\x8d\x49\x09\x49\x01\x01\x22\xa2\x40\x12\x06\x12\x0e\xd2\x43\x32\x40\x11\x43"
                   rb"\xa9\x85\xa9\x8d\x2a\x6a\x11\x80\x00\x28\x01\xd1........\xa9\x8b\x01\x22\x92\x03\x11\x43\xa9\x83\xa9\x8b\x2a\x69\x11\x80"
                   rb"\x00\x28\x1a\xd1\x17\xe0....\xa9\x8d\x31\x43\xa9\x85\xa9\x8d\x2a\x6a\x11\x80\x00\x28\x01\xd1........"
                   rb"\xa9\x8b\x01\x23\x9b\x03\x99\x43\xa9\x83\xa9\x8b\x2a\x69\x11\x80\x00\x28\x01\xd1....", re.S)
# code = table[row_of[sense] * 6 + line], row_of being 0x30 bytes past the table.
_LOOKUP = re.compile(rb"\x68\x6b\x00\x88\x00\x07\x00\x0f\x0f\x28\x08\xd0(.)\x49\x0c\x23\x08\x56\x30\x39\x58\x43\x40\x18\x61\x00\x47\x5a"
                     rb"\x04\xe0\x01\x34\x24\x06\x24\x16\x06\x2c\xae\xdb", re.S)


# The byte-coded scan puts line 5, the side keys and the other contacts on one port.
_SHARED = 0x03000720
_VOLUME_DOWN, _VOLUME_UP, _SIDE_THIRD, _SHARED_FOLD, _SHARED_LINE, _JACK = 2, 4, 0x10, 8, 0x20, 0x40
# end = port[0x34] bit 4, then port[4] bits 1, 2 and 4, all low when pressed.
_CONTACTS = re.compile(rb"(.)\x4d\x00\x27\x68\x6b\x00\x88\x40\x09\x01\xd2.\x27.\xe0\x68\x68\x01\x88\x89\x08\x01\xd2.\x27.\xe0"
                       rb"\x01\x88\xc9\x08\x01\xd2.\x27.\xe0\x00\x88\x40\x09\x01\xd2.\x27.\xe0....\x68\x6b\x00\x88\x00\x07\x00\x0f\x0f\x28", re.S)
# line n: shadow[0x2C] = ~(1 << n) & 0x1F, shadow[0xC] bit 5 high; line 5 the other way round.
_SHARED_LINES = re.compile(rb"\x00\x24\x1f\x26\x05\x2c\x1f\xda....\xa9\x8d\x49\x09\x49\x01\x01\x22\xa2\x40\x12\x06\x12\x0e\xd2\x43\x32\x40\x11\x43"
                           rb"\xa9\x85\xa9\x8d\x2a\x6a\x11\x80\x00\x28\x01\xd1........\xa9\x89\x20\x22\x11\x43\xa9\x81\xa9\x89\x2a\x68\x11\x80"
                           rb"\x00\x28\x19\xd1\x16\xe0....\xa9\x8d\x31\x43\xa9\x85\xa9\x8d\x2a\x6a\x11\x80\x00\x28\x01\xd1........"
                           rb"\xa9\x89\x20\x23\x99\x43\xa9\x81\xa9\x89\x2a\x68\x11\x80\x00\x28\x01\xd1....", re.S)
# code = byte table[row_of[sense] * 6 + line], row_of being 0x18 bytes past the table.
_BYTE_LOOKUP = re.compile(rb"\x68\x6b\x00\x88\x00\x07\x00\x0f\x0f\x28\x07\xd0(.)\x49\x06\x23\x08\x5c\x18\x39\x58\x43\x40\x18\x07\x5d"
                          rb"\x04\xe0\x01\x34\x24\x06\x24\x0e\x06\x2c.\xdb", re.S)
# fold = port[4] bit 3; ear-mic plug = port[4] bit 6, low
_SHARED_FOLD_READ = re.compile(rb"(.)\x49\xb0\xb5\x49\x68\x01\x20\x09\x88\x09\x09\x00\xd2\x00\x20", re.S)
_JACK_READ = re.compile(rb"(.)\x4a\xf0\xb5\x52\x68\x01\x20\x12\x88\x01\x1c\xd2\x09\x00\xd3\x00\x21", re.S)


def _descriptor_source(image: bytes, descriptor: int, ports) -> int | None:
    """The startup copy supplies the GPIO pointers of the RAM descriptor."""
    sources = [source + descriptor - target for _, source, target, size in thumb_word_copy_rows(image)
               if target <= descriptor and descriptor + 0x38 <= target + size]
    if len(sources) != 1 or any(
            struct.unpack_from("<I", image, sources[0] + offset)[0] != address for offset, address in ports):
        return None
    return sources[0]


def _drives_low(image: bytes, entry: int, facts) -> bool:
    """The helper clears shadow[0x2C] bits 0-4 and shadow[0x1C] bit 14."""
    body = image[entry:entry + 0x40]
    return (re.search(rb"\xb9\x8d\x49\x09\x49\x01\xb9\x85\xb9\x8d\x3a\x6a\x11\x80", body) is not None
            and re.search(rb"\xb9\x8b\x01\x23\x9b\x03\x99\x43\xb9\x83\xb9\x8b\x3a\x69\x11\x80", body) is not None
            and any(facts.thumb_literal_value(at, 7) is not None for at in range(entry, entry + 12, 2)))


def find_polled_keypad(image: bytes) -> dict | None:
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
        helper = facts.thumb_call_target(prescan.start(1))
        if lookup is None or helper is None or not _drives_low(image, helper, facts):
            continue
        descriptor = facts.thumb_literal_value(fold.start(), 4)
        row_of = facts.thumb_literal_value(lookup.start(1), 1)
        if descriptor is None or descriptor & 3 or row_of is None or not 0x30 <= row_of <= len(image) - 16:
            continue
        source = _descriptor_source(image, descriptor, ((0x08, SENSE), (0x10, PORT), (0x14, PORT), (0x20, LINES), (0x34, SENSE)))
        if source is None:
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
        found.append({"codes": codes, "senses": senses,
                      "dependencies": ((fold.start(), lookup.end() - fold.start()), (table, 0x40), (source, 0x38), (helper, 0x40))})
    return found[0] if len(found) == 1 else None


def find_shared_port_keypad(image: bytes) -> dict | None:
    """The byte-coded scan whose sixth line shares its port with the contacts."""
    if not isinstance(image, bytes):
        return None
    facts = facts_for(image)
    found = []
    for contacts in _CONTACTS.finditer(image):
        start = contacts.start()
        line = _SHARED_LINES.search(image, contacts.end(), contacts.end() + 0x100)
        lookup = _BYTE_LOOKUP.match(image, line.end()) if line is not None else None
        if start & 1 or lookup is None:
            continue
        readers = [pattern.search(image, lookup.end(), lookup.end() + 0x1000) for pattern in (_SHARED_FOLD_READ, _JACK_READ)]
        if None in readers:
            continue
        descriptor = facts.thumb_literal_value(start, 5)
        row_of = facts.thumb_literal_value(lookup.start(1), 1)
        if (descriptor is None or descriptor & 3 or row_of is None or not 0x18 <= row_of <= len(image) - 16
                or [facts.thumb_literal_value(match.start(), register) for match, register in zip(readers, (1, 2))] != [descriptor] * 2):
            continue
        source = _descriptor_source(image, descriptor, ((0, _SHARED), (4, _SHARED), (8, SENSE), (0x20, LINES), (0x34, SENSE)))
        rows = image[row_of:row_of + 16]
        senses = sorted((15 ^ 1 << bit for bit in range(4)), key=lambda sense: rows[sense])
        codes = image[row_of - 0x18:row_of]
        if (source is None or [rows[sense] for sense in senses] != [0, 1, 2, 3]
                or len(set(codes)) != 24 or not set(b"0123456789*#") <= set(codes)):
            continue
        found.append({"codes": codes, "senses": senses,
                      "dependencies": ((start, lookup.end() - start), (row_of - 0x18, 0x28), (source, 0x38),
                                       *((match.start(), match.end() - match.start()) for match in readers))})
    return found[0] if len(found) == 1 else None


def _shared_port_property(keypad: dict) -> tuple[str, dict]:
    # Side keys released, fold open, no ear-mic plug.
    levels = _VOLUME_DOWN | _VOLUME_UP | _SIDE_THIRD | _SHARED_FOLD | _JACK
    value = (f"{qemu_halfword_wire_property([LINES, _SHARED], [0x1F, _SHARED_LINE])},{qemu_matrix_contact_property(SENSE)},"
             f"board-status-input={_SHARED:x}:{levels:x}:{levels:x}")
    codes = list(keypad["codes"])
    named = set(_BYTE_KEYS.values()) <= set(codes)
    return value, {"grammar": GRAMMAR, "rows": 6, "columns": 4, "single_key_column_sense": keypad["senses"], "no_key": 15,
                   "sense_address": SENSE, "register_width": 2, "row_wire_order": [0, 1, 2, 3, 4, 5], "event_codes": codes,
                   # shortcut: the third side key did nothing on the idle screen; name it once a screen uses it.
                   "status_key_masks": {8: _VOLUME_DOWN, 10: _VOLUME_UP, 28: _SIDE_THIRD},
                   "fold_mask": _SHARED_FOLD, "board_pins": (_SHARED, levels, levels),
                   "handset_key_events": _BYTE_KEYS if named else {},
                   "sideband_input": {"register": SENSE, "register_width": 1, "mask": 0x10, "polarity": "active-low", "event": 0x51},
                   "dependencies": keypad["dependencies"]}


def polled_row_property(image: bytes, config) -> tuple[str | None, dict | None]:
    """Machine options and host profile of the keypad, or (None, None)."""
    if getattr(config, "load_address", None) != 0 or getattr(config, "board_status_input", None) is not None:
        return None, None
    keypad = find_polled_keypad(image)
    if keypad is None:
        shared = find_shared_port_keypad(image)
        return (None, None) if shared is None else _shared_port_property(shared)
    levels = _FOLD | _EAR_PLUG | _EAR_BUTTON
    value = (f"{qemu_halfword_wire_property([LINES, PORT], [0x1F, 0x4000])},{qemu_matrix_contact_property(SENSE)},"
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
               "row_wire_order": [0, 1, 2, 3, 4, 5], "event_codes": events, "fold_mask": _FOLD, "board_pins": (PORT, levels, levels),
               "handset_key_events": _KEYS if named else {},
               "sideband_input": {"register": SENSE, "register_width": 1, "mask": 0x10, "polarity": "active-low", "event": 0x51},
               "dependencies": keypad["dependencies"]}
    return value, profile
