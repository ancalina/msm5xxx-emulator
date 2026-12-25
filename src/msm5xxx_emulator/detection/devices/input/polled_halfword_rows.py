"""Polled 4x6 halfword keypad whose key codes start at 0x12E, with fold and ear-mic pins."""
from __future__ import annotations

import re
import struct

from msm5xxx_emulator.detection.facts import facts_for
from msm5xxx_emulator.detection.startup_word_copy import thumb_word_copy_rows
from .descriptor import _descriptor_mmio_provenance
from .transport_projection.contacts import qemu_halfword_wire_property, qemu_matrix_contact_property

GRAMMAR = "polled-halfword-six-line-v1"
SENSE, LINES, PORT, OUTPUT = 0x0300072C, 0x03000728, 0x03000724, 0x03000720
_NO_KEY = 0x12D
_FOLD, _EAR_PLUG, _EAR_BUTTON = 8, 4, 0x20
# Host tokens. The digits follow the firmware's own code order; the others are
# named by what the running firmware does with them.
_DIGITS = dict(zip(range(_NO_KEY + 1, _NO_KEY + 13), b"0123456789*#"))
_CLEAR, _OK, _LEFT, _RIGHT, _UP, _DOWN, _SEND = 0x13A, 0x13C, 0x13D, 0x13E, 0x13F, 0x140, 0x158
_HANDSET = {_CLEAR: 0x52, _SEND: 0x50, _OK: 0x53, _UP: 0x63, _DOWN: 0x64, _LEFT: 0x65, _RIGHT: 0x66}
# UI key numbers: menu shares the left key, which opens it from the idle screen.
_KEYS = {0: 0x65, 1: 0x63, 2: 0x52, 3: 0x50, 4: 0x65, 5: 0x53, 6: 0x66, 9: 0x64}

# Host key bits of the scan that drives its lines on port[0]: menu, up, clear, send,
# left, OK, right, volume down, down, volume up.
_OUTPUT_KEYS = {0: 0x5A, 1: 0x54, 2: 0x52, 3: 0x50, 4: 0x8A, 5: 0x53, 6: 0x8B, 8: 0x89, 9: 0x55, 10: 0x88}

# Host key bits of the scan whose lines are split between port[0] and port[0x20]:
# menu, up, clear, send, left, OK, right, down.
_MIXED_KEYS = {0: 0x5B, 1: 0x54, 2: 0x52, 3: 0x50, 4: 0x88, 5: 0x90, 6: 0x89, 9: 0x55}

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


# end key = port[0x34] bit 4, low; its bits 0-3 are the rows.
# line n > 0 pulls bit n of port[0] low; line 0 is bit 12.
# code = table[row_of[sense] * 6 + line], row_of being 0x18 bytes past the table.
_OUTPUT_SCAN = re.compile(
    rb"(.)\x4d\x00\x27\x68\x6b\x00\x88\x10\x23\x18\x40\x01\x26\x00\x28\x01\xd1(.)\x27.\xe0.{4}\x68\x6b\x00\x88\x04\x07\x24\x0f\x0f\x2c"
    rb".{34}\x00\x24\x00\x2c\x0d\xd1.{4}\xa9\x89(.)\x4b\x19\x40\x3e\x22\x11\x43\xa9\x81\xa9\x89\x2a\x68\x11\x80\x00\x28.\xd1.\xe0"
    rb".{4}\xa9\x89(.)\x4b\x19\x40\x32\x1c\xa2\x40\x12\x06\x12\x0e\xdb\x43\xd2\x43\x1a\x40\x11\x43\xa9\x81\xa9\x89\x2a\x68\x11\x80"
    rb"\x00\x28\x01\xd1.{4}\x68\x6b\x00\x88\x00\x07\x00\x0f\x0f\x28.\xd0(.)\x49\x06\x23\x08\x5c\x18\x39\x58\x43\x40\x18\x07\x5d"
    rb".\xe0\x01\x34\x24\x06\x24\x0e\x06\x2c", re.S)
# ear-mic plug = port[0x14] bit 11 low; button = port[0x24] bit 1 low; fold open = port[0x24] bit 3
_OUTPUT_PINS = (re.compile(rb"(.)\x49\x01\x20\x49\x69\x09\x88\x09\x0b\x00\xd3\x00\x20", re.S),
                re.compile(rb"\x61\x6a\x01\x20\x09\x88\x89\x08\x00\xd3\x00\x20()", re.S),
                re.compile(rb"(.)\x49\x01\x20\x49\x6a\x09\x88\x09\x09\x00\xd2\x00\x20", re.S))


# end key = port[0x34] bit 4, low; ear-mic button = port[0x14] bit 14, low; any of port[0x34]
# bits 0-3 low means a key is down. Line n > 0 pulls bit n - 1 of port[0x20] low; line 0 is bit 0 of port[0].
# code = table[row_of[sense] * 6 + line], row_of being 0x18 bytes past the table.
_MIXED_SCAN = re.compile(
    rb"(.)\x4d\x00\x27\x68\x6b\x00\x88\x10\x23\x18\x40\x01\x26\x00\x28\x01\xd1\x51\x27.\xe0.\x4c\xa0\x79\x00\x28\x05\xd0"
    rb"\x68\x69\x00\x88\xc0\x0b\x01\xd2.\x27.\xe0.{4}\x68\x6b\x00\x88\x00\x07\x00\x0f\x0f\x28.{18}\x00\x24\x00\x2c.\xdd"
    rb".{4}\xa9\x8d\x49\x09\x49\x01\x62\x1e\x33\x1c\x93\x40\x1a\x06\x12\x0e\x1f\x23\xd2\x43\x1a\x40\x11\x43\xa9\x85\xa9\x8d\x2a\x6a\x11\x80"
    rb"\x00\x28\x01\xd1.{8}\xa9\x89\x31\x43\xa9\x81\xa9\x89\x2a\x68\x11\x80\x00\x28.\xd1.\xe0"
    rb".{4}\xa9\x8d\x1f\x23\x19\x43\xa9\x85\xa9\x8d\x2a\x6a\x11\x80\x00\x28\x01\xd1.{8}\xa9\x89\x49\x08\x49\x00\xa9\x81\xa9\x89\x2a\x68\x11\x80"
    rb"\x00\x28\x01\xd1.{4}\x68\x6b\x00\x88\x00\x07\x00\x0f\x0f\x28.\xd0(.)\x49\x06\x23\x08\x5c\x18\x39\x58\x43\x40\x18\x07\x5d"
    rb".\xe0\x01\x34\x24\x06\x24\x0e\x06\x2c", re.S)
# ear-mic plug = port[4] bit 4 low; fold open = port[0x14] bit 8
_MIXED_PINS = (re.compile(rb"(.)\x49\x01\x27\x48\x68\x00\x88\x40\x09\x00\xd3\x00\x27", re.S),
               re.compile(rb"(.)\x49\x01\x20\x49\x69\x09\x88\x49\x0a\x00\xd2\x00\x20", re.S))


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
        found.append({"codes": codes, "senses": senses,
                      "dependencies": ((fold.start(), lookup.end() - fold.start()), (table, 0x40), (sources[0], 0x38), (helper, 0x40))})
    return found[0] if len(found) == 1 else None


def _output_row_property(image: bytes) -> tuple[str | None, dict | None]:
    """Machine options and host profile of the scan that drives its lines on port[0]."""
    found = [[match for match in pattern.finditer(image) if not match.start() & 1]
             for pattern in (_OUTPUT_SCAN, *_OUTPUT_PINS)]
    if any(len(matches) != 1 for matches in found):
        return None, None
    scan, plug, button, fold = (matches[0] for matches in found)
    literal = facts_for(image).thumb_literal_value
    descriptor, row_of = literal(scan.start(1), 5), literal(scan.start(5), 1)
    if (descriptor is None or descriptor & 3 or row_of is None or not 0x18 <= row_of <= len(image) - 16
            or any(literal(scan.start(group), 3) != 0xFFFFEFC1 for group in (3, 4))
            or any(literal(pin.start(), 1) != descriptor for pin in (plug, fold))):
        return None, None
    provenance = _descriptor_mmio_provenance(image, descriptor)
    source = provenance["source"] if provenance is not None else None
    senses = sorted((15 ^ 1 << bit for bit in range(4)), key=lambda sense: image[row_of + sense])
    codes = image[row_of - 0x18:row_of]
    if (source is None or any(struct.unpack_from("<I", image, source + offset)[0] != address for offset, address in
                              ((0x00, OUTPUT), (0x14, PORT), (0x24, LINES), (0x34, SENSE)))
            or [image[row_of + sense] for sense in senses] != [0, 1, 2, 3]
            or any(codes.count(code) != 1 for code in b"0123456789*#")):
        return None, None
    events = [code if code and codes.count(code) == 1 else 0x80 | index for index, code in enumerate(codes)]
    # Line 0 is the highest pin of the mask.
    value = (f"{qemu_halfword_wire_property([OUTPUT], [0x103E], row_wire_order=[5, 0, 1, 2, 3, 4])},"
             f"{qemu_matrix_contact_property(SENSE)},"
             # Fold open, ear-mic button released, no ear-mic plug.
             f"board-status-input={LINES:x}:a:a,board-status-input-peer={PORT + 1:x}:8:8")
    return value, {
        "grammar": GRAMMAR, "rows": 6, "columns": 4, "single_key_column_sense": senses, "no_key": 15,
        "sense_address": SENSE, "register_width": 2, "row_wire_order": [5, 0, 1, 2, 3, 4], "event_codes": events,
        "fold_mask": 8, "board_pins": (LINES, 0x0A, 0x0A),
        "handset_key_events": _OUTPUT_KEYS if all(codes.count(code) == 1 for code in _OUTPUT_KEYS.values()) else {},
        "sideband_input": {"register": SENSE, "register_width": 1, "mask": 0x10, "polarity": "active-low", "event": 0x51},
        "dependencies": ((scan.start(), len(scan[0])), (row_of - 0x18, 0x28), (source, 0x38),
                         *((pin.start(), len(pin[0])) for pin in (plug, button, fold)))}


def _mixed_row_property(image: bytes) -> tuple[str | None, dict | None]:
    """Machine options and host profile of the scan whose first line is on port[0] and the rest on port[0x20]."""
    found = [[match for match in pattern.finditer(image) if not match.start() & 1]
             for pattern in (_MIXED_SCAN, *_MIXED_PINS)]
    if any(len(matches) != 1 for matches in found):
        return None, None
    scan, plug, fold = (matches[0] for matches in found)
    literal = facts_for(image).thumb_literal_value
    descriptor, row_of = literal(scan.start(), 5), literal(scan.start(2), 1)
    if (descriptor is None or descriptor & 3 or row_of is None or not 0x18 <= row_of <= len(image) - 16
            or any(literal(pin.start(), 1) != descriptor for pin in (plug, fold))):
        return None, None
    provenance = _descriptor_mmio_provenance(image, descriptor)
    source = provenance["source"] if provenance is not None else None
    senses = [15 ^ 1 << bit for bit in range(4)]
    codes = image[row_of - 0x18:row_of]
    if (source is None or any(struct.unpack_from("<I", image, source + offset)[0] != address for offset, address in
                              ((0x00, OUTPUT), (0x04, OUTPUT), (0x14, PORT), (0x20, LINES), (0x34, SENSE)))
            or [image[row_of + sense] for sense in senses] != [0, 1, 2, 3]
            or any(codes.count(code) != 1 for code in b"0123456789*#")):
        return None, None
    # Line 0 is the last wire of the pair.
    order = [5, 0, 1, 2, 3, 4]
    value = (f"{qemu_halfword_wire_property([LINES, OUTPUT], [0x1F, 1], row_wire_order=order)},"
             f"{qemu_matrix_contact_property(SENSE)},"
             # Fold open, ear-mic button released, no ear-mic plug.
             f"board-status-input={PORT + 1:x}:41:41,board-status-input-peer={OUTPUT:x}:10:10")
    return value, {
        "grammar": GRAMMAR, "rows": 6, "columns": 4, "single_key_column_sense": senses, "no_key": 15,
        "sense_address": SENSE, "register_width": 2, "row_wire_order": order,
        "event_codes": [code if codes.count(code) == 1 else 0x80 | index for index, code in enumerate(codes)],
        "fold_mask": 1, "board_pins": (PORT + 1, 0x41, 0x41),
        "handset_key_events": _MIXED_KEYS if all(codes.count(code) == 1 for code in _MIXED_KEYS.values()) else {},
        "sideband_input": {"register": SENSE, "register_width": 1, "mask": 0x10, "polarity": "active-low", "event": 0x51},
        "dependencies": ((scan.start(), len(scan[0])), (row_of - 0x18, 0x28), (source, 0x38),
                         *((pin.start(), len(pin[0])) for pin in (plug, fold)))}


def polled_row_property(image: bytes, config) -> tuple[str | None, dict | None]:
    """Machine options and host profile of the keypad, or (None, None)."""
    if getattr(config, "load_address", None) != 0 or getattr(config, "board_status_input", None) is not None:
        return None, None
    keypad = find_polled_keypad(image)
    if keypad is None:
        if not isinstance(image, bytes):
            return None, None
        value, profile = _output_row_property(image)
        return (value, profile) if value is not None else _mixed_row_property(image)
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
