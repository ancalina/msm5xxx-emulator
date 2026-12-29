"""Polled 4x6 halfword keypads with fold, ear-mic and side key pins."""
from __future__ import annotations

import re
import struct

from msm5xxx_emulator.core.board_inputs import BoardStatusInput, board_properties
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

# UI key numbers of the byte-coded scan, named by what the running firmware does
# with them. Menu is the left soft key; the shortcuts are web, camera and wallpaper.
_BYTE_KEYS = {0: 0xF3, 1: 0x54, 2: 0x52, 3: 0x50, 4: 0xF1, 5: 0xF6, 6: 0xF2, 9: 0x55,
              23: 0xF3, 24: 0xF4, 25: 0xF5, 26: 0x09, 27: 0x0A}
# Host key bits of the scan that drives its lines on port[0]: menu, up, clear, send,
# left, OK, right, volume down, down, volume up.
_OUTPUT_KEYS = {0: 0x5A, 1: 0x54, 2: 0x52, 3: 0x50, 4: 0x8A, 5: 0x53, 6: 0x8B, 8: 0x89, 9: 0x55, 10: 0x88}
# Host key bits of the switch scan: menu, up, clear, send, left, OK, right, volume down,
# down, volume up. The shortcuts are video service, camera and web.
_SWITCH_KEYS = {0: 0x5B, 1: 0x63, 2: 0x52, 3: 0x50, 4: 0x65, 5: 0x53, 6: 0x66, 8: 0x54, 9: 0x64, 10: 0x55,
                23: 0xAF, 24: 0x80, 25: 0x8C}

# fold level = port[0x14] bit 3 (posts 0x1F6 / 0x1F7 after a change)
_FOLD_READ = re.compile(rb"(.)\x4c\xff\x27\x61\x69\x2e\x37\x09\x88\x01\x20\x09\x09\x00\xd2\x00\x20", re.S)
# end key = port[0x34] bit 4, low; ear-mic button = port[0x14] bit 5, low;
# all lines low; any of port[0x34] bits 0-3 low means a key is down.
_PRESCAN = re.compile(rb"\x60\x6b\x00\x88\x40\x09\x01\xd2\xff\x27\x3c\x37\x60\x69\x00\x88\x80\x09\x05\xd2.\x4e\xb0\x7a\x00\x28"
                      rb"\x01\xd0.\x4f.\xe0(....)\x60\x6b\x25\x1c\x00\x88\x00\x07\x00\x0f\x0f\x28", re.S)
# Both scans drive five active-low lines through shadow[0x2c] and switch
# a sixth pin on another port. Check each update and its halfword store.
_LINE_START = re.compile(rb"\x00\x24\x1f\x26\x05\x2c.\xda", re.S)
_LINE_SELECT = bytes.fromhex("a98d490949010122a2401206120ed24332401143")
_LINE_RELEASE = bytes.fromhex("a98d3143")
_LINE_STORE = bytes.fromhex("a985a98d2a6a1180")


def _line_lookup(image, start, lookup, shared=False):
    # Set the sixth pin while scanning lines 0..4, then clear it for line 5.
    if shared:
        high, low = bytes.fromhex("a98920221143"), bytes.fromhex("a98920239943")
        store = bytes.fromhex("a981a9892a681180")
    else:
        high, low = bytes.fromhex("a98b012292031143"), bytes.fromhex("a98b01239b039943")
        store = bytes.fromhex("a983a98b2a691180")
    for line in _LINE_START.finditer(image, start, start + 0x100):
        at = line.end()
        for update in (_LINE_SELECT + _LINE_STORE, high + store, _LINE_RELEASE + _LINE_STORE, low + store):
            pos = image.find(update, at, at + 20 + len(update))
            if pos < 0 or pos & 1:
                break
            at = pos + len(update)
        else:
            result = lookup.search(image, at, at + 0x40)
            if result and not result.start() & 1:
                return result
    return None


# code = table[row_of[sense] * 6 + line], row_of being 0x30 bytes past the table.
_LOOKUP = re.compile(rb"\x68\x6b\x00\x88\x00\x07\x00\x0f\x0f\x28\x08\xd0(.)\x49\x0c\x23\x08\x56\x30\x39\x58\x43\x40\x18\x61\x00\x47\x5a"
                     rb"\x04\xe0\x01\x34\x24\x06\x24\x16\x06\x2c\xae\xdb", re.S)


# The byte-coded scan puts line 5, the side keys and the other contacts on one port.
_VOLUME_DOWN, _VOLUME_UP, _SIDE_THIRD, _SHARED_LINE, _JACK = 2, 4, 0x10, 0x20, 0x40
# end = port[0x34] bit 4, then port[4] bits 1, 2 and 4, all low when pressed.
_CONTACTS = re.compile(rb"(.)\x4d\x00\x27\x68\x6b\x00\x88\x40\x09\x01\xd2.\x27.\xe0\x68\x68\x01\x88\x89\x08\x01\xd2.\x27.\xe0"
                       rb"\x01\x88\xc9\x08\x01\xd2.\x27.\xe0\x00\x88\x40\x09\x01\xd2.\x27.\xe0....\x68\x6b\x00\x88\x00\x07\x00\x0f\x0f\x28", re.S)
# code = byte table[row_of[sense] * 6 + line], row_of being 0x18 bytes past the table.
# fold = port[4] bit 3; ear-mic plug = port[4] bit 6, low
_SHARED_FOLD_READ = re.compile(rb"(.)\x49\xb0\xb5\x49\x68\x01\x20\x09\x88\x09\x09\x00\xd2\x00\x20", re.S)
_JACK_READ = re.compile(rb"(.)\x4a\xf0\xb5\x52\x68\x01\x20\x12\x88\x01\x1c\xd2\x09\x00\xd3\x00\x21", re.S)


def _column_senses(image, row_of):
    senses = sorted((15 ^ 1 << bit for bit in range(4)), key=lambda sense: image[row_of + sense])
    return senses if [image[row_of + sense] for sense in senses] == [0, 1, 2, 3] else None


def _descriptor_source(image: bytes, descriptor: int, ports) -> int | None:
    """The startup copy supplies the GPIO pointers of the RAM descriptor."""
    sources = [source + descriptor - target for _, source, target, size in thumb_word_copy_rows(image)
               if target <= descriptor and descriptor + 0x38 <= target + size]
    if len(sources) != 1 or any(
            struct.unpack_from("<I", image, sources[0] + offset)[0] != address for offset, address in ports):
        return None
    return sources[0]
# end key = port[0x34] bit 4, low; its bits 0-3 are the rows.
# line n > 0 pulls bit n of port[0] low; line 0 is bit 12.
# code = table[row_of[sense] * 6 + line], row_of being 0x18 bytes past the table.
_OUTPUT_SCAN = re.compile(
    rb"(.)\x4d\x00\x27\x68\x6b\x00\x88\x10\x23\x18\x40\x01\x26\x00\x28.\xd1.\x27.\xe0"
    rb".{0,12}?\x68\x6b\x00\x88\x04\x07\x24\x0f\x0f\x2c", re.S)
_OUTPUT_FIRST = re.compile(rb"\xa9\x89(.)\x4b\x19\x40\x3e\x22\x11\x43", re.S)
_OUTPUT_NEXT = re.compile(rb"\xa9\x89(.)\x4b\x19\x40\x32\x1c\xa2\x40\x12\x06\x12\x0e\xdb\x43\xd2\x43\x1a\x40\x11\x43", re.S)
_OUTPUT_STORE = bytes.fromhex("a981a9892a681180")  # shadow[0xc] -> *port[0]
_BYTE_LOOKUP = re.compile(rb"\x68\x6b\x00\x88\x00\x07\x00\x0f\x0f\x28.\xd0(.)\x49\x06\x23\x08\x5c\x18\x39\x58\x43\x40\x18\x07\x5d"
                          rb".\xe0\x01\x34\x24\x06\x24\x0e\x06\x2c", re.S)
# ear-mic plug = port[0x14] bit 11 low; button = port[0x24] bit 1 low; fold open = port[0x24] bit 3
_OUTPUT_PINS = (re.compile(rb"(.)\x49\x01\x20\x49\x69\x09\x88\x09\x0b\x00\xd3\x00\x20", re.S),
                re.compile(rb"\x61\x6a\x01\x20\x09\x88\x89\x08\x00\xd3\x00\x20()", re.S),
                re.compile(rb"(.)\x49\x01\x20\x49\x6a\x09\x88\x09\x09\x00\xd2\x00\x20", re.S))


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
        if start & 1 or fold is None:
            continue
        lookup = _line_lookup(image, prescan.end(), _LOOKUP)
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
        senses = _column_senses(image, row_of)
        if senses is None:
            continue
        table = row_of - 0x30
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
        lookup = _line_lookup(image, contacts.end(), _BYTE_LOOKUP, shared=True)
        if start & 1 or lookup is None:
            continue
        readers = [pattern.search(image, lookup.end(), lookup.end() + 0x1000) for pattern in (_SHARED_FOLD_READ, _JACK_READ)]
        if any(match is None or match.start() & 1 for match in readers):
            continue
        descriptor = facts.thumb_literal_value(start, 5)
        row_of = facts.thumb_literal_value(lookup.start(1), 1)
        if (descriptor is None or descriptor & 3 or row_of is None or not 0x18 <= row_of <= len(image) - 16
                or [facts.thumb_literal_value(match.start(), register) for match, register in zip(readers, (1, 2))] != [descriptor] * 2):
            continue
        source = _descriptor_source(image, descriptor, ((0, OUTPUT), (4, OUTPUT), (8, SENSE), (0x20, LINES), (0x34, SENSE)))
        senses = _column_senses(image, row_of)
        codes = image[row_of - 0x18:row_of]
        if (source is None or senses is None
                or len(set(codes)) != 24 or not set(b"0123456789*#") <= set(codes)):
            continue
        found.append({"codes": codes, "senses": senses,
                      "dependencies": ((start, lookup.end() - start), (row_of - 0x18, 0x28), (source, 0x38),
                                       *((match.start(), match.end() - match.start()) for match in readers))})
    return found[0] if len(found) == 1 else None


# end key = port[0x34] bit 4, low for one to three scans; its bits 0-3 are the rows.
_SWITCH_END = re.compile(rb"\x40\x6b\x00\x88\x10\x22\x02\x40(.)\x48.\x49.\x4c.\xd1", re.S)
_SWITCH_END_CODE = re.compile(rb"\x53\x1e\x02\x2b.\xd8\x00\x7b\x00\x28.\xd1..\x02\x9b\x18\x7b\x00\x28\x01\xd0\x01\x20\x88\x70(.)\x27", re.S)
# switch (line): each case drives bits 8-14 of port[0x10], one of them low.
_SWITCH = re.compile(rb"\x00\x26....\x07\x2e\x00\xd3..\x01\xa3\x9b\x5d\x5b\x00\x9f\x44(.{7})\x00", re.S)
_SWITCH_CASE = re.compile(rb"....(.)\x4a\x7f\x23\x91\x8b\x1b\x02\x99\x43(.)\x23(..)\x19\x43\x91\x83\x91\x8b\x12\x69\x11\x80\x00\x28", re.S)
# code = byte table[row_of[sense] * 7 + line], row_of being 0x1c bytes past the table.
_SWITCH_LOOKUP = re.compile(rb"(.)\x4a\x50\x6b\x00\x88\x00\x07\x00\x0f\x0f\x28.\xd0(.)\x49\x08\x5c\xc3\x00\x18\x1a\x1c\x39\x40\x18\x87\x5d", re.S)
# fold open = port[4] bit 2; ear-mic plug = port[4] bit 1, low; its button = port[4] bit 0, low
_SWITCH_PINS = (re.compile(rb"(.)\x48\x00\x27\x40\x68\x00\x88\x04\x21\x01\x40", re.S),
                re.compile(rb"(.)\x48\xf8\xb5\x40\x68\x00\x25\x00\x88\x02\x23\x18\x40", re.S),
                re.compile(rb"(.)\x48\x40\x68\x00\x88\x40\x08.\xd3", re.S))


def _switch_keypad(image: bytes) -> dict | None:
    """Read the seven-line scan that selects its line through a switch."""
    literal = facts_for(image).thumb_literal_value
    found = []
    for switch in _SWITCH.finditer(image):
        start, base = switch.start(), switch.start(1) + 2
        if start & 1:
            continue
        cases = [_SWITCH_CASE.match(image, base + 2 * step) for step in switch[1]]
        lookup = _SWITCH_LOOKUP.search(image, base, base + 0x180)
        end = _SWITCH_END.search(image, max(0, start - 0x120), start)
        code = _SWITCH_END_CODE.search(image, end.end(), start) if end is not None else None
        pins = [pattern.search(image, max(0, start - 0x420), start) for pattern in _SWITCH_PINS]
        if None in (*cases, lookup, end, code, *pins) or any(match.start() & 1 for match in (lookup, end, code, *pins)):
            continue
        descriptor = literal(lookup.start(), 2)
        row_of = literal(lookup.start(2), 1)
        # LSLS r3, r3, #n: the seven constants are ~(1 << line) over bits 8-14.
        shifts = [int.from_bytes(case[3], "little") for case in cases]
        if (descriptor is None or descriptor & 3 or any(shift & 0xF83F != 0x1B for shift in shifts)
                or [case[2][0] << (shift >> 6) for case, shift in zip(cases, shifts)] != [0x7F00 & ~(0x100 << line) for line in range(7)]
                or any(literal(case.start(1), 2) != descriptor for case in cases)
                or literal(end.start() - 2, 0) != descriptor or any(literal(pin.start(), 0) != descriptor for pin in pins)
                or row_of is None or not 0x1C <= row_of <= len(image) - 16):
            continue
        provenance = _descriptor_mmio_provenance(image, descriptor)
        source = provenance["source"] if provenance is not None else None
        senses, codes = _column_senses(image, row_of), image[row_of - 0x1C:row_of]
        if (source is None or senses is None or any(codes.count(key) != 1 for key in b"0123456789*#")
                or any(struct.unpack_from("<I", image, source + offset)[0] != address for offset, address in
                       ((0x04, OUTPUT), (0x10, PORT), (0x34, SENSE)))):
            continue
        found.append({"codes": codes, "senses": senses, "end": code[1][0],
                      "dependencies": ((start, lookup.end() - start), (row_of - 0x1C, 0x2C), (source, 0x38),
                                       *((match.start(), len(match[0])) for match in (end, code, *pins)))})
    return found[0] if len(found) == 1 else None


def _output_keypad(image: bytes) -> dict | None:
    """Read the scan that drives its lines on port[0]."""
    found = [[match for match in pattern.finditer(image) if not match.start() & 1]
             for pattern in (_OUTPUT_SCAN, *_OUTPUT_PINS)]
    if any(len(matches) != 1 for matches in found):
        return None
    scan, plug, button, fold = (matches[0] for matches in found)
    literal = facts_for(image).thumb_literal_value
    descriptor = literal(scan.start(), 5)
    at = scan.end()
    for update in (_OUTPUT_FIRST, _OUTPUT_NEXT):
        mask = update.search(image, at, at + 0x60)
        if (mask is None or mask.start() & 1 or literal(mask.start(1), 3) != 0xFFFFEFC1
                or not image.startswith(_OUTPUT_STORE, mask.end())):
            return None
        at = mask.end() + len(_OUTPUT_STORE)
    lookup = _BYTE_LOOKUP.search(image, at, at + 0x40)
    if lookup is None or lookup.start() & 1:
        return None
    row_of = literal(lookup.start(1), 1)
    if (descriptor is None or descriptor & 3 or row_of is None or not 0x18 <= row_of <= len(image) - 16
            or any(literal(pin.start(), 1) != descriptor for pin in (plug, fold))):
        return None
    provenance = _descriptor_mmio_provenance(image, descriptor)
    source = provenance["source"] if provenance is not None else None
    senses = _column_senses(image, row_of)
    codes = image[row_of - 0x18:row_of]
    if (source is None or any(struct.unpack_from("<I", image, source + offset)[0] != address for offset, address in
                              ((0x00, OUTPUT), (0x14, PORT), (0x24, LINES), (0x34, SENSE)))
            or senses is None
            or any(codes.count(code) != 1 for code in b"0123456789*#")):
        return None
    return {"codes": codes, "senses": senses,
            "dependencies": ((scan.start(), lookup.end() - scan.start()), (row_of - 0x18, 0x28), (source, 0x38),
                             *((pin.start(), len(pin[0])) for pin in (plug, button, fold)))}


def polled_row_property(image: bytes, config) -> tuple[str | None, dict | None]:
    """Project the six-line scanner and the contacts sharing its GPIO ports."""
    if (not isinstance(image, bytes) or getattr(config, "load_address", None) != 0
            or getattr(config, "board_status_input", None) is not None):
        return None, None
    order, peer, side, fold = None, [], {}, _FOLD
    if (keypad := find_polled_keypad(image)) is not None:
        ports, masks = [LINES, PORT], [0x1F, 0x4000]
        board, levels = PORT, _FOLD | _EAR_PLUG | _EAR_BUTTON
        codes = keypad["codes"]
        named = {**_DIGITS, **_HANDSET}
        # A repeated code keeps its name on the first contact.
        events = [named[code] if code in named and code not in codes[:i] else 0x80 | i for i, code in enumerate(codes)]
        keys = _KEYS if all(code in codes for code in _HANDSET) else {}
    elif (keypad := find_shared_port_keypad(image)) is not None:
        ports, masks = [LINES, OUTPUT], [0x1F, _SHARED_LINE]
        board, levels = OUTPUT, _VOLUME_DOWN | _VOLUME_UP | _SIDE_THIRD | _FOLD | _JACK
        # shortcut: third pin has no known idle action, name after observing its consumer.
        side = {8: _VOLUME_DOWN, 10: _VOLUME_UP, 28: _SIDE_THIRD}
        events = list(keypad["codes"])
        keys = _BYTE_KEYS if set(_BYTE_KEYS.values()) <= set(events) else {}
    elif (keypad := _output_keypad(image)) is not None:
        ports, masks, order = [OUTPUT], [0x103E], [5, 0, 1, 2, 3, 4]
        board, levels = LINES, _FOLD | 2
        peer = [BoardStatusInput(PORT + 1, 8, 8, "status", "output-port scanner")]
        codes = keypad["codes"]
        events = [code if code and codes.count(code) == 1 else 0x80 | i for i, code in enumerate(codes)]
        keys = _OUTPUT_KEYS if all(codes.count(code) == 1 for code in _OUTPUT_KEYS.values()) else {}
    elif (keypad := _switch_keypad(image)) is not None:
        ports, masks, fold = [PORT], [0x7F00], 4
        board, levels = OUTPUT, 7
        codes = keypad["codes"]
        events = [code if code and codes.count(code) == 1 else 0x80 | i for i, code in enumerate(codes)]
        keys = _SWITCH_KEYS if all(codes.count(code) == 1 for code in _SWITCH_KEYS.values()) else {}
    else:
        return None, None
    wires = qemu_halfword_wire_property(ports, masks, row_wire_order=order)
    # Fold open, no ear-mic plug, its button released.
    pins = [BoardStatusInput(board, levels, levels, "fold", "polled halfword scanner"), *peer]
    value = ",".join((wires, qemu_matrix_contact_property(SENSE), *board_properties(pins)))
    lines = sum(mask.bit_count() for mask in masks)
    profile = {"grammar": GRAMMAR, "rows": lines, "columns": 4, "single_key_column_sense": keypad["senses"], "no_key": 15,
               "sense_address": SENSE, "register_width": 2, "row_wire_order": order or list(range(lines)),
               "event_codes": events, "fold_mask": fold, "board_pins": (board, levels, levels),
               "handset_key_events": keys,
               "sideband_input": {"register": SENSE, "register_width": 1, "mask": 0x10, "polarity": "active-low", "event": keypad.get("end", 0x51)},
               "dependencies": keypad["dependencies"]}
    if side:
        profile["status_key_masks"] = side
    return value, profile
