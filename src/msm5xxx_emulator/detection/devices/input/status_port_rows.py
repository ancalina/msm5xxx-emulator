"""Five-column scanners with GPIO status contacts."""
from __future__ import annotations
from msm5xxx_emulator.core.board_inputs import BoardStatusInput, board_properties

import re
import struct

from ...facts import facts_for
from .descriptor import _descriptor_mmio_provenance
from .transport_projection.contacts import qemu_halfword_wire_property
from ...startup_word_copy import thumb_word_copy_rows

# ldr r4, =descriptor; test port[0x14] bit 7 for the end key (0x51); presence read of port[0x34]
_PRESCAN = re.compile(rb'(.)\x4c\x00\x27\x60\x69\x00\x88\x00\x0a\x01\xd2\x51\x27.\xe0.{4}\x61\x6b\x20\x1c\x09\x88', re.S)
# drive bit row+2 of port[0] low among 0xfc, then read port[0x34]
_ROWS = re.compile(rb'.\x4a\xfc\x23\x91\x89\x99\x43\x01\x23\xab\x40\x1b\x06\x1b\x0e\xfc\x25\xdb\x43\x2b\x40\x19\x43'
                   rb'\x91\x81\x91\x89\x12\x68\x11\x80\x00\x28\x01\xd1.{4}.\x4a\x50\x6b\x00\x88', re.S)
# event = table[column * 6 + row]
_TABLE = re.compile(rb'(.)\x4a\x09\x0e\x51\x5c\x06\x23\x1e\x3a\x59\x43\x89\x18\x0f\x5d', re.S)
# The same lookup with the table address loaded a second time.
_RELOADED_TABLE = re.compile(rb'(.)\x4b\x09\x0e\x59\x5c\x06\x23\x59\x43(.)\x4b\x1e\x3b\xc9\x18\x0f\x5d', re.S)
# port[0x14] bit 1 set posts 0x8f, clear 0x90 (folder open, closed)
_NEAR_FOLD = (re.compile(rb'(.)\x4e\x01\x21\x70\x69\x00\x88\x80\x08\x00\xd2\x00\x21', re.S), b'\x8f\x20\x00\x2c\x00\xd1\x90\x20')
_NEAR_KEYS = {0: 0x09, 1: 0x54, 4: 0x83, 5: 0x0a, 6: 0x84, 9: 0x55}
# port[0x14] bit 4 set posts 0x91, clear 0x92 (folder open, closed)
_FOLD = (re.compile(rb'.\x49\x01\x20\x49\x69\x09\x88\x49\x09\x00\xd2', re.S), b'\x91\x20\x00\x2f\x00\xd1\x92\x20')
# port[4] bit 9 clear posts 0x7e, set 0x7f (headset in, out)
_HEADSET = (re.compile(rb'.\x49\x01\x26\x48\x68\x00\x88\x80\x0a\x00\xd3\x00\x26', re.S), b'\x7e\x20\x00\x2f\x00\xd1\x7f\x20')

# Event-to-keycode converter: capture the compared event bytes, rather than
# copying the scanner's initialized key table into the detector.
_KEY_DISPATCH = re.compile(
    rb'\x01\x1c(?P<ok>.)\x29.\x48.\xd1.\xe0.\xdc\x37\x29.\xd0.\xdc\x31\x29'
    rb'.{4}\x23\x29.\xd1.\xe0.\xdc(?P<menu>.)\x29.\xd1.\xe0.\x29.\xd0.\xe0'
    rb'.{42}(?P<up>.)\x29.\xd0.\xdc\x50\x29.\xd1.\xe0.\xdc\x38\x29.\xd0\x39\x29.\xd0.\xe0'
    rb'.{20}(?P<left>.)\x29.\xd0.\xdc(?P<down>.)\x29.\xd0(?P<right>.)\x29.\xd0.\xe0', re.S)


def _branch_target(image: bytes, at: int) -> int | None:
    if not 0 <= at <= len(image) - 2:
        return None
    op = int.from_bytes(image[at:at + 2], 'little')
    if op & 0xf000 == 0xd000 and (op >> 8 & 15) < 14:
        delta, sign = (op & 0xff) << 1, 0x100
    elif op & 0xf800 == 0xe000:
        delta, sign = (op & 0x7ff) << 1, 0x800
    else:
        return None
    return at + 4 + (delta - 2 * sign if delta & sign else delta)


def _dispatcher(image: bytes):
    match = _only(_KEY_DISPATCH, image)
    if match is None:
        return None
    at = match.start()
    # Opposite directions share a conversion block, retaining the event byte.
    targets = ((6, 0x0a), (8, 0xd0), (0x0a, 0xa4), (0x0e, 0x6e),
               (0x10, 0x56), (0x1a, 0x1e), (0x1c, 0xe2), (0x1e, 0x2e),
               (0x22, 0x26), (0x24, 0xee), (0x28, 0x2c), (0x2a, 0xd4),
               (0x58, 0xd6), (0x5a, 0x82), (0x5e, 0x62), (0x60, 0xfa),
               (0x62, 0x74), (0x66, 0x6e), (0x6a, 0x6e), (0x6c, 0xd4),
               (0x84, 0x92), (0x86, 0x98), (0x8a, 0xd6), (0x8e, 0x92),
               (0x90, 0xd4))
    if any(_branch_target(image, at + source) != at + target
           or at + target >= len(image) for source, target in targets):
        return None
    for off in (0xd0, 0xee):
        body = image[at + off:at + off + 6]
        if (len(body) != 6 or body[1] != 0x48 or body[3] != 0x30
                or body[4:] != b'\x70\x47'):
            return None
    for off in (0x92, 0xd6):
        body = image[at + off:at + off + 6]
        if (len(body) != 6 or body[1] != 0x48 or body[3] != 0x38
                or _branch_target(image, at + off + 4) != at + 0x116):
            return None
    if image[at + 0x116:at + 0x11e] != bytes.fromhex('08180004000c7047'):
        return None
    bases = [_literal(image, at + off) for off in (0x92, 0xd0, 0xd6, 0xee)]
    if bases[0] is None or any(base != bases[0] for base in bases):
        return None
    return match


def _literal(image: bytes, at: int) -> int | None:
    if not 0 <= at < len(image):
        return None
    pool = ((at + 4) & ~3) + 4 * image[at]
    if pool > len(image) - 4:
        return None
    return struct.unpack_from('<I', image, pool)[0]


def _only(pattern: re.Pattern, image: bytes) -> re.Match | None:
    matches = [match for match in pattern.finditer(image) if not match.start() & 1]
    return matches[0] if len(matches) == 1 else None


def status_port_row_property(image: bytes):
    """Machine properties and host profile, or (None, None)."""
    for finder in (_byte_status_rows, _six_line_rows):
        value, profile = finder(image)
        if value is not None:
            return value, profile
    prescan, rows, table = (_only(pattern, image) for pattern in (_PRESCAN, _ROWS, _TABLE))
    near = None if table is not None else _only(_RELOADED_TABLE, image)
    table = table or near
    if None in (prescan, rows, table) or any(
            _only(code, image) is None or events not in image
            for code, events in ((_NEAR_FOLD,) if near else (_FOLD, _HEADSET))):
        return None, None
    descriptor = _literal(image, prescan.start())
    table_end = _literal(image, table.start())
    if near and (_literal(image, near.start(2)) != table_end
                 or _literal(image, _only(_NEAR_FOLD[0], image).start()) != descriptor):
        return None, None
    if descriptor is None or table_end is None:
        return None, None
    keys_at = table_end - 0x1e
    keys = image[keys_at:keys_at + 30] if 0 <= keys_at <= len(image) - 30 else b''
    # The startup scatter record links this RAM descriptor to its ROM initializer.
    provenance = _descriptor_mmio_provenance(image, descriptor)
    if (len(keys) != 30 or descriptor & 3
            or _literal(image, rows.start()) != descriptor
            or provenance is None):
        return None, None
    if provenance['kind'] == 'validated-scatter':
        scatter = provenance['scatter']
        if not 0 <= scatter <= len(image) - 12:
            return None, None
        copies = [(target, size) for row, _, target, size in thumb_word_copy_rows(image)
                  if row == scatter and target <= descriptor
                  and descriptor - target <= size - 0x38]
        if len(copies) != 1:
            return None, None
    dispatch = _dispatcher(image)
    events = {} if dispatch is None else {
        bit: dispatch.group(name)[0] for bit, name in
        ((0, 'menu'), (1, 'up'), (4, 'left'), (5, 'ok'), (6, 'right'), (9, 'down'))
    }
    if dispatch is not None:
        at = dispatch.start()
        base = _literal(image, at + 0xd0)
        normalized = [(base - image[at + 0xd8] + events[bit]) & 0xffff
                      for bit in (1, 9)]
        normalized += [(base - image[at + 0x94] + events[bit]) & 0xffff
                       for bit in (6, 4)]
        normalized.append((base + image[at + 0xd2]) & 0xffff)
        menu = (base + image[at + 0xf0]) & 0xffff
        if normalized != list(range(normalized[0], normalized[0] + 5)) or menu in normalized:
            events = {}
    if (events and not (0 < events[0] < 0x23 and 0x50 < events[1] < events[9]
                        < events[6] < events[4] < events[5]
                        and events[9] == events[1] + 1 and events[4] == events[6] + 1)
            or any(event in (0, 0xff, 31) or keys.count(event) != 1
                   for event in events.values())
            or len(set(events.values())) != len(events)):
        events = {}
    presence, sense = prescan.end() - 2, rows.end() - 2
    profile = {'grammar': 'halfword-five-column-rows-v1', 'rows': 6, 'columns': 5,
               'senses': (30, 29, 27, 23, 15), 'no_key': 31, 'row_wire_order': list(range(6)),
               'event_codes': list(keys), 'end_status_levels': (0x10, 0x90),
               'handset_key_events': events}
    # end key released and folder open; no headset
    pins = [BoardStatusInput(0x03000724, 0x90, 0x90, "end/fold", "five column prescan"),
            BoardStatusInput(0x03000721, 2, 2, "headset", "five column prescan", 0)]
    if near:
        # shortcut: menu labels require the full unique numbering, replace
        # with dispatcher evidence when its navigation cases are understood.
        expected = set(b"0123456789*#PR") | set(_NEAR_KEYS.values()) | {0x85, 0x88, 0x89, 0x8a, 0xa1, 0xa3}
        named = set(keys) == expected | {0} and keys.count(0) == len(keys) - len(expected)
        profile.update(handset_key_events=_NEAR_KEYS if named else {}, end_status_levels=(0x02, 0x82), fold_mask=0x02, board_pins=(0x03000724, 0x82, 0x82),
                       register=0x03000720, register_width=2)
        pins = [BoardStatusInput(0x03000724, 0x82, 0x82, "end/fold", "five column prescan")]
    value = (qemu_halfword_wire_property(
                 [0x03000720], [0xfc], five_columns=True,
                 row_wire_order=profile['row_wire_order'], senses=profile['senses']) + ','
             + ','.join(board_properties(pins)))
    return value, profile


# release the drive lines, pull line r4 low, read the five sense pins,
# then event = table[decode[sense] * 5 + r4]
_BYTE_LOOP = re.compile(
    rb'\x29\x78\x49\x09\x49\x01\x01\x22\xa2\x40\x12\x06\x12\x0e\xd2\x43\x32\x40\x11\x43\x29\x70\x29\x78'
    rb'(?P<drive>.\x4a)\x11\x70\x00\x28\x01\xd1.{4}(?P<sense>.\x48)\x30\x30\x00\x79.\x49\xc0\x06\xc9\x7d\xc0\x0e'
    rb'\x00\x29\x01\xd1\x18\x21\x08\x43\x1f\x28.\xd0(?P<decode>.\x49)\x08\x5c\x83\x00\x18\x18\x19\x39\x40\x18\x07\x5d'
    rb'.{2}(?:.{4})?\x01\x34\x24\x06\x24\x0e\x05\x2c', re.S)
# port[0] bit 5 low reports the end key (0x6f) ahead of the scan
_BYTE_END = re.compile(rb'\x20\x78\x26\x1c\x80\x09\x01\xd2\x6f\x27', re.S)
# state[0x17] = port[4] bit 5; a new high level posts the opened event
_BYTE_FOLD = re.compile(rb'(?P<port>.\x49)\x01\x20\x09\x79\x89\x09\x00\xd2\x00\x20.{14}[\xc0-\xff]\x75.{26}\x84\x20', re.S)
_BYTE_SENSES = (30, 29, 27, 23, 15)
# Host keys and their handset events: menu, up, clear, send, left, right, volume, down, phone book.
_BYTE_KEYS = {0: 0x5b, 1: 0x54, 2: 0x52, 3: 0x50, 4: 0x0c, 6: 0x0b, 8: 0x88, 9: 0x55, 10: 0x87, 24: 0x57}


def _byte_status_rows(image: bytes):
    """Machine properties and host profile, or (None, None)."""
    loop = _only(_BYTE_LOOP, image)
    fold = _only(_BYTE_FOLD, image) if loop is not None else None
    if fold is None:
        return None, None
    end = _BYTE_END.search(image, max(0, loop.start() - 0x80), loop.start())
    literal = facts_for(image).thumb_literal_value
    decode = literal(loop.start('decode'), 1)
    if (end is None or end.start() & 1
            or literal(loop.start('drive'), 2) != 0x03000660
            or literal(loop.start('sense'), 0) != 0x03000660
            or literal(fold.start('port'), 1) != 0x03000660
            or decode is None or not 0x19 <= decode <= len(image) - 0x20):
        return None, None
    columns = [image[decode + sense] for sense in _BYTE_SENSES]
    if sorted(columns) != list(range(5)):
        return None, None
    keys = image[decode - 0x19:decode]
    events = [keys[column * 5 + row] for column in columns for row in range(5)]
    # Name the function keys only when the table holds the whole set once.
    named = _BYTE_KEYS if all(events.count(event) == 1 for event in _BYTE_KEYS.values()) else {}
    profile = {'grammar': 'halfword-five-column-rows-v1', 'sense_address': 0x03000694, 'rows': 5, 'columns': 5,
               'senses': _BYTE_SENSES, 'no_key': 31, 'row_wire_order': list(range(5)),
               'event_codes': events, 'handset_key_events': dict(named),
               'end_status_levels': (0, 0x20)}
    # End key released, fold open.
    pins = [BoardStatusInput(0x03000660, 0x20, 0x20, "end", "byte sense loop", 0),
            BoardStatusInput(0x03000664, 0x20, 0x20, "fold", "byte sense loop", 1)]
    return 'matrix-gpio-five-senses=3000694:3000660:1f,' + ','.join(board_properties(pins)), profile


# The same scan with a sixth line on port[4] bit 3: lines 0 to 4 are pulled low on port[0] with the
# sixth high, then the sixth low with the others high; event = table[decode[sense] * 6 + line].
_SIX_LINE_LOOP = re.compile(
    rb'\x05\x2c.\xda.{4}.\x4b\x19\x78\x49\x09\x49\x01\x01\x22\xa2\x40\x12\x06\x12\x0e\x1f\x25\xd2\x43\x2a\x40\x11\x43\x19\x70\x19\x78'
    rb'(?P<drive>.\x4d)\x29\x70\x00\x28\x01\xd1.{8}(?P<raise>.\x4a)\x08\x23\x11\x78\x19\x43\x11\x70\x11\x78\x29\x71.{6}'
    rb'.{4}.\x4b\x1f\x25\x19\x78\x29\x43\x19\x70\x19\x78(?P<release>.\x4d)\x29\x70\x00\x28\x01\xd1.{8}'
    rb'(?P<lower>.\x4a)\x08\x23\x11\x78\x99\x43\x11\x70\x11\x78\x29\x71.{8}'
    rb'(?P<sense>.\x49)\x30\x31\x08\x79\x31\x7a\xc0\x06\xc0\x0e\x00\x29\x01\xd1\x18\x21\x08\x43\x1f\x28.\xd0'
    rb'(?P<decode>.\x49)\x06\x23\x08\x5c\x1e\x39\x58\x43\x40\x18\x07\x5d.{22}\x01\x34\x24\x06\x24\x0e\x06\x2c', re.S)
# port[0] bit 5 low reports the end key (0x6f) ahead of the scan while the folder is open
_SIX_LINE_END = re.compile(rb'(?P<port>.\x4c)\x20\x78\x80\x09\x06\xd2.\x48\x00\x7a\x00\x28\x00\xd1.\xe0\x6f\x27', re.S)
# port[0xc] bit 3: a new high level posts the opened event (0x83), a low one the closed event (0x84)
_SIX_LINE_FOLD = re.compile(rb'(?P<port>.\x49)\x01\x20\x09\x7b\x09\x09\x00\xd2\x00\x20.{60}\x83\x20.{26}\x84\x20', re.S)
_SIX_LINE_KEYS = {0: 0x5b, 1: 0x54, 2: 0x52, 3: 0x50, 5: 0x53, 9: 0x55}


def _six_line_rows(image: bytes):
    """Machine properties and host profile, or (None, None)."""
    loop = _only(_SIX_LINE_LOOP, image)
    fold = _only(_SIX_LINE_FOLD, image) if loop is not None else None
    end = _only(_SIX_LINE_END, image) if fold is not None else None
    if end is None or not 0 < loop.start() - end.end() < 0x100:
        return None, None
    literal = facts_for(image).thumb_literal_value
    decode = literal(loop.start('decode'), 1)
    shadow = literal(loop.start('raise'), 2)
    if (shadow is None or literal(loop.start('lower'), 2) != shadow
            or any(literal(at, register) != 0x03000660 for at, register in (
                (loop.start('drive'), 5), (loop.start('release'), 5), (loop.start('sense'), 1),
                (end.start('port'), 4), (fold.start('port'), 1)))
            or decode is None or not 0x1e <= decode <= len(image) - 0x20):
        return None, None
    columns = [image[decode + sense] for sense in _BYTE_SENSES]
    if sorted(columns) != list(range(5)):
        return None, None
    keys = image[decode - 0x1e:decode]
    events = [keys[column * 6 + line] for column in columns for line in range(6)]
    # Name the function keys only when the table holds the whole set once.
    named = _SIX_LINE_KEYS if all(events.count(event) == 1 for event in _SIX_LINE_KEYS.values()) else {}
    profile = {'grammar': 'halfword-five-column-rows-v1', 'sense_address': 0x03000694, 'rows': 6, 'columns': 5,
               'senses': _BYTE_SENSES, 'no_key': 31, 'row_wire_order': list(range(6)),
               'event_codes': events, 'handset_key_events': dict(named),
               'end_status_levels': (0, 0x20), 'board_pins': (0x03000660, 0x20, 0x20),
               'fold_peer': {'address': 0x0300066c, 'mask': 8, 'default': 8}}
    # End key released, fold open.
    pins = [BoardStatusInput(0x03000660, 0x20, 0x20, "end", "six line sense loop", 0),
            BoardStatusInput(0x0300066c, 8, 8, "fold", "six line sense loop", 1)]
    return 'matrix-gpio-five-senses=3000694:3000660:1f:3000664:8,' + ','.join(board_properties(pins)), profile
