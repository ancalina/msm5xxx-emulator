"""Five-column scanners with GPIO status contacts."""
from __future__ import annotations
from msm5xxx_emulator.core.board_inputs import BoardStatusInput, board_properties

import re
import struct

from capstone import arm as a

from ...arm import thumb_bl_target
from ...facts import facts_for
from .flip_contacts import find_descriptor_flip
from .row_execution import _Bits, _row_outputs, _word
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
    value, profile = _byte_status_rows(image)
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
_LOW5_SENSES = (30, 29, 27, 23, 15)
# Host keys and their handset events: menu, up, clear, send, left, right, volume, down, phone book.
_BYTE_KEYS = {0: 0x5b, 1: 0x54, 2: 0x52, 3: 0x50, 4: 0x0c, 6: 0x0b, 8: 0x88, 9: 0x55, 10: 0x87, 24: 0x57}


def _decoded_events(image, decode):
    if decode is None or not 25 <= decode <= len(image) - 32:
        return None
    columns = [image[decode + sense] for sense in _LOW5_SENSES]
    if sorted(columns) != list(range(5)):
        return None
    keys = image[decode - 0x19:decode]
    return [keys[column * 5 + row] for column in columns for row in range(5)]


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
            or literal(fold.start('port'), 1) != 0x03000660):
        return None, None
    events = _decoded_events(image, decode)
    if events is None:
        return None, None
    # Name the function keys only when the table holds the whole set once.
    named = _BYTE_KEYS if all(events.count(event) == 1 for event in _BYTE_KEYS.values()) else {}
    profile = {'grammar': 'halfword-five-column-rows-v1', 'sense_address': 0x03000694, 'rows': 5, 'columns': 5,
               'senses': _LOW5_SENSES, 'no_key': 31, 'row_wire_order': list(range(5)),
               'event_codes': events, 'handset_key_events': dict(named),
               'end_status_levels': (0, 0x20)}
    # End key released, fold open.
    pins = [BoardStatusInput(0x03000660, 0x20, 0x20, "end", "byte sense loop", 0),
            BoardStatusInput(0x03000664, 0x20, 0x20, "fold", "byte sense loop", 1)]
    return 'matrix-gpio-five-senses=3000694:3000660:1f,' + ','.join(board_properties(pins)), profile


# LDR r0,[r5,#0x34]; LDRH r0,[r0]; isolate the low five bits; CMP r0,#31.
_COLUMN_SAMPLE = re.compile(re.escape(struct.pack('<5H', 0x6b68, 0x8800, 0x06c0, 0x0ec0, 0x281f)))
# MOVS r7,#0; read the status halfword; LSRS #9 puts the end pin in carry.
_COLUMN_STATUS = re.compile(re.escape(struct.pack('<5H', 0x2700, 0x6968, 0x241f, 0x8800, 0x0a40)))


def _column_drive(image, entry, end, descriptor, source, drive, column=None):
    """Prove all five output levels, including the initial all-low presence test."""
    initial = {} if column is None else {
        a.ARM_REG_R4: column, a.ARM_REG_R5: descriptor, a.ARM_REG_R6: 31}
    result = _row_outputs(image, entry, end,
        {reg: _Bits.constant(value) for reg, value in initial.items()},
        descriptor, source, preserved_registers=initial)
    if result is None or set(result[0]) != {drive}:
        return False
    pins = result[0][drive]
    low = 31 if column is None else 1 << column
    return pins.zero & 31 == low and pins.one & 31 == 31 ^ low


def column_scan_property(image, config):
    """A bottom-tested drive loop with one active-low halfword sense port."""
    layout = getattr(config, 'linker', None)
    if layout is None or config.load_address or config.board_status_input is not None:
        return None, None
    image = image[:config.flash_size]
    sample = _only(_COLUMN_SAMPLE, image)
    if sample is None:
        return None, None
    at = sample.start()
    status = _COLUMN_STATUS.search(image, max(0, at - 0x80), at)
    if status is None or status.start() & 1 or status.start() < 2 or at + 0x2a >= len(image):
        return None, None
    start = status.start() - 2
    literal = facts_for(image).thumb_literal_value
    descriptor = literal(start, 5)
    if (descriptor is None or descriptor & 3
            or not config.ram_base <= descriptor <= config.ram_base + config.ram_size - 0x38
            or not layout.data_target <= descriptor <= layout.data_target + layout.data_size - 0x38):
        return None, None
    source = layout.data_source + descriptor - layout.data_target
    provenance = _descriptor_mmio_provenance(image, descriptor)
    if (provenance is None or provenance.get('scatter') != layout.table_offset
            or provenance['source'] != source or not 0 <= source <= len(image) - 0x38):
        return None, None
    ports = struct.unpack_from('<14I', image, source)
    status_port, drive, sense = ports[5], ports[8], ports[13]
    if status_port != ports[4]:
        return None, None

    # The pre-scan sets event 0x6f on carry, otherwise clears every drive
    # and checks for presence. Both the pressed and idle exits restore it.
    clear = thumb_bl_target(image, start + 0x12)
    if (clear is None or not 0 <= clear <= len(image) - 34
            or thumb_bl_target(image, at + 0x26) != clear
            or _word(image, clear) != 0xb500 or literal(clear + 6, 2) != descriptor
            or struct.unpack_from('<2H', image, clear + 30) != (0xbc08, 0x4718)
            or not _column_drive(image, clear + 2, clear + 30, descriptor, source, drive)
            or struct.unpack_from('<3H', image, start + 12) != (0xd301, 0x276f, 0xe009)
            or struct.unpack_from('<6H', image, start + 0x16) != (0x6b68, 0x8800, 0x06c4, 0x0ee4, 0x2c1f, 0xd001)
            or literal(start + 0x22, 0) is None or _word(image, start + 0x24) != 0x7907
            or thumb_bl_target(image, start + 0x26) is None):
        return None, None

    # Skip scanning on a prior event or an idle sample. Otherwise start
    # at column zero, increment only on idle, and loop while column < 5.
    loop = start + 0x36
    if (not loop < at or _word(image, start + 0x2a) != 0x2f00
            or _word(image, start + 0x2e) != 0x2c1f
            or struct.unpack_from('<2H', image, loop - 4) != (0x2400, 0x261f)
            or any(_word(image, pc) >> 8 != cond or _branch_target(image, pc) != target
                   for pc, cond, target in ((start + 0x2c, 0xd1, at + 0x2a),
                                            (start + 0x30, 0xd0, at + 0x2a),
                                            (at + 10, 0xd0, at + 0x1c),
                                            (at + 0x24, 0xdb, loop)))
            or struct.unpack_from('<4H', image, at + 0x1c) != (0x3401, 0x0624, 0x0e24, 0x2c05)
            or not all(_column_drive(image, loop, at, descriptor, source, drive, col) for col in range(5))):
        return None, None

    # LDRB decode[sense]; multiply by five; subtract 25 from the table
    # pointer; LDRB event[decoded * 5 + driven column]; branch to restore.
    if struct.unpack_from('<7H', image, at + 14) != (0x5c08, 0x0083, 0x1818, 0x3919, 0x1840, 0x5d07, 0xe004):
        return None, None
    events = _decoded_events(image, literal(at + 12, 1))
    if events is None or any(events.count(code) != 1 for code in (*b'123456789*0#', 0x50)):
        return None, None

    # Native wire rows are the output latches. Keep the existing descriptor
    # flip in slot zero and put the upper byte of the end pin on its own slot.
    flip = find_descriptor_flip(image, config)
    end = BoardStatusInput(status_port + 1, 1, 0, "end", "column scan status bit 8", 1)
    pins = [end] if flip is None else [flip, end]
    profile = dict(grammar='halfword-five-column-rows-v1', rows=5, columns=5, no_key=31,
                   senses=_LOW5_SENSES, sense_address=sense, row_wire_order=list(range(5)),
                   row_ports=[drive], row_masks=[31], descriptor=descriptor, descriptor_source=source,
                   presence_site=start + 0x18, sense_site=at + 2, event_codes=events,
                   handset_key_events={3: 0x50}, end_status_levels=(1, 0),
                   scan_pins=[(pin.address, pin.mask, pin.default) for pin in pins],
                   end_status_endpoint=len(pins) - 1)
    wires = qemu_halfword_wire_property([drive], [31], five_columns=True)
    return ','.join([wires, *board_properties([end], peer=flip is not None)]), profile
