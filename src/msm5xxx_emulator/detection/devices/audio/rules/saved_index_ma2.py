"""MA2 register port whose driver stores every index it selects for interrupt return."""
from __future__ import annotations

import re
import struct

from msm5xxx_emulator.detection.facts import facts_for

SOURCE_CLASS = "saved-index-port-command-v1"
_CALL = rb'.[\xf0-\xf7].[\xf8-\xff]'
_CALLS = re.compile(rb'(?=' + _CALL + rb')', re.S)
# write(index, value): [port] = index; state[13] = index; [port + 2] = value; delay()
_WRITER = re.compile(rb'\x00\xb5(.)\x22(.[\x00-\x07]).\x4b\x10\x70\x58\x73\x91\x70' + _CALL + rb'\x00\xbd', re.S)
# fifo(index, source, count): the same index write, then one byte per loop to [port + 2]
_BLOCK = re.compile(rb'\xb0\xb5\x14\x1c\x0f\x1c(.)\x25(.[\x00-\x07]).\x49\x28\x70\x48\x73' + _CALL
                    + rb'\x00\x20\x05\xe0\x39\x78\x01\x37\xa9\x70\x01\x30\x00\x04\x00\x0c\xa0\x42\xf7\xdb\xb0\xbd', re.S)
# read(index): the same index write; delay(); return [port + 2]
_READER = re.compile(rb'\x80\xb5(.)\x27(.[\x00-\x07]).\x49\x38\x70\x48\x73' + _CALL + rb'\xb8\x78\x80\xbd', re.S)
# page(value): value &= 1; write(15, value); keep the page
_PAGE = re.compile(rb'\x80\xb5\xc7\x07\xff\x0f\x0f\x20\x39\x1c' + _CALL + rb'.\x48\x07\x77\x80\xbd', re.S)
# page(0); return (read(first) << 8) | read(first + 1)
_STATUS = re.compile(rb'\x80\xb5\x00\x20' + _CALL + rb'(.)\x20' + _CALL + rb'\x07\x1c(.)\x20' + _CALL
                     + rb'\x39\x02\x08\x43\x00\x04\x00\x0c\x80\xbd', re.S)
# interrupt return: page(state[14]); state[13] = state[15]; [port] = state[13]
_RESTORE = re.compile(rb'\x80\xb5.\x4f\xb8\x7b' + _CALL + rb'\xf8\x7b(.)\x21(.[\x00-\x07])\x78\x73\x78\x7b\x08\x70\x80\xbd', re.S)


# interrupt: up to ten passes over the callback slots while the chip reports a cause, then the interrupt return
_DISPATCH = re.compile(rb'\xf0\xb5\x00\x24.\x4f\xfd\x1d\x19\x35\x68\x78\x00\x28\x2a\xd0' + _CALL + rb'\x00\x20' + _CALL
                       + rb'.\x4e\x00\x27\x08\xe0\xb8\x00\x30\x58\x00\x28\x01\xd0' + _CALL
                       + rb'\x78\x1c\x07\x06\x3f\x0e\x68\x78\x87\x42\xf3\xdb.{36}\x01\x20' + _CALL + _CALL + rb'\xf0\xbd', re.S)
# add(callback): the first empty of four slots, then the count in state[1]
_ADD = re.compile(rb'\xb0\xb5\x01\x1c.\x4c\x00\x23\x67\x78\xdb\x43\x04\x2f\x0f\xdc.\x4a\x00\x20\x85\x00\x55\x59\x00\x2d\x04\xd1'
                  rb'\x83\x00\xd1\x50\x79\x1c\x61\x70', re.S)
# descriptors[index * 0x1c].handler = handler
_INSTALL = re.compile(rb'\x1c\x20\x60\x43.\x49\x40\x18\x47\x61', re.S)


def _callback(image, facts, add):
    """The one routine that every call to add() passes."""
    found = set()
    for match in _CALLS.finditer(image):
        site = match.start()
        if not site & 1 and facts.thumb_call_target(site) == add:
            found.add(facts.thumb_literal_value(site - 2, 0))
    callback = found.pop() if len(found) == 1 else None
    return callback - 1 if callback is not None and callback & 1 and callback < len(image) else None


def _descriptor(image, facts, dispatch):
    """The interrupt descriptor whose handler slot takes the dispatcher: its RAM address and startup words."""
    found = set()
    for literal in range(image.find(struct.pack('<I', dispatch | 1)) & ~3, min(dispatch + 0x10000, len(image) - 4), 4):
        if literal < 0 or struct.unpack_from('<I', image, literal)[0] != dispatch | 1:
            continue
        for load in range(max(0, literal - 1024), literal, 2):
            # ldr r1, =dispatcher; movs r0, #index; bl install
            if facts.thumb_literal_value(load, 1) != dispatch | 1 or image[load + 3] != 0x20:
                continue
            install = facts.thumb_call_target(load + 4)
            body = _INSTALL.search(image, install, install + 0x40) if install is not None else None
            table = facts.thumb_literal_value(body.start() + 4, 1) if body is not None else None
            if table is not None and image[load + 2] < 0x1d:
                found.add(table + image[load + 2] * 0x1c)
    if len(found) != 1:
        return None
    address = found.pop()
    rows = {}
    for copy in facts.scatter_candidates():
        row = copy.source + address - copy.target
        if copy.target <= address and address + 0x1c <= copy.target + copy.size and 0 <= row <= len(image) - 0x1c:
            words = struct.unpack_from('<7I', image, row)
            # status and enable registers of one bank, then a single line's mask
            if words[1] == words[0] + 8 and words[0] in (0x03000620, 0x03000624) and words[2] and not words[2] & words[2] - 1:
                rows[row] = list(words)
    if len(rows) != 1:
        return None
    (row, words), = rows.items()
    return address, words, row


def _interrupt(image, facts, restore, state, read):
    """The chip's interrupt route, or None when any link is missing."""
    dispatch, add = ([m for m in pattern.finditer(image) if not m.start() & 1] for pattern in (_DISPATCH, _ADD))
    if len(dispatch) != 1 or len(add) != 1:
        return None
    dispatch, add = dispatch[0].start(), add[0].start()
    slots = facts.thumb_literal_value(add + 0x10, 2)
    # The callback count sits in the 16 bytes after the saved index and page.
    if (facts.thumb_literal_value(dispatch + 4, 7) != state - 16 or facts.thumb_literal_value(add + 4, 4) != state + 16
            or slots is None or facts.thumb_literal_value(dispatch + 0x1a, 6) != slots
            or facts.thumb_call_target(dispatch + 0x62) != restore):
        return None
    callback, descriptor = _callback(image, facts, add), _descriptor(image, facts, dispatch)
    if callback is None or descriptor is None:
        return None
    address, words, row = descriptor
    return {"status": "candidate", "profile": "unmasked-callback-slots-v1", "descriptor_address": address, "words": words,
            "file_offset": row, "dispatcher_offset": dispatch,
            "callback_linkage": {"state_address": state + 12, "table_address": slots, "callback_offset": callback, "data_read_offset": read}}


def _base(match, register):
    shift = int.from_bytes(match[2], 'little')
    # lsls port, port, #n
    return match[1][0] << (shift >> 6) if shift & 0x3f == register * 9 else None


def find_saved_index_ma2(image):
    found = [[m for m in pattern.finditer(image) if not m.start() & 1] for pattern in (_WRITER, _BLOCK, _READER, _PAGE, _RESTORE)]
    if any(len(matches) != 1 for matches in found):
        return None
    writer, block, reader, page, restore = (matches[0].start() for matches in found)
    facts, base = facts_for(image), _base(found[0][0], 2)
    state, delay = facts.thumb_literal_value(writer + 6, 3), facts.thumb_call_target(writer + 0xe)
    if (not base or state is None or delay is None
            or any(_base(found[at][0], register) != base for at, register in ((1, 5), (2, 7), (4, 1)))
            or any(facts.thumb_literal_value(at, register) != state for at, register in ((block + 10, 1), (reader + 6, 1), (restore + 2, 7)))
            or any(facts.thumb_call_target(at) != delay for at in (block + 0x10, reader + 0xc))
            or facts.thumb_call_target(page + 10) != writer or facts.thumb_call_target(restore + 6) != page):
        return None
    # The page bit in register 15 and both status pairs identify the chip.
    status = {m[1][0]: m.start() for m in _STATUS.finditer(image)
              if not m.start() & 1 and m[2][0] == m[1][0] + 1 and facts.thumb_call_target(m.start() + 4) == page
              and all(facts.thumb_call_target(m.start() + at) == reader for at in (10, 18))}
    if set(status) != {8, 11}:
        return None
    nor = {(writer, 0x14), (block, 0x2a), (reader, 0x14), (page, 0x14), (restore, 0x18), *((at, 0x20) for at in status.values()),
           *((((at + 4) & ~3) + image[at] * 4, 4) for at in (writer + 6, block + 10, reader + 6, page + 14, restore + 2))}
    irq = _interrupt(image, facts, restore, state, reader + 0x10)
    if irq is not None:
        nor |= {(irq["dispatcher_offset"], 0x68), (irq["file_offset"], 0x1c)}
    return {"family": "ma2", "grammar": "ma2-command-v1", "source_class": SOURCE_CLASS, "static_status": "accepted",
            "reject_reason": None, "base": base, "data_offset": 2, "begin": writer, "end": reader + 0x14,
            "sites": {"write_0": [writer + 8, block + 12, reader + 8, restore + 0x14],
                      "write_2": [writer + 12, block + 0x1c], "read_2": [reader + 0x10]},
            "block_write_offsets": [block + 0x1c], "nor_dependencies": sorted(nor), "ram_dependencies": [[state, 16]],
            **({"irq_controller_candidate": irq} if irq is not None else {})}
