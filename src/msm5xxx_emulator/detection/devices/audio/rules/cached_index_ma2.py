"""MA2 register port whose driver skips an index write that would not change it."""
from __future__ import annotations

import re

from msm5xxx_emulator.detection.facts import facts_for

SOURCE_CLASS = "cached-index-port-command-v1"
_CALL = rb'.[\xf0-\xf7].[\xf8-\xff]'
# writer(index, value): r5 = state, r6 = port; if state[n] != index { [port] = index; state[n] = index }; [port + 2] = value
_WRITER = re.compile(rb'\xf0\xb5.\x4d\x07\x1c(.[\x78-\x7f])\x0c\x1c(.)\x26(.[\x00-\x07])\xb8\x42\x09\xd1' + _CALL + rb'\xb4\x70\x00\x28\x01\xd1' + _CALL
                     + rb'\xf0\xbc\x08\xbc\x18\x47' + _CALL + rb'\x37\x70\xb4\x70\x00\x28\x01\xd1' + _CALL + rb'(.[\x70-\x77])\xf2\xe7', re.S)
# reader(index): the same with r4 = port; returns [port + 2]
_READER = re.compile(rb'\xb0\xb5.\x4d\x07\x1c(.[\x78-\x7f])(.)\x24(.[\x00-\x07])\xb8\x42\x07\xd1' + _CALL + rb'\xa4\x78\x00\x28\x0b\xd1' + _CALL + rb'\x08\xe0'
                     + _CALL + rb'\x27\x70\xa4\x78\x00\x28\x01\xd1' + _CALL + rb'(.[\x70-\x77])\x20\x1c\xb0\xbc\x08\xbc\x18\x47', re.S)
# page(value): value &= 1; write(15, value)
_PAGE = re.compile(rb'\x80\xb5\xc7\x07\xff\x0f\x39\x1c\x0f\x20' + _CALL, re.S)
# page(0); (read(first) << 8) | read(first + 1)
_STATUS = re.compile(rb'\x80\xb5\x00\x20' + _CALL + rb'(.)\x20' + _CALL + rb'\x07\x1c(.)\x20' + _CALL + rb'\x39\x02\x08\x43', re.S)


def _base(match):
    shift = int.from_bytes(match[3], 'little')
    # lsls port, port, #n
    return match[2][0] << (shift >> 6) if shift & 7 == shift >> 3 & 7 else None


def _cached_index(match):
    """Return n when the driver compares and updates the same state[n]."""
    load, store = (int.from_bytes(match[at], 'little') for at in (1, 4))
    # ldrb r0, [r5, #n] and strb r7, [r5, #n]
    return load >> 6 & 31 if load & 63 == 0x28 and store & 63 == 0x2f and load >> 6 & 31 == store >> 6 & 31 else None


def find_cached_index_ma2(image):
    writers, readers = ([m for m in pattern.finditer(image) if not m.start() & 1] for pattern in (_WRITER, _READER))
    if len(writers) != 1 or len(readers) != 1:
        return None
    writer, reader = writers[0].start(), readers[0].start()
    base, facts = _base(writers[0]), facts_for(image)
    state, cached = facts.thumb_literal_value(writer + 2, 5), _cached_index(writers[0])
    if (not base or _base(readers[0]) != base or state is None or facts.thumb_literal_value(reader + 2, 5) != state
            or cached is None or _cached_index(readers[0]) != cached
            or int.from_bytes(writers[0][3], 'little') & 7 != 6 or int.from_bytes(readers[0][3], 'little') & 7 != 4):
        return None
    lock, unlock = facts.thumb_call_target(writer + 0x12), facts.thumb_call_target(writer + 0x1c)
    if (lock is None or unlock is None
            or any(facts.thumb_call_target(at) != lock for at in (writer + 0x26, reader + 0x10, reader + 0x20))
            or any(facts.thumb_call_target(at) != unlock for at in (writer + 0x32, reader + 0x1a, reader + 0x2c))):
        return None

    def wraps(entry, target):
        return entry is not None and any(facts.thumb_call_target(at) == target for at in range(entry, entry + 0x18, 2))

    # The page bit in register 15 and both status pairs identify the chip.
    pages = {m.start() for m in _PAGE.finditer(image)
             if not m.start() & 1 and wraps(facts.thumb_call_target(m.start() + 10), writer)}
    status = {m[1][0]: m.start() for m in _STATUS.finditer(image)
              if not m.start() & 1 and m[2][0] == m[1][0] + 1 and facts.thumb_call_target(m.start() + 4) in pages
              and all(wraps(facts.thumb_call_target(m.start() + at), reader) for at in (10, 18))}
    if len(pages) != 1 or set(status) != {8, 11}:
        return None
    nor = {(writer, 0x3c), (reader, 0x3c), (pages.pop(), 14), *((at, 0x1a) for at in status.values()),
           *((((at + 6) & ~3) + image[at + 2] * 4, 4) for at in (writer, reader))}
    return {"family": "ma2", "grammar": "ma2-command-v1", "source_class": SOURCE_CLASS, "static_status": "accepted",
            "reject_reason": None, "base": base, "data_offset": 2, "begin": writer, "end": reader + 0x3a,
            "sites": {"write_0": [writer + 0x2a, reader + 0x24], "write_2": [writer + 0x16, writer + 0x2c],
                      "read_2": [reader + 0x14, reader + 0x26]},
            "block_write_offsets": [], "nor_dependencies": sorted(nor), "ram_dependencies": [[state, cached + 1]]}
