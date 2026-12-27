"""Outside page panel whose driver sends every byte in the upper half of a halfword."""
from __future__ import annotations

import re

from msm5xxx_emulator.detection.facts import facts_for

_BL = rb'[\x00-\xff][\xf0-\xf7][\x00-\xff][\xf8-\xff]'
# start(): ports[0] = command port, ports[1] = command port + 2, clear the register copies, reset(), clear()
_START = re.compile(rb'(.)\x48(.)\x49\x00\xb5\x08\x60\x02\x30\x48\x60\x06\x20.\x4a\x00\x21\x11\x54\x01\x30\x18\x28\xfb\xd3'
                    + _BL + rb'(' + _BL + rb')', re.S)
# clear(): for every page and column select(0, page), data(column, page, 0)
_CLEAR = re.compile(rb'\xb0\xb5\x00\x24\x21\x06\x09\x0e\x0d\x1c\x00\x20(' + _BL + rb')\x00\x27\x00\x22\x29\x1c\x38\x06\x00\x0e('
                    + _BL + rb')\x01\x37(.)\x2f\xf6\xd3\x01\x34(.)\x2c\xec\xd3', re.S)
# select(column, page): page register = B0 | last page - page
_SELECT = re.compile(rb'\x90\xb5\x07\x1c(.)\x20\x44\x1a\xf0\x20\x38\x40\x00\x09\x10\x21\x08\x43\x02\x1c\x1f\x21\x03\x20('
                     + _BL + rb')\x3a\x07\x12\x0f\x0f\x21\x04\x20' + _BL + rb'\x20\x07\x00\x0f\xb0\x21\x08\x43\x02\x1c\xbf\x21\x02\x20', re.S)
# data(column, page, value): shadow[page * columns + column] = value; *ports[1] = value << 8
_DATA = re.compile(rb'(.)\x23\x59\x43(.)\x4b\xc9\x18\x0a\x54\x10\x02\xff\x23\x1b\x02(.)\x49\x18\x40\x08\x39\x49\x68\x08\x80\x70\x47', re.S)
# command(register, mask, value): *ports[0] = merged value << 8
_COMMAND = re.compile(rb'\x09\x02(.)\x4a\xff\x23\x1b\x02\x12\x68\x19\x40\x11\x80', re.S)


def find_high_lane_page(image: bytes) -> tuple[int, int, int] | None:
    """Return (command port, columns, pages), or None unless one complete driver is proven."""
    if not isinstance(image, bytes):
        return None
    facts, found = facts_for(image), []
    for start in _START.finditer(image):
        if start.start() & 1:
            continue
        port = facts.thumb_literal_value(start.start(1), 0)
        ports = facts.thumb_literal_value(start.start(2), 1)
        entry = facts.thumb_call_target(start.start(3))
        clear = _CLEAR.match(image, entry) if entry is not None else None
        if clear is None or port is None or ports is None:
            continue
        select = _SELECT.match(image, facts.thumb_call_target(clear.start(1)) or 0)
        data = _DATA.match(image, facts.thumb_call_target(clear.start(2)) or 0)
        command = facts.thumb_call_target(select.start(2)) if select else None
        merged = _COMMAND.search(image, command, command + 0x40) if command is not None else None
        columns, pages = clear[3][0], clear[4][0]
        if (data is not None and merged is not None and data[1][0] == columns and select[1][0] == pages - 1
                and facts.thumb_literal_value(data.start(3), 1) == ports + 8
                and facts.thumb_literal_value(merged.start(1), 2) == ports
                and 0x02000000 < port < 0x03000000 and not port & 3
                and 16 <= columns <= 132 and 0 < pages <= 8):
            found.append((port, columns, pages))
    return found[0] if len(found) == 1 else None
