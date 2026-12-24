"""Byte RGB332 window panel with a paged monochrome panel on the outside of the fold."""
from __future__ import annotations

import re

from msm5xxx_emulator.detection.arm import _thumb_function_start
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for

# byte(page, column): column += origin; return unless page < pages and column < columns
_OUTSIDE_BYTE = re.compile(
    rb'(.)\x31\x08\x06\x00\x0e\x05\x11(.)\x2c.\xda(.)\x2f.\xda.{42}'
    # port[0] = B0 | page, 10 | column >> 4, column & 15; port[2] = byte
    rb'\x21\x07\x09\x0f\xb0\x22\x11\x43\x01\x22\x52\x06\x11\x70\x29\x07\x09\x0f\x10\x23\x19\x43\x11\x70'
    rb'(?:.\x07\x09\x0f)\x11\x70\x96\x70', re.S)
# movs rN, #0xBD; strb rN, [port]
_WINDOW_COMMAND = re.compile(rb'\xbd[\x20-\x27].\x70', re.S)


def _main_window(image):
    """Return the one window that every panel initializer programs, and the evidence spans."""
    facts, windows, spans = facts_for(image), set(), set()
    for match in _WINDOW_COMMAND.finditer(image):
        if match.start() & 1:
            continue
        entry = _thumb_function_start(image, match.start())
        if entry is None:
            continue
        setup = facts.function(CodeAddress(entry, 'thumb'), budget=1024)
        if not setup.complete or setup.truncated or setup.unresolved:
            continue
        sent = [use.value for use in setup.accesses
                if use.operation == 'write' and use.address == 0x02800000 and use.width == 1]
        for at in range(len(sent) - 11):
            command = sent[at:at + 12]
            # X range, Y range, then the X and Y address at the start of both ranges
            if command[::2] == [0xbd, 0xbf, 0xbc, 0xbe, 0xb7, 0xb6]:
                x0, x1, y0, y1, x, y = command[1::2]
                if (x, y) != (x0, y0) or None in (x0, x1, y0, y1) or not (x0 < x1 and y0 < y1):
                    return None
                windows.add((x1 - x0 + 1, y1 - y0 + 1, x0, y0))
                spans.add((entry, max(pc.address for pc in setup.instructions) + 2 - entry))
    return (windows.pop(), tuple(sorted(spans))) if len(windows) == 1 else None


def find_page_clock_panel(image: bytes):
    writers = [match for match in _OUTSIDE_BYTE.finditer(image) if not match.start() & 1]
    if len(writers) != 1:
        return None
    main = _main_window(image)
    origin, pages, columns = (field[0] for field in writers[0].groups())
    if main is None or not (0 < pages <= 8 and 1 < columns <= 132 - origin):
        return None
    (width, height, x0, y0), spans = main
    return {'width': width, 'height': height, 'origin': (x0, y0), 'outside': (columns, pages, origin),
            'spans': (*spans, (writers[0].start(), len(writers[0][0])))}
