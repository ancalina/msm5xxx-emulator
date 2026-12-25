"""Byte-indexed RGB565 window panel with a paged monochrome panel on the outside of the fold."""
from __future__ import annotations

import re
import struct

# port = 1 << 25; reg[42] = 40, then the rectangle's x0, y0, x1, y1 into 4D-50 and the cursor in 40, 41
_WINDOW = re.compile(rb'\x42[\x20-\x27]\x01[\x20-\x27].{56}', re.S)


def _writes_window(match):
    words = struct.unpack('<30H', match[0])
    port = words[1] >> 8 & 7
    if words[2] != 0x0640 | port << 3 | port:  # lsl #25
        return False
    rectangle = words[8] >> 3 & 7
    if rectangle == port:
        return False
    for index, register in enumerate((0x42, 0x4d, 0x4e, 0x4f, 0x50, 0x40, 0x41)):
        at = 2 + index * 4
        select = words[at if index else 0]
        value = select >> 8 & 7
        if (select != 0x2000 | value << 8 | register or value == port
                or words[at + 1] != 0x7000 | port << 3 | value):
            return False
        load, store = words[at + 2:at + 4]
        pixel = store & 7
        # Read x0, y0, x1, y1, x0, y0 from the same rectangle.
        expected = (0x8800 | ((index - 1) % 4) << 6 | rectangle << 3 | pixel
                    if index else 0x2040 | pixel << 8)
        if load != expected or pixel == port or store != 0x7080 | port << 3 | pixel:
            return False
    return True


# port = 1 << 25; for (i = 0; i < 5 << 12; i++) strh(port + 2)
_CLEAR = re.compile(rb'\x76\x06\xb9\x00\x41\x58\x71\x80\x01\x37(.)\x23\x1b\x03\x9f\x42\xf7\xdb', re.S)
# full-screen rectangle = 0, 0, width - 1, height - 1
_SCREEN = re.compile(rb'\x30\x80\x70\x80(.)\x20\xb0\x80(.)\x20\xf0\x80', re.S)
# byte(page, column): page = last - page; return unless page < pages and column < columns
_OUTSIDE_BYTE = re.compile(
    rb'\x0d\x11(.)\x21\x08\x1a\x04\x06\x24\x0e(.)\x2c\x00\xdb.\xe0(.)\x2f\x00\xdb.\xe0.{30}'
    # port = 5 << 23; port[0] = 40, B0 | page, 10 | column >> 4, column & 15
    rb'\x40\x20\x05\x21\xc9\x05\x08\x70\x20\x07\x00\x0f\xb0\x22\x10\x43\x08\x70\x28\x07\x00\x0f\x10\x22\x10\x43\x08\x70'
    rb'\x38\x07\x00\x0f\x08\x70', re.S)


def find_index_window(image: bytes):
    windows, clears, screens, outside = (
        [match for match in pattern.finditer(image) if not match.start() & 1]
        for pattern in (_WINDOW, _CLEAR, _SCREEN, _OUTSIDE_BYTE))
    windows = [match for match in windows if _writes_window(match)]
    sizes = {(match[1][0] + 1, match[2][0] + 1) for match in screens}
    if not windows or len(clears) != 1 or len(sizes) != 1 or len(outside) != 1:
        return None
    (width, height), = sizes
    last, pages, columns = (field[0] for field in outside[0].groups())
    if (width * height != clears[0][1][0] << 12 or min(width, height) < 2
            or not 0 < pages <= 8 or last != pages - 1 or not 1 < columns <= 128):
        return None
    return {'width': width, 'height': height, 'outside': (columns, pages),
            'spans': tuple((match.start(), len(match[0])) for match in (*windows, *clears, *screens, *outside))}
