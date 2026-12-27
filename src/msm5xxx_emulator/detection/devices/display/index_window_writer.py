"""RGB565 window panels with registers 42 and 4D-50, each with a paged monochrome panel on the outside of the fold."""
from __future__ import annotations

import re
import struct

from msm5xxx_emulator.detection.arm import thumb_bl_target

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


# draw(x, y, width, height, pixels): port = 1 << 25; port[8] = 42, 60, 4D, x & ~3, 4E, y, 4F, x1 | 3, 50, y1,
# 20 or A0, x, y; then port[10] = pixels[(y << (n + 1)) + 2 * x ...] with 1 << n pixels to a line, and port[8] = 42, 20.
_COMMAND_WINDOW = re.compile(
    rb'\xf0\xb4\x1f\x1c\x04\x04\x24\x0c\x08\x04\x00\x0c\x42\x23\x01\x21\x49\x06\x04\x9d\x0b\x81\x60\x23\x0b\x81\x4d\x23\x0b\x81.\x4b\x23\x40\x0b\x81'
    rb'\x4e\x26\x0e\x81\x08\x81\x4f\x26\x0e\x81\xa2\x18\x01\x3a\x03\x24\x22\x43\x12\x04\x12\x0c\x0a\x81\x50\x24\x0c\x81\xc4\x19\x01\x3c\x0c\x81'
    rb'.\x4c.\x26.\x02\xa4\x19\xa6\x79\x20\x24\x00\x2e\x02\xd0\xa0\x26\x0e\x81\x00\xe0\x0c\x81\x0b\x81\x08\x81'
    rb'(.)([\x01\x02])\xc0\x18\x40\x00\x40\x19\xd3\x1a\x01\x33\x00\x22.\xe0\x00\x25\x03\xe0\x6e\x00\x86\x5b\x4e\x81\x01\x35\x9d\x42\xf9\xdb'
    rb'.{4}\x01\x32\xba\x42\xf2\xdb\x42\x23\x0b\x81\x0c\x81\xf0\xbc\x70\x47', re.S)
# for (i = 0; i < 5 << 12; i++) pixel(source[i])
_COMMAND_CLEAR = re.compile(rb'\x00\x22\x50\x00\x38\x5a.{4}\x01\x32(.)\x23\x1b\x03\x9a\x42\xf6\xdb', re.S)
# for (row = 0; row < pages; row++) { command(B0 | last - row); command(0); command(10); for (columns) data(0); }
_OUTSIDE_CLEAR = re.compile(
    rb'\x00\x27\xb0\x24(.)\x25\xe8\x1b\x20\x43\x00\x06\x00\x0e(....)\x00\x20(....)\x10\x20(....)\x00\x22\x00\x20(....)'
    rb'\x01\x32(.)\x2a\xf9\xdb\x01\x37(.)\x2f\xe9\xdb', re.S)
# port = 5 << 23; data(value) stores at port[6], command(value) at port[4]
_OUTSIDE_PORTS = bytes.fromhex('0521c905c88070470521c90588807047')


def find_command_window(image: bytes):
    """The panel that takes each register and its values on one port and pixels on the next."""
    windows, clears, outside = (
        [match for match in pattern.finditer(image) if not match.start() & 1]
        for pattern in (_COMMAND_WINDOW, _COMMAND_CLEAR, _OUTSIDE_CLEAR))
    if any(len(matches) != 1 for matches in (windows, clears, outside)):
        return None
    window, clear, outside = windows[0], clears[0], outside[0]
    # lsls r0, r0, #n
    shift = int.from_bytes(window[1] + window[2], 'little')
    if shift & ~0x7c0 or not 4 <= shift >> 6 <= 8:
        return None
    width = 1 << (shift >> 6)
    height, rest = divmod(clear[1][0] << 12, width)
    last, columns, pages = outside[1][0], outside[6][0], outside[7][0]
    ports = thumb_bl_target(image, outside.start(5))
    if (rest or not 1 < height <= 256 or not 0 < pages <= 8 or last != pages - 1 or not 1 < columns <= 128
            or ports is None or image[ports:ports + 16] != _OUTSIDE_PORTS
            or any(thumb_bl_target(image, outside.start(group)) != ports + 8 for group in (2, 3, 4))):
        return None
    return {'width': width, 'height': height, 'outside': (columns, pages),
            'spans': (*((match.start(), len(match[0])) for match in (window, clear, outside)), (ports, 16))}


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
