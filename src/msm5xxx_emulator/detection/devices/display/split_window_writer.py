"""Factory test pattern of a two-transfer RGB565 panel with an RGB444 outside panel."""
from __future__ import annotations

import re
import struct

from capstone import arm as a

from msm5xxx_emulator.detection.facts import CodeAddress, facts_for

# movs r3, #last row; movs r2, #last column; movs r1, #0; movs r0, #0; bl window setter
_FULL_WINDOW = re.compile(rb'(.)\x23(.)\x22\x00\x21\x00\x20(?=.[\xf0-\xf7].[\xf8-\xff])', re.S)
# strh color, [port, #2] twice; count; cmp count, movs/lsls bound; blt
_TWO_TRANSFERS = re.compile(rb'(.\x80)\1(.)[\x34-\x37].{4}(.)\x23(.[\x00-\x07]).\x42.\xdb', re.S)
# ARM clamps x1/y1, adds the glass origin and sends commands 2A and 2B to 0x02800000.
_OUTSIDE_WINDOW = re.compile(
    rb'(.)\x00\x52\xe3(.)\x20\xa0\xa3(.)\x00\x53\xe3\x04\xe0\x2d\xe5\x2a\xe0\xa0\xe3\xa0\xc7\xa0\xe3'
    rb'\x00\xe0\xcc\xe5(.)\x30\xa0\xa3(.)\x00\x80\xe2\x02\x00\xcc\xe5(.)\x00\x82\xe2\x02\x00\xcc\xe5'
    rb'\x2b\x00\xa0\xe3\x00\x00\xcc\xe5(.)\x00\x81\xe2\x02\x00\xcc\xe5(.)\x00\x83\xe2\x02\x00\xcc\xe5', re.S)
# ARM packs two 0RGB halfwords into three bytes: (first << 12) + (second & 0xfff).
_OUTSIDE_PIXELS = bytes.fromhex(
    'b220d4e1' 'b000d4e1' '044084e2' 'f02cc2e3' '000682e0'
    '2028a0e1' '0220c3e5' '2024a0e1' '0220c3e5' '0200c3e5')


def _full_window(image, facts):
    """Return the main panel size and its evidence spans."""
    found = {}
    for match in _FULL_WINDOW.finditer(image):
        call = match.end()
        target = facts.thumb_call_target(call)
        if match.start() & 1 or target is None or not 0 <= target < len(image):
            continue
        height, width = match[1][0] + 1, match[2][0] + 1
        setter = facts.function(CodeAddress(target, 'thumb'), budget=64, initial_registers={
            a.ARM_REG_R0: 0, a.ARM_REG_R1: 0, a.ARM_REG_R2: width - 1, a.ARM_REG_R3: height - 1})
        if (not setter.complete or setter.unresolved or setter.truncated or setter.calls
                or [(use.address, use.width, use.value) for use in setter.accesses if use.operation == 'write']
                != [(0x02000000, 2, value) for value in (
                    0x800, 0x900 | width - 1, 0xa00, 0xb00 | height - 1, 0x600, 0x700)]):
            continue
        fill = next((fill for fill in _TWO_TRANSFERS.finditer(image, call + 4, call + 0x80)
                     if not fill.start() & 1), None)
        # Each pass of the counted loop sends one pixel as two halfwords.
        if fill is None or fill[3][0] << (struct.unpack('<H', fill[4])[0] >> 6 & 31) != width * height:
            continue
        end = max(pc.address for pc in setter.instructions) + 2
        found[width, height] = ((match.start(), fill.end() - match.start()),
                                (target, end - target))
    return next(iter(found.items())) if len(found) == 1 else None


def find_split_window(image: bytes):
    pixels = image.find(_OUTSIDE_PIXELS)
    if pixels < 0:
        return None
    main = _full_window(image, facts_for(image))
    windows = [match for match in _OUTSIDE_WINDOW.finditer(image) if not match.start() & 3]
    if main is None or len(windows) != 1:
        return None
    width, last_x, height, last_y, x0, x1, y0, y1 = (field[0] for field in windows[0].groups())
    if (last_x, last_y, x1, y1) != (width - 1, height - 1, x0, y0) or width % 2 or not (width and height):
        return None
    (main_width, main_height), spans = main
    return {'width': main_width, 'height': main_height, 'secondary': (width, height), 'origin': (x0, y0),
            'spans': (*spans, (windows[0].start(), len(windows[0][0])), (pixels, len(_OUTSIDE_PIXELS)))}
