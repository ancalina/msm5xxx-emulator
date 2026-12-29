"""Two window panels on a companion processor's chip select, proved by their writers."""
from __future__ import annotations

import re
import struct

from msm5xxx_emulator.detection.facts import facts_for
from .rules import FRAMEBUFFER_DESCRIPTOR_PATTERN, find_framebuffer_layout

REQUIRES = {name: ('external_bus.companion', name) for name in ('WINDOW', 'arm_immediate', 'find_companion_link')}

# STR lr; MOV lr, #first command; MOV ip, #port. The rest stores the four bounds.
_MAIN_SETTER = re.compile(rb'\x04\xe0\x2d\xe5\x54\xed\xa0\xe3(?P<port>..\xa0\xe3)' + re.escape(bytes.fromhex(
    'b0e0cce10004a0e1ff08c0e3b200cce10104a0e1ff08c0e3b200cce1750ca0e3b000cce1'
    '0204a0e1ff08c0e3b200cce10304a0e1ff08c0e3b200cce104e09de41eff2fe1')), re.S)
_MAIN_START = re.compile(rb'\x5c\x0c\xa0\xe3(?P<port>..\xa0\xe3)\xb0\x00\xc1\xe1\x1e\xff\x2f\xe1', re.S)
_SECOND_SETTER = re.compile(
    rb'\x04\xe0\x2d\xe5\x42\xe0\xa0\xe3(?P<port>..\xa0\xe3)\xb0\xe0\xcc\xe1(?P<row>.)\x10\x81\xe2\xff\x10\x01\xe2\xb0\x10\xcc\xe1'
    rb'(?P=row)\x10\x83\xe2\xff\x10\x01\xe2\xb0\x10\xcc\xe1\x43\x10\xa0\xe3\xb0\x10\xcc\xe1(?P<column>.)\x00\x80\xe2\xff\x00\x00\xe2'
    rb'\xb0\x00\xcc\xe1(?P=column)\x00\x82\xe2\xff\x00\x00\xe2\xb0\x00\xcc\xe1\x04\xe0\x9d\xe4\x1e\xff\x2f\xe1', re.S)
_SECOND_START = re.compile(rb'\x00\x00\xa0\xe3(?P<port>..\xa0\xe3)\xb0\x00\xc1\xe1\x1e\xff\x2f\xe1', re.S)
# MOV r3, r2; MOV r2, #last column; MOV r0, #0; BL setter; BL start; then the halfword copy loop.
_ROWS = re.compile(rb'\x02\x30\xa0\xe1(?P<last>.)\x20\xa0\xe3\x00\x00\xa0\xe3(?P<setter>...\xeb)(?P<start>...\xeb)'
                   rb'(?P<port>..\xa0\xe3)\x01\x00\x00\xea\xb2\x00\xd4\xe0\xb2\x00\xc1\xe1\x05\x00\x54\xe1\xfb\xff\xff\x3a', re.S)


_WAIT = rb'.[\xf0-\xf7].[\xf8-\xff]' * 2
_HIGH_BYTE = rb'\x02\xff\x23\x1b\x02\x18\x40'
# The Thumb form clamps the window to the panel and waits after every bus cycle.
_CLAMP = rb'(?P<width>.)\x2d\x00\xdb(?P<right>.)\x25(?P<height>.)\x2e\x00\xdb(?P<bottom>.)\x26'
_THUMB_MAIN_SETTER = re.compile(
    _CLAMP + rb'\x15\x20\x00\x02(?P<port>.)\x21\xc9\x04\x88\x80' + _WAIT + rb'\x38' + _HIGH_BYTE
    + rb'(?P=port)\x27\xff\x04\xf8\x80' + _WAIT + rb'\x20' + _HIGH_BYTE + rb'\xf8\x80' + _WAIT
    + rb'\x75\x20\x00\x02\xb8\x80' + _WAIT + rb'\x28' + _HIGH_BYTE + rb'\xf8\x80' + _WAIT
    + rb'\x30' + _HIGH_BYTE + rb'\xf8\x80', re.S)
# BL setter; 0x5c00 to the command port; then every pixel to the data port.
_THUMB_MAIN_FILL = re.compile(rb'(?P<setter>.[\xf0-\xf7].[\xf8-\xff])\x17\x20\x80\x02(?P<port>.)\x21\xc9\x04\x88\x80'
                              rb'\x02\x9a\x0a\xe0\x30\x1c\x03\xe0\xcc\x80', re.S)
_THUMB_SECOND_SETTER = re.compile(
    _CLAMP + rb'.\x49\x01\x20\x08\x70.{4}.\x48.\x4a\x10\x81\x43\x20(?P<port>.)\x21\xc9\x04\x08\x81\xf8\x1d(?P<x>.)\x30\x08\x81'
    rb'(?P<column>.)\x35\x28\x02\x28\x43\x08\x81\x42\x20\x08\x81\xe0\x1d(?P<y>.)\x30\x08\x81(?P<row>.)\x36\x30\x02\x30\x43\x08\x81', re.S)


def _find_thumb_window(image):
    """Return both panels of the Thumb writers, whose ports share one chip select window."""
    found = []
    for pattern in (_THUMB_MAIN_SETTER, _THUMB_SECOND_SETTER):
        matches = [match for match in pattern.finditer(image) if not match.start() & 1]
        if len(matches) != 1:
            return None
        found.append(matches[0])
    main, second = found
    sizes = [(match['width'][0], match['height'][0]) for match in found]
    if any((match['right'][0] + 1, match['bottom'][0] + 1) != size for match, size in zip(found, sizes)):
        return None
    # The first bound is added in two steps, the last one in one step.
    origin = second['column'][0], second['row'][0]
    if (second['x'][0] + 7, second['y'][0] + 7) != origin or main['port'] != second['port'] or sizes[1][0] != sizes[1][1]:
        return None
    facts = facts_for(image)
    fills = [match for match in _THUMB_MAIN_FILL.finditer(image) if not match.start() & 1 and match['port'] == main['port']
             and (entry := facts.thumb_call_target(match.start())) is not None
             and image[entry:entry + 2] == b'\xf0\xb5' and 0 < main.start() - entry < 0x20]
    base = main['port'][0] << 19
    if len(fills) != 1 or not 0x02800000 <= base < 0x03000000:
        return None
    return {'width': sizes[0][0], 'height': sizes[0][1], 'port': base + 4, 'secondary': sizes[1], 'secondary_port': base + 8,
            'secondary_origin': origin, 'spans': [(match.start(), match.end() - match.start()) for match in (*found, *fills)]}


def _only(pattern, image):
    found = [match for match in pattern.finditer(image) if not match.start() & 3]
    return found[0] if len(found) == 1 else None


def _arm_call(image, at):
    offset = int.from_bytes(image[at:at + 3], 'little', signed=False)
    return at + 8 + ((offset ^ 0x800000) - 0x800000) * 4


def find_companion_window(image: bytes):
    """Return both panels, or None unless writers, ports and geometry agree."""
    if not isinstance(image, bytes):
        return None
    main, second = _only(_MAIN_SETTER, image), _only(_SECOND_SETTER, image)
    if main is None or second is None:
        return _find_thumb_window(image)
    link, layout = find_companion_link(image), find_framebuffer_layout(image)
    if link is None or layout is None:
        return None
    width, height = layout[:2]
    side = next(match.group('sub_width')[0] for match in FRAMEBUFFER_DESCRIPTOR_PATTERN.finditer(image)
                if struct.unpack('<I', match.group('main'))[0] == layout[2])
    ports, spans = [], []
    for setter, start_code, columns in ((main, _MAIN_START, width), (second, _SECOND_START, side)):
        port = arm_immediate(image, setter.start('port'))
        rows = [match for match in _ROWS.finditer(image) if not match.start() & 3
                and _arm_call(image, match.start('setter')) == setter.start()]
        if len(rows) != 1 or rows[0].group('last')[0] + 1 != columns:
            return None
        start = start_code.match(image, _arm_call(image, rows[0].start('start')))
        if (start is None or arm_immediate(image, start.start('port')) != port
                or arm_immediate(image, rows[0].start('port')) != port
                or port % WINDOW or port >> 21 != link['write'] >> 21):
            return None
        ports.append(port)
        spans.extend((match.start(), match.end() - match.start()) for match in (setter, start, rows[0]))
    if len({*ports, link['write'], link['gate'], link['read']}) != 5:
        return None
    return {'width': width, 'height': height, 'port': ports[0], 'secondary': (side, side), 'secondary_port': ports[1],
            'secondary_origin': (second.group('column')[0], second.group('row')[0]), 'spans': spans}
