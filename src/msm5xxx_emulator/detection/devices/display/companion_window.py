"""Two window panels on a companion processor's chip select, proved by their writers."""
from __future__ import annotations

import re
import struct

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
        return None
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
