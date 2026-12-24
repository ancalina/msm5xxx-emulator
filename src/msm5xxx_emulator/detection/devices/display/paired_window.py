"""Main and sub RGB565 window panels on their own chip selects, driven from copied ARM code.

Both controllers take commands at +0x10 and pixels at +0x14. The main one packs
each window bound with its register (2..5) and starts pixels with 0xE00. The
sub one takes 43 and 42 with two offset bounds each.
"""
from __future__ import annotations

import re
import struct

from msm5xxx_emulator.detection.facts import facts_for

COMMAND, DATA = 0x10, 0x14
_CODE_RAM = 0x03800000
_PORT = rb'(?P<port>..\xa0\xe3)'


def _arm(mask, **groups):
    """Compile ARM words in memory order; '=name' captures a port move or an add immediate."""
    parts = []
    for token in mask.split():
        if token == '=port':
            parts.append(_PORT)
        elif token[0] == '=':
            name, base = token[1:].split(':')
            code = re.escape(bytes.fromhex(base))
            parts.append((rb'(?P=' if name in groups else rb'(?P<') + name.encode()
                         + (rb')' if name in groups else rb'>.)') + code)
            groups[name] = True
        else:
            parts.append(re.escape(bytes.fromhex(token)))
    return re.compile(b''.join(parts), re.S)


# orr r0, r0, #0x200; mov ip, #port; strh r0, [ip, #0x10]; then 0x300, 0x400, 0x500; bx lr
_MAIN = _arm('800f80e3 =port b001cce1 c00f81e3 b001cce1 400e82e3 b001cce1 500e83e3 b001cce1 1eff2fe1')
_START = _arm('e00ea0e3 =port b001c1e1 1eff2fe1')
# 0x43, x0 + column, x1 + column, 0x42, y0 + row, y1 + row
_SUB = _arm('04e02de5 43e0a0e3 =port b0e1cce1 =column:0080e2 ff0000e2 b001cce1 =column:0082e2 ff0000e2 b001cce1 '
            '4200a0e3 b001cce1 =row:0081e2 ff0000e2 b001cce1 =row:0083e2 ff0000e2 b001cce1 04e09de4 1eff2fe1')
# movs r3, #last row; movs r2, #last column; movs r1, #0; movs r0, #0; bl
_CLEAR = re.compile(rb'(.)\x23(.)\x22\x00\x21\x00\x20.[\xf0-\xf7].[\xf8-\xff]', re.S)
# bx pc; nop; ldr pc, [pc, #-4]
_THUNK = bytes.fromhex('7847c04604f01fe5')


def _only(pattern, image):
    found = [match for match in pattern.finditer(image) if not match.start() & 3]
    return found[0] if len(found) == 1 else None


def _port(match):
    word, = struct.unpack('<I', match.group('port'))
    value, rotate = word & 0xFF, (word >> 8 & 0xF) * 2
    return (value >> rotate | value << (32 - rotate)) & 0xFFFFFFFF


def _copied_address(image, at):
    """Follow the startup copy row that places this code in internal RAM."""
    marker, found, row = struct.pack('<I', _CODE_RAM), set(), -1
    while (row := image.find(marker, row + 1)) >= 0:
        if row & 3 or row < 4 or row + 8 > len(image):
            continue
        source, target, size = struct.unpack_from('<3I', image, row - 4)
        if source <= at < source + size <= len(image):
            found.add(target + at - source)
    return found.pop() if len(found) == 1 else None


def find_paired_window(image: bytes):
    """Return both panels, or None unless writers, copy row, clears and ports agree."""
    if not isinstance(image, bytes):
        return None
    main, sub, start = (_only(pattern, image) for pattern in (_MAIN, _SUB, _START))
    if main is None or sub is None or start is None:
        return None
    ports = _port(main), _port(sub)
    if (_port(start) != ports[0] or ports[0] == ports[1]
            or any(not 0x02000000 < port < 0x03000000 or port & 0xFFF for port in ports)):
        return None
    entries = [_copied_address(image, match.start()) for match in (main, sub)]
    if None in entries:
        return None
    facts, sizes = facts_for(image), {entry: set() for entry in entries}
    for match in _CLEAR.finditer(image):
        target = None if match.start() & 1 else facts.thumb_call_target(match.start() + 8)
        if target is not None and image[target:target + 8] == _THUNK and target + 12 <= len(image):
            entry, = struct.unpack_from('<I', image, target + 8)
            if entry in sizes:
                sizes[entry].add((match[2][0] + 1, match[1][0] + 1))
    if any(len(found) != 1 for found in sizes.values()):
        return None
    (width, height), (sub_width, sub_height) = (sizes[entry].pop() for entry in entries)
    if min(width, height, sub_width, sub_height) < 16:
        return None
    return {'geometry': (width, height, ports[0], sub_width, sub_height, ports[1],
                         sub.group('column')[0], sub.group('row')[0]),
            'spans': [(match.start(), match.end() - match.start()) for match in (main, sub, start)]}
