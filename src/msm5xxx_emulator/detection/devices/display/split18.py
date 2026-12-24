"""Source evidence for the split18 panel protocol."""
from __future__ import annotations

import re
from msm5xxx_emulator.detection.fact_context import thumb_call_target

_SPLIT = bytes.fromhex('8700d459240c6c80d759bf07bf0f6f80')
_PORT = bytes.fromhex('0121c9028f033980')
_LOOPS = bytes.fromhex('013101308028ecd30133a02be5d3')
_GLYPH = bytes.fromhex('f0b400011149002743180124104d64061a7807210020161c0e41760802d300266680'
    '01e065800326668001390904090c01300006000e0828eddb013301373f063f0e102f' 'e4dbf0bc7047')
_WINDOW = bytes.fromhex('fcb5041c0025002728010721090201430e1cc11d08310b22120211430191d11ff939'
    '014300912078002827d0f8000121c902014301225206118000991180c11d09231b02' '194311800199118003214902084310801680')

def find_split18_port(image: bytes) -> tuple[int | None, str]:
    """Bind original producer, bus construction, dimensions and window caller."""
    witnesses = []
    start = 0
    while (offset := image.find(_SPLIT, start)) >= 0:
        if (offset % 2 == 0 and offset >= 126 and image[offset-126:offset-118] == _PORT and image[offset+30:offset+44] == _LOOPS):
            witnesses.append(offset)
        start = offset + 1
    start = 0
    while (offset := image.find(_GLYPH, start)) >= 0:
        if (offset % 2 == 0 and image[offset+80:offset+82] == b'\xff\xff' and image[offset+84:offset+84+len(_WINDOW)] == _WINDOW):
            witnesses.append(offset)
        start = offset + 1
    if len(witnesses) == 1:
        return 0x02000000, 'split18-producer-window-bound'
    return None, ('ambiguous-split18-writers' if witnesses else 'writer-signature-not-found')


_CALL = rb'(?:[\x00-\xff][\xf0-\xf7][\x00-\xff][\xf8-\xff])'
# Six halfword register writes, each between an interrupt lock and unlock call.
_COLOR_WINDOW = [bytes.fromhex(part) for part in (
    'f0b5071c151c0c1c1e1c', '0121c9023943012252061180002801d1', '',
    '052149022143012252061180002801d1', '', '09210902294301256d062980002801d1', '',
    '0b21090231432980002801d1', '', '0321490239432980002801d1', '',
    '0721090221432980002801d1', 'f0bc08bc1847')]
_COLOR_WINDOW_CODE = re.compile(_CALL.join(re.escape(part) for part in _COLOR_WINDOW))
# 128x160 fill of (0xffff, 3), then an image of words split into bits 31:16 and 1:0.
_COLOR_FILL = bytes.fromhex('90b59f24231c7f2200210020')
_COLOR_FRAME = re.compile(
    re.escape(_COLOR_FILL) + _CALL
    + re.escape(bytes.fromhex('00220323012717497f06002079807b8001307f28fadd01329f2af6dd'
                              '231c7f2200210020')) + _CALL
    + rb'[\x00-\xff]{22}'
    + re.escape(bytes.fromhex('0021002203681b0c7b8003689b079b0f7b8004300132802af4db0131a029f0db')))


def _color_window(image: bytes, target: int) -> bool:
    match = _COLOR_WINDOW_CODE.match(image, target) if target >= 0 else None
    if match is None:
        return False
    position, calls = target, []
    for part in _COLOR_WINDOW[:-1]:
        position += len(part)
        calls.append(thumb_call_target(image, position))
        position += 4
    return len(set(calls[::2])) == len(set(calls[1::2])) == 1 and calls[0] != calls[1]


def find_split18_color_port(image: bytes) -> tuple[int | None, str]:
    """Bind the RGB666 frame producer to the window routine it calls twice."""
    witnesses = []
    for match in _COLOR_FRAME.finditer(image):
        start = match.start()
        targets = {thumb_call_target(image, start + offset) for offset in (12, 52)}
        literal = (start + 22 + 4 & ~3) + 0x17 * 4
        if (start % 2 == 0 and len(targets) == 1 and None not in targets
                and image[literal:literal+4] == b'\xff\xff\0\0'
                and _color_window(image, targets.pop())):
            witnesses.append(start)
    if len(witnesses) == 1:
        return 0x02000000, 'split18-color-producer-window-bound'
    return None, ('ambiguous-split18-writers' if witnesses else 'writer-signature-not-found')
