"""Source evidence for the split18 panel protocol."""
from __future__ import annotations

import re
import struct
from capstone import arm as a
from msm5xxx_emulator.detection.fact_context import thumb_call_target
from msm5xxx_emulator.detection.facts import CodeAddress, SymbolicValue, facts_for
from msm5xxx_emulator.detection.values import evaluate_value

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


# ldr rA,[rB,rC]; lsrs rA,rA,#16; strh rA,[rP,#2]; ldr rD,[rB,rC]; strh rD,[rP,#2]
_WORD_SPLIT = re.compile(rb'(?=[\x00-\xff][\x58\x59][\x00-\x3f]\x0c[\x40-\x7f]\x80[\x00-\xff][\x58\x59][\x40-\x7f]\x80)')
_BOUNDS = (0, 127, 0, 159)  # x0, x1, y0, y1
_PROBE = {0: 0x11, 1: 0x22, 2: 0x33, 3: 0x44}


def _plain_window(image: bytes, entry: int) -> bool:
    """Check a leaf that programs x0, y0, x1, y1 and the cursor from r0-r3."""
    region = facts_for(image).function(CodeAddress(entry), budget=48, stop_at_initial_return=True,
        symbolic_registers={a.ARM_REG_R0 + index: SymbolicValue.arg(index) for index in range(4)})
    if not region.complete or region.calls or region.back_edges:
        return False
    writes = [(evaluate_value(access.address), access.width,
               None if access.value is None else evaluate_value(access.value, arguments=_PROBE))
              for access in region.symbolic_accesses if access.operation == 'write' and access.address.kind == 'const']
    return writes == [(0x02000000, 2, register << 8 | value) for register, value in
                      ((8, 0x11), (10, 0x33), (9, 0x22), (11, 0x44), (6, 0x11), (7, 0x33))]


def _word_frame_producers(image: bytes) -> list[int]:
    """Find full-frame loops that send bits 31:16 and then 15:0 of every word."""
    found = []
    for match in _WORD_SPLIT.finditer(image):
        at = match.start()
        if at & 1 or at + 0x1a > len(image):
            continue
        load, shift, store, again, last = struct.unpack_from('<5H', image, at)
        column = again >> 6 & 7
        if (load & ~7 != again & ~7 or shift & 0x3f != (load & 7) * 9 or store & 7 != load & 7
                or store & 0xffc0 != 0x8040 or last & 0xfff8 != store & 0xfff8 or last & 7 != again & 7):
            continue
        # The offset is column * 4: lsls rC, rX, #2 directly before the load.
        scale = struct.unpack_from('<H', image, at - 2)[0] if at >= 2 else 0
        if scale & 0xffc7 != 0x0080 | column:
            continue
        entry = next((start for start in range(at - 2, max(-1, at - 0x60), -2) if image[start + 1] == 0xb5), None)
        if entry is None:
            continue
        region = facts_for(image).function(CodeAddress(entry), budget=96, stop_at_initial_return=True)
        writes = [(access.instruction.address, access.address, access.width) for access in region.accesses
                  if access.operation == 'write' and 0x02000000 <= access.address < 0x02800000]
        if (not region.complete or writes != [(at + 4, 0x02000002, 2), (at + 8, 0x02000002, 2)]
                or len(region.back_edges) != 2 or not region.calls):
            continue
        limits = [op & 0xff for pc in region.instructions if pc.address > at
                  and (op := struct.unpack_from('<H', image, pc.address)[0]) & 0xf800 == 0x2800]
        site, window = region.calls[-1]
        arguments = tuple(facts_for(image).register_value(region, site, a.ARM_REG_R0 + index) for index in range(4))
        x0, x1, y0, y1 = _BOUNDS
        if (limits == [x1 + 1, y1 + 1] and site.address < at and window.isa == 'thumb'
                and arguments == tuple(map(SymbolicValue.const, (x0, x1, y0, y1))) and _plain_window(image, window.address)):
            found.append(entry)
    return found


def find_split18_color_geometry(image: bytes) -> tuple[int, int] | None:
    """Return the size of the frame that the word producer sends."""
    if not isinstance(image, (bytes, bytearray)) or len(_word_frame_producers(image)) != 1:
        return None
    return _BOUNDS[1] + 1, _BOUNDS[3] + 1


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
    witnesses.extend(_word_frame_producers(image))
    if len(witnesses) == 1:
        return 0x02000000, 'split18-color-producer-window-bound'
    return None, ('ambiguous-split18-writers' if witnesses else 'writer-signature-not-found')
