"""Full-frame refresh of a panel whose commands pack the register in the high byte.

Registers 2 to 5 hold the first and last column and row, and register 0E
opens the pixel stream on a second address of the same chip select.
"""
from __future__ import annotations

import struct

from msm5xxx_emulator.detection.arm import _thumb_function_start
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for
from ...capabilities import Capability, Evidence, ResourceClaim
from .panel_admission import matches_panel

PORT = 0x02000000
DATA_OFFSETS = (0x80,)


def _pixel_count(image, start, end):
    """Loop bound: movs r,#n; lsls r,r,#s; cmp count,r; blt."""
    counts = set()
    for at in range(start, min(end, len(image)) - 6, 2):
        load, shift, compare, branch = struct.unpack_from('<4H', image, at)
        register = load >> 8 & 7
        if (load >> 11 == 4 and shift & 0xf83f == register * 9 and compare & 0xfff8 == 0x4280 | register << 3
                and branch >> 8 == 0xdb and branch & 0x80):
            counts.add((load & 0xff) << (shift >> 6 & 31))
    return counts


def find_rect_window(image: bytes):
    """Return the panel dimensions, its data port and the code span, or None."""
    facts = facts_for(image)
    found = {}
    for data in (PORT + offset for offset in DATA_OFFSETS):
        for reference in facts.literal_references(data):
            if reference.instruction.isa != 'thumb':
                continue
            entry = _thumb_function_start(image, reference.instruction.address)
            # The port constants are loaded before the push.
            first = next((at for at in range(max(0, entry - 8), entry + 2, 2)
                          if struct.unpack_from('<H', image, at)[0] >> 11 == 4), entry)
            body = facts.function(CodeAddress(first, 'thumb'), budget=128)
            if not body.complete or body.unresolved or body.truncated:
                continue
            stores = [use for use in sorted(body.accesses, key=lambda use: use.instruction.address)
                      if use.operation == 'write' and use.address in (PORT, data)]
            if len(stores) < 6 or any(use.width != 2 for use in stores) or [use.address for use in stores[:6]] != [PORT] * 5 + [data]:
                continue
            values = [use.value for use in stores[:5]]
            if any(type(value) is not int for value in values) or [value >> 8 for value in values] != [2, 3, 4, 5, 0x0e]:
                continue
            left, top, right, bottom, start = (value & 0xff for value in values)
            end = max(pc.address for pc in body.instructions) + 2
            width, height = right + 1, bottom + 1
            if left or top or start or min(width, height) < 32 or _pixel_count(image, first, end) != {width * height}:
                continue
            found[first] = dict(width=width, height=height, data=data, spans=[(first, end - first)])
    return found.popitem()[1] if len(found) == 1 else None


def rect_window(original, loaded, cfg):
    """Admit the packed register panel from its full-frame refresh."""
    panel = find_rect_window(original)
    if not matches_panel(panel, original, loaded, cfg):
        return None
    geometry = (panel['width'], panel['height'], panel['data'])
    evidence = Evidence('display-writer', ('rect-window', *geometry),
                        tuple(start for start, _ in panel['spans']), 'linkage')
    return Capability('source-display-writer', (evidence.name,), (evidence,),
        parameters=(('rect_window', geometry),),
        claims=(ResourceClaim('address', 'source-display-writer', 0x02000000, 0x02000002),
                ResourceClaim('address', 'source-display-writer', panel['data'], panel['data'] + 2)))
