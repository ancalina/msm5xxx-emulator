"""Boot geometry from an initialized 42/43 window and matching FIFO clear."""
from __future__ import annotations

import struct

from capstone import arm as a
from msm5xxx_emulator.detection.arm import _thumb_function_start
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for


def find_window_fifo_geometry(image: bytes):
    prefix = struct.pack('<6H', 0x2040, 0x8038, 0x803c,
                         0x2042, 0x8038, 0x803c)
    clear = struct.pack('<7H', 0x2000, 0x8094, 0x3001, 0x2301,
                        0x039b, 0x4298, 0xd3f9)
    facts = facts_for(image)
    found = []
    for start in facts.string_candidates(prefix):
        if start & 1 or start + 24 > len(image):
            continue
        words = struct.unpack_from('<12H', image, start)
        if (words[6] != 0x257f or words[7:10] != (0x803d, 0x2043, 0x8038)
                or words[10:] != (0x803c, 0x207f)
                or image[start + 24:start + 26] != struct.pack('<H', 0x8038)):
            continue
        entry = _thumb_function_start(image, start)
        if entry is None:
            continue
        body = facts.function(CodeAddress(entry, 'thumb'), budget=512)
        if not body.complete or body.unresolved or body.truncated:
            continue
        site = CodeAddress(start, 'thumb')
        if (facts.register_value(body, site, a.ARM_REG_R7).value != 0x02800000
                or facts.register_value(body, site, a.ARM_REG_R4).value != 0):
            continue
        clears = [pc for pc in facts.string_candidates(clear)
                  if start < pc < start + 0x100 and CodeAddress(pc, 'thumb') in body.instructions]
        if len(clears) != 1:
            continue
        clear_site = CodeAddress(clears[0] + 2, 'thumb')
        if (not body.dominates(site, clear_site)
                or facts.register_value(body, clear_site, a.ARM_REG_R2).value != 0x02800000
                or facts.register_value(body, clear_site, a.ARM_REG_R4).value != 0):
            continue
        found.append((128, 128))
    return found[0] if len(found) == 1 else None
