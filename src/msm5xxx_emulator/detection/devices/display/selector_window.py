"""Geometry from a selector-register window and its matching clear loops."""
from __future__ import annotations

import struct

from msm5xxx_emulator.detection.arm import _thumb_function_start
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for


def find_selector_window_geometry(image: bytes) -> tuple[int, int] | None:
    # Thumb stores select command/data at the base and write at base + 4.
    prefix = struct.pack('<5H', 0x8008, 0x2044, 0x8088, 0x2001, 0x8008)
    found = []
    start = image.find(prefix)
    while start >= 0:
        if not start & 1 and start + 34 <= len(image):
            words = struct.unpack_from('<17H', image, start)
            if (words[5] & 0xff00 == 0x2000
                    and words[6:14] == (0x0200, 0x8088, 0x2000, 0x8008,
                                        0x2045, 0x8088, 0x2001, 0x8008)
                    and words[14] & 0xff00 == 0x2000
                    and words[15:] == (0x0200, 0x8088)):
                width, height = (words[5] & 255) + 1, (words[14] & 255) + 1
                tail = image[start + 34:start + 0x140]
                row = struct.pack('<2H', 0x2700, 0x2f00 | height)
                col = struct.pack('<2H', 0x2400, 0x2c00 | width)
                port = struct.pack('<3H', 0x2101, 0x0649, 0x8088)
                row_at, col_at, port_at = (tail.find(part) for part in (row, col, port))
                if (64 <= width < 256 and 64 <= height < 256
                        and min(row_at, col_at, port_at) >= 0):
                    entry = _thumb_function_start(image, start)
                    if entry is not None:
                        facts = facts_for(image)
                        body = facts.function(CodeAddress(entry, 'thumb'), budget=1024)
                        row_pc = start + 34 + row_at + 2
                        col_pc = start + 34 + col_at + 2
                        pixel_pc = start + 34 + port_at + 4
                        sites = (start, row_pc, col_pc, pixel_pc)
                        writes = {use.instruction.address: (use.address, use.value)
                                  for use in body.accesses if use.operation == 'write'}
                        called = any(entry - 8 <= target <= entry
                                     for _, target in facts.call_candidates())
                        if (called and body.complete and not body.unresolved and not body.truncated
                                and all(CodeAddress(pc, 'thumb') in body.instructions for pc in sites)
                                and writes.get(start) == (0x02000000, 0)
                                and writes.get(start + 14) == (0x02000004, (width - 1) << 8)
                                and writes.get(start + 32) == (0x02000004, (height - 1) << 8)
                                and writes.get(pixel_pc, (None,))[0] == 0x02000004
                                and all(any(target <= pc <= branch for branch, target in body.back_edges)
                                        for pc in (row_pc, col_pc))):
                            found.append((width, height))
        start = image.find(prefix, start + 2)
    return found[0] if len(found) == 1 else None
