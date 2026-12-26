"""Boot geometry from an initialized 42/43 window and matching FIFO clear."""
from __future__ import annotations

import struct

from capstone import arm as a
from msm5xxx_emulator.core.config import BoardDisplay
from msm5xxx_emulator.detection.arm import _thumb_function_start
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for
from ...capabilities import ResourceClaim
from .mode_window_writer import _clear_count


def _main_clear(image):
    return facts_for(image).memo("display.window_fifo.clear", (), lambda: _find_main_clear(image))


def _find_main_clear(image):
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
        found.append(body)
    return found[0] if len(found) == 1 else None


def find_window_fifo_geometry(image: bytes):
    return (128, 128) if _main_clear(image) is not None else None


def _outside_writers(image, facts, marker):
    for site in facts.string_candidates(marker):
        if site & 1:
            continue
        entry = _thumb_function_start(image, site)
        body = facts.function(CodeAddress(entry), budget=512)
        if (not body.complete or body.unresolved or body.truncated
                or CodeAddress(site) not in body.instructions):
            continue
        stores = sorted((u for u in body.accesses if u.operation == 'write'
                         and u.address in (0x02000000, 0x02000004)),
                        key=lambda u: u.instruction.address)
        if stores and all(u.width == 2 and u.predicate == a.ARM_CC_AL for u in stores):
            yield body, stores


def _outside_clear(image, facts):
    # MOVS r0,#0x42 / STRH r0,[r6]. Rows and columns precede a counted clear.
    for body, stores in _outside_writers(image, facts, struct.pack('<HH', 0x2042, 0x8030)):
        if (len(stores) < 8 or (stores[-2].address, stores[-2].value) != (0x02000004, 0)
                or (stores[-1].address, stores[-1].value) != (0x02000000, 0x51)
                or any(u.address != 0x02000000 for u in stores[:-2])):
            continue
        count = _clear_count(facts, body, stores[-2].instruction)
        values = [u.value for u in stores[:-2]]
        for i in range(len(values) - 5):
            row, top, bottom, column, left, right = values[i:i + 6]
            if ((row, column) == (0x42, 0x43) and all(type(v) is int for v in (top, bottom, left, right))
                    and 0 <= left < right <= 255 and 0 <= top < bottom <= 255
                    and count == (right - left + 1) * (bottom - top + 1)):
                yield body, left, top, right, bottom


def _outside_blit(image, facts):
    # MOVS r1,#0x43 / MOVS r6,#1 / LSLS r6,#25. The writer clamps both
    # inclusive ends, adds the glass offsets and widens one byte per pixel.
    for body, stores in _outside_writers(image, facts, struct.pack('<3H', 0x2143, 0x2601, 0x0676)):
        if ([u.value for u in stores] != [0x43, None, None, 0x42, None, None, None]
                or [u.address for u in stores] != [0x02000000] * 6 + [0x02000004]):
            continue
        start = stores[0].instruction.address
        pixel = stores[-1].instruction.address

        def word(at):
            if CodeAddress(at) not in body.instructions:
                return -1
            return struct.unpack_from('<H', image, at)[0]

        # LDR r1,[r0,#field] / ADDS r1,#origin / STRH r1,[r6]. The
        # descriptor holds left, top, right, bottom in consecutive words.
        sites = [stores[i].instruction.address for i in (1, 4, 2, 5)]
        first = word(sites[0] - 4)
        if (first & 0xf83f != 0x6801 or any(word(at - 4) != first + 64 * i
                or word(at) != 0x8031 for i, at in enumerate(sites))):
            continue
        x, y, right, bottom = (word(at - 2) for at in sites)
        if (x != right or y != bottom or x >> 8 != 0x31 or y >> 8 != 0x31
                or word(start - 22) >> 8 != 0x2a or word(start - 14) >> 8 != 0x29
                or word(start - 20) != 0xdb01 or word(start - 12) != 0xdb01):
            continue
        width, height = word(start - 22) & 255, word(start - 14) & 255
        if (width < 2 or height < 2 or word(start - 18) != 0x2200 + width - 1
                or word(start - 10) != 0x2100 + height - 1
                # STR r2 / r1 must update the same right / bottom fields we read.
                or word(start - 16) != 0x6002 + (first & 0x7c0) + 2 * 64
                or word(start - 8) != 0x6001 + (first & 0x7c0) + 3 * 64
                or word(pixel - 2) != 0x5c2a or word(pixel) != 0x80b2  # LDRB r2,[r5,r0] / STRH r2,[r6,#4]
                or word(pixel + 2) != 0x3001 or word(pixel + 4) != 0x42b8  # ADDS r0,#1 / CMP r0,r7
                or word(pixel + 6) != 0xd9fa or word(pixel + 8) != 0x3100 + width  # BLS / row stride
                or not any(target < pixel - 2 and source > pixel + 8 for source, target in body.back_edges)):
            continue
        yield body, width, height, x & 255, y & 255


def find_fifo_pair(image):
    """Require both chip selects and agreement between clear RAM and visible rectangle."""
    main = _main_clear(image)
    if main is None:
        return None
    facts = facts_for(image)
    clears, writers = list(_outside_clear(image, facts)), list(_outside_blit(image, facts))
    if len(clears) != 1 or len(writers) != 1:
        return None
    clear, left, top, right, bottom = clears[0]
    writer, width, height, x, y = writers[0]
    if (x != left or width != right - left + 1 or bottom - top >= 255
            or not top <= y <= bottom - height + 1):
        return None
    spans = []
    for body in (main, clear, writer):
        first = min(pc.address for pc in body.instructions)
        last = max(pc.address + facts.decode(pc).size for pc in body.instructions)
        spans.append((first, last - first))
        spans.extend((literal.pool, 4) for literal in body.literals)
    if any(not 0 <= start < start + length <= len(image) for start, length in spans):
        return None
    return {'width': 128, 'height': 128, 'spans': tuple(spans),
            'geometry': (width, height, x, y, top, bottom - top + 1)}


def fifo_displays(geometry):
    width, height, x, y, top, rows = geometry
    if (any(type(value) is not int for value in geometry)
            or not 1 < width <= 255 or not 1 < height <= rows <= 255
            or not 0 <= x <= 256 - width or not 0 <= top <= 256 - rows
            or not top <= y <= top + rows - height):
        raise ValueError('invalid FIFO display geometry')
    return [BoardDisplay('window51-rgb565', 128, 128, 0x02800000, 0x02800004),
            BoardDisplay('window-byte-preview', width, height, 0x02000000, 0x02000004, x, y)]


def fifo_claims(geometry):
    return tuple(ResourceClaim('address', 'source-display-writer', port, port + 2)
                 for display in fifo_displays(geometry)
                 for port in (display.command_port, display.data_port))
