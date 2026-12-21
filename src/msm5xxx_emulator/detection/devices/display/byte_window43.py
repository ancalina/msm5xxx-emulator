"""Find a byte-command window and its matching halfword clear loops."""
import struct

from capstone import arm as a

from msm5xxx_emulator.detection.arm import _thumb_function_start
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for


def _supported_initialization(values):
    # shortcut: other variants retain their existing display path, upgrade
    # when those controller settings are in scope for screen verification.
    for index in range(len(values) - 5):
        if (values[index:index + 3] == [0x34, 0xc5, 0x2a]
                and values[index + 4:index + 6] == [0x2b, 0x20]):
            return values[index + 3] == 0xcb
    return True


def find_byte_window43(image):
    facts = facts_for(image)
    entries = set()
    for register in range(8):
        marker = struct.pack('<H', 0x2043 | register << 8)
        for site in facts.string_candidates(marker):
            if site & 1 or site + 32 > len(image):
                continue
            if not any(struct.pack('<H', 0x2042 | reg << 8)
                       in image[site + 2:site + 32] for reg in range(8)):
                continue
            entry = _thumb_function_start(image, site)
            if entry is not None:
                entries.add(entry)
    if entries:
        targets = {target for _, target in facts.call_candidates()}
        entries = {entry for entry in entries
                   if any(entry - offset in targets for offset in range(0, 10, 2))}
    matches = []
    for entry in entries:
        body = facts.function(CodeAddress(entry, 'thumb'), budget=1024)
        if not body.complete or body.unresolved or body.truncated:
            continue
        writes = sorted((u for u in body.accesses if u.operation == 'write'
                         and u.address == 0x1c000000 and u.width == 1),
                        key=lambda u: u.instruction.address)
        values = [u.value for u in writes]
        if not _supported_initialization(values):
            continue
        for i in range(len(values) - 5):
            if values[i] != 0x43 or values[i + 3] != 0x42:
                continue
            x0, x1, y0, y1 = values[i + 1:i + 3] + values[i + 4:i + 6]
            if (any(type(v) is not int for v in (x0, x1, y0, y1))
                    or not 0 <= x0 < x1 <= 255 or not 0 <= y0 < y1 <= 255):
                continue
            width, height = x1 - x0 + 1, y1 - y0 + 1
            if not 64 <= width <= 255 or not 64 <= height <= 255:
                continue
            pixels = [u for u in body.accesses if u.operation == 'write'
                      and (u.address, u.width) in ((0x1c002000, 2), (0x1c000004, 1))
                      and u.instruction.address > writes[i + 5].instruction.address]
            for pixel in pixels:
                counts = []
                for branch, target in body.back_edges:
                    if not target <= pixel.instruction.address <= branch:
                        continue
                    compare = facts.decode(CodeAddress(branch - 2, 'thumb'))
                    if (compare is not None and compare.id == a.ARM_INS_CMP
                            and len(compare.operands) == 2
                            and compare.operands[1].type == a.ARM_OP_IMM):
                        counts.append(compare.operands[1].imm)
                if (width in counts and height in counts and len(counts) >= 2
                        and (pixel.width == 2 or sum(
                            u.address == pixel.address and u.width == 1 and
                            any(target <= u.instruction.address <= branch
                                and target <= pixel.instruction.address <= branch
                                for branch, target in body.back_edges) for u in pixels) >= 2)):
                    end = max(pc.address + facts.decode(pc).size for pc in body.instructions)
                    matches.append({'width': width, 'height': height,
                                    'x_origin': x0, 'y_origin': y0,
                                    'protocol': ('byte-window43' if pixel.width == 2
                                                 else 'byte-window43-byte-pixels'),
                                    'evidence': [{'span': (entry, end - entry),
                                                  'extra_spans': [(literal.pool, 4)
                                                                  for literal in body.literals]}]})
    if not matches or any((item['width'], item['height'], item['x_origin'], item['y_origin'], item['protocol'])
                          != (matches[0]['width'], matches[0]['height'],
                              matches[0]['x_origin'], matches[0]['y_origin'], matches[0]['protocol'])
                          for item in matches[1:]):
        return None
    matches[0]['evidence'] = [evidence for item in matches for evidence in item['evidence']]
    return matches[0]


def find_selector_window43(image):
    facts = facts_for(image)
    entries = set()
    for register in range(8):
        marker = struct.pack('<H', 0x2042 | register << 8)
        for site in facts.string_candidates(marker):
            if site & 1 or site + 40 > len(image):
                continue
            if not any(struct.pack('<H', 0x2043 | reg << 8)
                       in image[site + 2:site + 40] for reg in range(8)):
                continue
            entry = _thumb_function_start(image, site)
            if entry is not None:
                entries.add(entry)
    if entries:
        targets = {target for _, target in facts.call_candidates()}
        entries = {entry for entry in entries
                   if any(entry - offset in targets for offset in range(0, 10, 2))}
    matches = []
    for entry in entries:
        body = facts.function(CodeAddress(entry, 'thumb'), budget=1024)
        if not body.complete or body.unresolved or body.truncated:
            continue
        writes = sorted((u for u in body.accesses if u.operation == 'write'
                         and u.address in (0x1c000000, 0x1c000002) and u.width == 2),
                        key=lambda u: u.instruction.address)
        payloads = [(u, writes[i - 1].value) for i, u in enumerate(writes)
                    if i and u.address == 0x1c000002
                    and writes[i - 1].address == 0x1c000000]
        commands = [u for u, selector in payloads if selector == 0]
        values = [u.value for u in commands]
        for i in range(len(values) - 5):
            if values[i] != 0x42 or values[i + 3] != 0x43:
                continue
            y0, y1, x0, x1 = values[i + 1:i + 3] + values[i + 4:i + 6]
            if (any(type(v) is not int for v in (x0, x1, y0, y1))
                    or not 0 <= x0 < x1 <= 255 or not 0 <= y0 < y1 <= 255):
                continue
            width, height = x1 - x0 + 1, y1 - y0 + 1
            if not 64 <= width <= 255 or not 64 <= height <= 255:
                continue
            for pixel, selector in payloads:
                if selector != 1 or pixel.instruction.address <= commands[i + 5].instruction.address:
                    continue
                counts = []
                for branch, target in body.back_edges:
                    if not target <= pixel.instruction.address <= branch:
                        continue
                    compare = facts.decode(CodeAddress(branch - 2, 'thumb'))
                    if (compare is not None and compare.id == a.ARM_INS_CMP
                            and len(compare.operands) == 2
                            and compare.operands[1].type == a.ARM_OP_IMM):
                        counts.append(compare.operands[1].imm)
                if width in counts and height in counts and len(counts) >= 2:
                    end = max(pc.address + facts.decode(pc).size for pc in body.instructions)
                    matches.append({'width': width, 'height': height, 'x_origin': x0,
                                    'y_origin': y0, 'protocol': 'selector-window43',
                                    'evidence': [{'span': (entry, end - entry),
                                                  'extra_spans': [(literal.pool, 4)
                                                                  for literal in body.literals]}]})
    if not matches or any((item['width'], item['height'], item['x_origin'], item['y_origin'])
                          != (matches[0]['width'], matches[0]['height'],
                              matches[0]['x_origin'], matches[0]['y_origin'])
                          for item in matches[1:]):
        return None
    matches[0]['evidence'] = [evidence for item in matches for evidence in item['evidence']]
    return matches[0]


# shortcut: only nested counted halfword loops are admitted; extend after another linear raster is proved in code.
def find_linear_window43(image):
    """Find the 43/42 window and counted halfword raster on the 0x02800000/+4 port."""
    facts = facts_for(image)
    entries = set()
    for register in range(8):
        for site in facts.string_candidates(struct.pack('<H', 0x2043 | register << 8)):
            if not site & 1 and any(struct.pack('<H', 0x2042 | reg << 8) in image[site + 2:site + 32]
                                    for reg in range(8)):
                entry = _thumb_function_start(image, site)
                if entry is not None:
                    entries.add(entry)
    if entries:
        entries &= {target for _, target in facts.call_candidates()}
    matches = []
    for entry in entries:
        body = facts.function(CodeAddress(entry, 'thumb'), budget=1024)
        if not body.complete or body.unresolved or body.truncated:
            continue
        writes = sorted((u for u in body.accesses if u.operation == 'write'
                         and u.address == 0x02800000 and u.width == 2),
                        key=lambda u: u.instruction.address)
        pixels = [u for u in body.accesses if u.operation == 'write'
                  and u.address == 0x02800004 and u.width == 2]
        values = [u.value for u in writes]
        if len(pixels) != 1 or len(values) != 6 or values[0] != 0x43 or values[3] != 0x42:
            continue
        x0, x1, y0, y1 = values[1:3] + values[4:6]
        if (any(type(v) is not int for v in (x0, x1, y0, y1))
                or not 0 <= x0 < x1 <= 255 or not 0 <= y0 < y1 <= 255):
            continue
        width, height = x1 - x0 + 1, y1 - y0 + 1
        if not 64 <= width <= 255 or not 64 <= height <= 255:
            continue
        pixel = pixels[0].instruction
        counts = []
        for _, target in body.back_edges:
            header = CodeAddress(target, 'thumb')
            compare = facts.decode(header)
            if (compare is not None and compare.id == a.ARM_INS_CMP and len(compare.operands) == 2
                    and compare.operands[1].type == a.ARM_OP_IMM and body.dominates(header, pixel)):
                counts.append((target, compare.operands[1].imm))
        # Row loop outside, column loop inside, both entered after the window is set.
        if ([count for _, count in sorted(counts)] != [height, width]
                or not all(body.dominates(u.instruction, pixel) for u in writes)):
            continue
        end = max(pc.address + facts.decode(pc).size for pc in body.instructions)
        matches.append({'width': width, 'height': height, 'x_origin': x0, 'y_origin': y0,
                        'protocol': 'linear-window43',
                        'evidence': [{'span': (entry, end - entry),
                                      'extra_spans': [(literal.pool, 4) for literal in body.literals]}]})
    return matches[0] if len(matches) == 1 else None
