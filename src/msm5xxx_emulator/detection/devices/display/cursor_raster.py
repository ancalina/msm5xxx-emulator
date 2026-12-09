"""Identify cursor-addressed rasters with one- and two-word pixel paths."""
import struct

from capstone import arm as a

from msm5xxx_emulator.detection.arm import _thumb_function_start
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for


def find_cursor_raster(image):
    facts = facts_for(image)
    entries = set()
    for reg in range(8):
        for site in facts.string_candidates(struct.pack('<H', 0x200b | reg << 8)):
            if site & 1:
                continue
            before = image[max(0, site - 80):site]
            if not all(any(struct.pack('<H', 0x2000 | command | r << 8) in before
                           for r in range(8)) for command in (3, 5)):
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
        writes = sorted((u for u in body.accesses if u.operation == 'write' and u.width == 2
                         and u.address in (0x02000000, 0x02000002)),
                        key=lambda u: u.instruction.address)
        for index in range(len(writes) - 7):
            head = writes[index:index + 5]
            if ([u.address for u in head] != [0x02000000, 0x02000002,
                                             0x02000000, 0x02000002, 0x02000000]
                    or [u.value for u in head[:3]] != [3, 0, 5]
                    or head[4].value != 0x0b):
                continue
            pixels = [u for u in writes[index + 5:] if u.address == 0x02000002]
            for pixel in pixels:
                loops = []
                for branch, target in body.back_edges:
                    if target <= pixel.instruction.address <= branch:
                        ins = facts.decode(CodeAddress(branch - 2, 'thumb'))
                        if (ins is not None and ins.id == a.ARM_INS_CMP
                                and len(ins.operands) == 2 and ins.operands[1].type == a.ARM_OP_IMM):
                            loops.append((branch - target, ins.operands[1].imm, target, branch))
                loops.sort()
                if len(loops) < 2:
                    continue
                width, height = loops[0][1], loops[1][1]
                if not 64 <= width <= 255 or not 64 <= height <= 255:
                    continue
                inner = [u for u in pixels if loops[0][2] <= u.instruction.address <= loops[0][3]]
                if len(inner) < 3 or any(type(u.value) is not int for u in inner[:3]):
                    continue
                single, high, low = (u.value for u in inner[:3])
                if not 0 <= single <= 0xfff or not 0 <= high <= 255 or not 0 <= low <= 0xffff:
                    continue
                rgb = high << 16 | low
                if ((single >> 8 & 15, single >> 4 & 15, single & 15) !=
                        (rgb >> 20 & 15, rgb >> 12 & 15, rgb >> 4 & 15)):
                    continue
                end = max(pc.address + facts.decode(pc).size for pc in body.instructions)
                matches.append({'width': width, 'height': height,
                                'evidence': [{'span': (entry, end - entry),
                                              'extra_spans': [(literal.pool, 4)
                                                              for literal in body.literals]}]})
                break
    if not matches or any((m['width'], m['height']) != (matches[0]['width'], matches[0]['height'])
                          for m in matches[1:]):
        return None
    matches[0]['evidence'] = [e for match in matches for e in match['evidence']]
    return matches[0]
