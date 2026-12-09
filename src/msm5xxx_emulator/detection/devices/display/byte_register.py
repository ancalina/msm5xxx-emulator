"""Identify a byte-wide register window and its linked raster writer."""
import struct

from capstone import arm as a

from msm5xxx_emulator.detection.arm import _thumb_function_start
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for


def find_byte_register_panel(image):
    facts = facts_for(image)
    initializers = set()
    for reg in range(8):
        for site in facts.string_candidates(struct.pack('<H', 0x2044 | reg << 8)):
            if site & 1 or not any(struct.pack('<H', 0x2045 | other << 8)
                                   in image[site + 2:site + 32] for other in range(8)):
                continue
            entry = _thumb_function_start(image, site)
            if entry is not None:
                initializers.add(entry)
    if initializers:
        calls = facts.call_candidates()
        starts = tuple(initializers)
        targets = {target for _, target in calls}
        initializers.update(target for entry in starts
                            for target in range(max(0, entry - 16), entry + 1, 2)
                            if target in targets)
    found = []
    for entry in initializers:
        body = facts.function(CodeAddress(entry, 'thumb'), budget=512)
        if not body.complete or body.unresolved or body.truncated:
            continue
        writes = sorted((u for u in body.accesses if u.operation == 'write' and u.width == 1
                         and u.address in (0x1c000000, 0x1c002000)),
                        key=lambda u: u.instruction.address)
        for index in range(len(writes) - 5):
            window = writes[index:index + 6]
            if ([u.address for u in window] != [0x1c000000, 0x1c002000, 0x1c002000] * 2
                    or window[0].value != 0x44 or window[3].value != 0x45
                    or window[2].value != 0 or window[5].value != 0
                    or type(window[1].value) is not int or type(window[4].value) is not int):
                continue
            width, height = window[1].value + 1, window[4].value + 1
            if not 64 <= width <= 255 or not 64 <= height <= 255:
                continue
            writers = set()
            for reg in range(8):
                for site in facts.string_candidates(struct.pack('<H', 0x2800 | reg << 8 | width)):
                    if site & 1 or not any(struct.pack('<H', 0x2800 | other << 8 | height)
                                           in image[site + 2:site + 64] for other in range(8)):
                        continue
                    owner = _thumb_function_start(image, site)
                    if owner is not None:
                        writers.add(owner)
            if not any(target == entry for _, target in calls):
                continue
            for owner in writers:
                writer = facts.function(CodeAddress(owner, 'thumb'), budget=512)
                if (not writer.complete or writer.unresolved or writer.truncated
                        or not any(target == owner for _, target in calls)):
                    continue
                pixels = [u for u in writer.accesses if u.operation == 'write'
                          and u.address == 0x1c002000 and u.width == 1 and u.value is None]
                for pixel in pixels:
                    counts = []
                    for branch, target in writer.back_edges:
                        if target <= pixel.instruction.address <= branch:
                            ins = facts.decode(CodeAddress(branch - 2, 'thumb'))
                            if (ins is not None and ins.id == a.ARM_INS_CMP
                                    and len(ins.operands) == 2 and ins.operands[1].type == a.ARM_OP_IMM):
                                counts.append(ins.operands[1].imm)
                    if width in counts and height in counts and len(counts) >= 2:
                        evidence = []
                        for function, start in ((body, entry), (writer, owner)):
                            end = max(pc.address + facts.decode(pc).size for pc in function.instructions)
                            evidence.append({'span': (start, end - start), 'extra_spans': [
                                (literal.pool, 4) for literal in function.literals]})
                        found.append({'width': width, 'height': height, 'x_origin': 0,
                                      'y_origin': 0, 'protocol': 'byte-register',
                                      'evidence': evidence})
                        break
    if not found or any((r['width'], r['height']) != (found[0]['width'], found[0]['height'])
                        for r in found[1:]):
        return None
    found[0]['evidence'] = [e for r in found for e in r['evidence']]
    return found[0]
