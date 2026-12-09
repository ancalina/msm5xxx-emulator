"""Find pair-addressed 12-bit pixels from a full-window byte writer."""
import struct

from capstone import arm as a

from msm5xxx_emulator.detection.facts import CodeAddress, facts_for


def find_packed_pair(image):
    facts = facts_for(image)
    sites = set()
    for register in range(8):
        for site in facts.string_candidates(struct.pack('<H', 0x2075 | register << 8)):
            if site & 1 or not any(struct.pack('<H', 0x2015 | other << 8)
                                   in image[site + 2:site + 64] for other in range(8)):
                continue
            sites.add(site)
    if not sites:
        return None
    calls = facts.call_candidates()
    targets = {target for _, target in calls}
    entries = {target for site in sites for target in range(max(0, site - 30), site + 1, 2)
               if target in targets}
    producers = {target for site in sites for target in range(max(0, site - 126), site + 1, 2)
                 if target in targets}
    found = []
    for entry in entries:
        body = facts.function(CodeAddress(entry, 'thumb'), budget=256)
        if not body.complete or body.unresolved or body.truncated:
            continue
        writes = sorted((u for u in body.accesses if u.operation == 'write' and u.width == 1
                         and u.address in (0x1c000000, 0x1c000002)),
                        key=lambda u: u.instruction.address)
        for i in range(len(writes) - 7):
            head = writes[i:i + 7]
            if ([u.address for u in head] != [0x1c000000, 0x1c000002, 0x1c000002,
                                             0x1c000000, 0x1c000002, 0x1c000002, 0x1c000000]
                    or [head[j].value for j in (0, 1, 3, 4, 6)] != [0x75, 0, 0x15, 0, 0x5c]
                    or type(head[2].value) is not int or type(head[5].value) is not int):
                continue
            height, cells = head[2].value + 1, head[5].value + 1
            width = cells * 2
            if not 64 <= width <= 320 or not 64 <= height <= 255:
                continue
            pixels = [u for u in writes[i + 7:] if u.address == 0x1c000002 and u.value is None]
            for pixel in pixels:
                for branch, target in body.back_edges:
                    if not target <= pixel.instruction.address <= branch:
                        continue
                    pc = CodeAddress(branch - 2, 'thumb')
                    ins = facts.decode(pc)
                    if (ins is None or ins.id != a.ARM_INS_CMP or len(ins.operands) != 2
                            or ins.operands[1].type != a.ARM_OP_REG
                            or facts.register_value(body, pc, ins.operands[1].reg).value != cells * height * 3):
                        continue
                    producer = None
                    for candidate in producers:
                        partial = facts.function(CodeAddress(candidate, 'thumb'), budget=256)
                        if not partial.complete or partial.unresolved or partial.truncated:
                            continue
                        instructions = [facts.decode(pc) for pc in partial.instructions]
                        halves = [op for op in instructions if op is not None
                                  and op.id == a.ARM_INS_LSR
                                  and op.operands and op.operands[-1].type == a.ARM_OP_IMM
                                  and op.operands[-1].imm == 1]
                        strides = [op for op in instructions if op is not None
                                   and op.id in (a.ARM_INS_MOV, a.ARM_INS_MOVS)
                                   and len(op.operands) == 2 and op.operands[1].type == a.ARM_OP_IMM
                                   and op.operands[1].imm == width * 3 // 2]
                        commands = {u.value for u in partial.accesses if u.operation == 'write'
                                    and u.address == 0x1c000000 and u.width == 1}
                        if len(halves) >= 2 and strides and {0x75, 0x15, 0x5c} <= commands:
                            producer = (candidate, partial)
                            break
                    if producer is None:
                        continue
                    end = max(pc.address + facts.decode(pc).size for pc in body.instructions)
                    producer_end = max(pc.address + facts.decode(pc).size for pc in producer[1].instructions)
                    found.append({'width': width, 'height': height,
                                  'evidence': [{'span': (entry, end - entry),
                                                'extra_spans': [(literal.pool, 4)
                                                                for literal in body.literals]},
                                               {'span': (producer[0], producer_end - producer[0]),
                                                'extra_spans': [(literal.pool, 4)
                                                                for literal in producer[1].literals]}]})
    if not found or any((r['width'], r['height']) != (found[0]['width'], found[0]['height'])
                        for r in found[1:]):
        return None
    found[0]['evidence'] = [e for result in found for e in result['evidence']]
    return found[0]
