"""Read a main-panel descriptor used by a matching raster producer."""
import struct

from capstone import arm as a

from msm5xxx_emulator.detection.arm import _thumb_function_start
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for


def find_main_panel_descriptor(image):
    facts = facts_for(image)
    found = []
    marker = struct.pack('<2H', 0xab00, 0x80d9)
    for site in facts.string_candidates(marker):
        start = site - 6
        if start < 0 or start & 1 or site + 10 > len(image):
            continue
        before, conditional, width_op, _, _, height_op, store_height, after = struct.unpack_from('<8H', image, start)
        if (before != 0x2900 or conditional & 0xff00 != 0xd100
                or width_op & 0xff00 != 0x2100 or height_op & 0xff00 != 0x2100
                or store_height != 0x8119 or after != 0x2a01
                or start + 2 + 4 + (((conditional & 255) ^ 128) - 128) * 2 != start + 14):
            continue
        width, height = width_op & 255, height_op & 255
        if not 64 <= width <= 255 or not 64 <= height <= 255:
            continue
        entry = _thumb_function_start(image, site)
        if entry is None:
            continue
        body = facts.function(CodeAddress(entry, 'thumb'), budget=256)
        if (not body.complete or body.unresolved or body.truncated
                or CodeAddress(site, 'thumb') not in body.instructions or len(body.calls) != 1):
            continue
        copy_site = body.calls[0][0].address
        if copy_site < 4 or image[copy_site - 4:copy_site] != struct.pack('<2H', 0x4669, 0x220a):
            continue
        callers = (site for instruction in (0x4668, 0xa800)
                   for site in facts.string_candidates(struct.pack('<2H', 0x2100, instruction)))
        for call in callers:
            if call & 1 or facts.thumb_call_target(call + 4) != entry:
                continue
            caller_entry = _thumb_function_start(image, call)
            if caller_entry is None:
                continue
            caller = facts.function(CodeAddress(caller_entry, 'thumb'), budget=512)
            if not caller.complete or caller.unresolved or caller.truncated:
                continue
            instructions = [facts.decode(pc) for pc in caller.instructions]
            immediates = {ins.operands[1].imm for ins in instructions
                          if ins is not None and ins.id in (a.ARM_INS_MOV, a.ARM_INS_MOVS)
                          and len(ins.operands) == 2 and ins.operands[1].type == a.ARM_OP_IMM}
            width_loops = [(branch, target) for branch, target in caller.back_edges
                           if (ins := facts.decode(CodeAddress(branch - 2, 'thumb'))) is not None
                           and ins.id == a.ARM_INS_CMP and len(ins.operands) == 2
                           and ins.operands[1].type == a.ARM_OP_IMM and ins.operands[1].imm == width]
            if (width_loops and height in immediates and len(caller.back_edges) >= 2
                    and any(target <= pc.address <= branch
                            and (ins := facts.decode(pc)) is not None and ins.id == a.ARM_INS_STRH
                            for branch, target in width_loops for pc in caller.instructions)):
                found.append((width, height))
    return found[0] if len(found) == 1 else None
