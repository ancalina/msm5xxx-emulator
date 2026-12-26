"""Recognize a packed-window LCD writer in code loaded by the NAND reset path."""
from __future__ import annotations

import struct

from capstone import arm as a

from msm5xxx_emulator.detection.facts import CodeAddress, facts_for
from ...fact_sequences import function_instruction_at, match_function_sequence

REQUIRES = {'loaded_stage': ('storage.boot_nand_probe', 'loaded_stage')}


def _callbacks(facts, stage):
    vector = facts.decode(CodeAddress(0, 'arm'))
    if not vector or vector.id != a.ARM_INS_B or vector.cc != a.ARM_CC_AL:
        return
    entry = CodeAddress(vector.operands[0].imm, 'arm')
    if not 0 <= entry.address < len(stage):
        return
    boot = facts.function(entry, budget=256)
    for literal in boot.literals:
        pc = literal.instruction.address
        loop = match_function_sequence(facts, boot, pc + 4,
                                       'ldr r0, [r4], #4;cmp r0, #0;beq')
        call = match_function_sequence(facts, boot, pc + 16,
                                       'msr cpsr_c, #0xd2;mov lr, r4;msr cpsr_c, #0xd3;blx r0')
        if (literal.register != a.ARM_REG_R4 or not loop or not call
                or literal.value % 4 or loop[-1].operands[0].imm <= call[-1].address
                or not any(target <= call[-1].address < source
                           for source, target in boot.back_edges)):
            continue
        targets = []
        for offset in range(literal.value, min(len(stage) - 3, literal.value + 128), 4):
            target, = struct.unpack_from('<I', stage, offset)
            if target == 0:
                if targets:
                    yield tuple(targets)
                break
            if target >= len(stage) or (not target & 1 and target % 4):
                break
            targets.append(CodeAddress(target & ~1, 'thumb' if target & 1 else 'arm'))


def _asset(stage, address, width, height):
    if type(address) is not int or address & 1 or not 0 <= address <= len(stage) - 6:
        return False
    if tuple(v & 0x7fff for v in struct.unpack_from('<HH', stage, address)) != (width, height):
        return False
    offset, pixels = address + 4, 0
    while pixels < width * height and offset + 2 <= len(stage):
        token, = struct.unpack_from('<H', stage, offset)
        run = token & 0x7fff
        if not run or pixels + run > width * height:
            return False
        offset += 2 + (2 if token & 0x8000 else 2 * run)
        pixels += run
    return pixels == width * height and offset <= len(stage)


def _writes(body, ports):
    return [use for use in body.accesses if use.operation == 'write' and use.width == 2
            and use.predicate == a.ARM_CC_AL and use.address in ports]


def _cursor(facts, address, ports):
    for x, y in ((1, 2), (4, 8)):
        body = facts.function(address, budget=48,
                              initial_registers={a.ARM_REG_R0: x, a.ARM_REG_R1: y})
        writes = _writes(body, ports)
        if (not body.complete or body.truncated or body.unresolved or body.calls
                or [(v.address, v.value) for v in writes] !=
                [(ports[0], 0x21), (ports[1], x | y << 8)]):
            return False
    return True


def _panel(facts, stage, root):
    main = facts.function(root, budget=768, initial_memory=True)
    if not main.complete or main.truncated or main.unresolved:
        return
    sites = sorted(main.call_sites, key=lambda item: item.site.address)
    for index, site in enumerate(sites):
        init = facts.function(site.target, budget=512, initial_memory=True)
        if not init.complete or init.truncated or init.unresolved:
            continue
        writes = [u for u in init.accesses if u.operation == 'write' and u.width == 2
                  and u.predicate == a.ARM_CC_AL]
        for pos in range(len(writes) - 3):
            x, dx, y, dy = writes[pos:pos + 4]
            ports = (x.address, dx.address)
            if ((x.value, y.value, y.address, dy.address) != (0x44, 0x45, ports[0], ports[1])
                    or type(ports[0]) is not int or type(ports[1]) is not int
                    or ports != (0x30000000, 0x30000080)
                    or type(dx.value) is not int or type(dy.value) is not int):
                continue
            x0, x1, y0, y1 = dx.value & 255, dx.value >> 8, dy.value & 255, dy.value >> 8
            width, height = x1 - x0 + 1, y1 - y0 + 1
            if x0 or y0 or not 2 <= width <= 256 or not 2 <= height <= 256:
                continue
            for clear_site in init.call_sites:
                if not init.dominates(dy.instruction, clear_site.site):
                    continue
                clear = facts.function(clear_site.target, budget=128, initial_memory=True)
                if not clear.complete or clear.truncated or clear.unresolved or len(clear.call_sites) != 1:
                    continue
                call = clear.call_sites[0]
                args = dict(call.registers)
                if tuple(args.get(r) for r in (a.ARM_REG_R0, a.ARM_REG_R1, a.ARM_REG_R2, a.ARM_REG_R3)) != (x0, y0, x1, y1):
                    continue
                cw = _writes(clear, ports)
                if (len(cw) != 2 or (cw[0].address, cw[0].value, cw[1].address) != (ports[0], 0x22, ports[1])
                        or not clear.dominates(call.site, cw[0].instruction)
                        or not clear.dominates(cw[0].instruction, cw[1].instruction)
                        or not any(dst <= cw[1].instruction.address <= src for src, dst in clear.back_edges)
                        or not _cursor(facts, call.target, ports)):
                    continue
                for blit_site in sites[index + 1:]:
                    if not main.dominates(site.site, blit_site.site):
                        continue
                    args = dict(blit_site.registers)
                    if (args.get(a.ARM_REG_R0), args.get(a.ARM_REG_R1)) != (x0, y0) or not _asset(stage, args.get(a.ARM_REG_R2), width, height):
                        continue
                    blit = facts.function(blit_site.target, budget=320, initial_memory=True)
                    calls = [c for c in blit.call_sites if c.target == call.target]
                    bw = _writes(blit, ports)
                    if (not blit.complete or blit.truncated or blit.unresolved or len(calls) != 1 or len(bw) != 2
                            or (bw[0].address, bw[0].value, bw[1].address) != (ports[0], 0x22, ports[1])
                            or not blit.dominates(calls[0].site, bw[0].instruction)
                            or not blit.dominates(bw[0].instruction, bw[1].instruction)
                            or not any(dst <= bw[1].instruction.address <= src for src, dst in blit.back_edges)):
                        continue
                    load = function_instruction_at(facts, blit, bw[1].instruction.address - 2)
                    store = facts.decode(bw[1].instruction)
                    if load and load.id == a.ARM_INS_LDRH and store.operands[0].reg == load.operands[0].reg:
                        yield width, height, ports


def find_nand_indexed44(image, profile=None):
    stage_result = loaded_stage(image, profile)
    if stage_result is None:
        return None
    stage, evidence = stage_result
    facts = facts_for(stage)
    found = [(w, h, ports) for roots in _callbacks(facts, stage) for root in roots
             for w, h, ports in _panel(facts, stage, root)]
    if len(found) != 1:
        return None
    width, height, (command, data) = found[0]
    return dict(protocol='indexed44-rgb565', width=width, height=height,
                x_origin=0, y_origin=0, command_port=command, data_port=data,
                evidence=evidence)
