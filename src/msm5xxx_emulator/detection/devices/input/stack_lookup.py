"""Source-proved local lookup-table copies in a scanner's fixed stack frame."""
from capstone import arm as a
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for
from msm5xxx_emulator.detection.startup_aligned_copy import bounded_copy_evidence

FRAME_SP = 0xffff0000


def stack_lookup_tables(image, entry, loop):
    facts = facts_for(image)
    push, sub = (facts.decode(CodeAddress(entry + offset)) for offset in (0, 2))
    if (push is None or push.id != a.ARM_INS_PUSH or push.size != 2
            or any(op.type != a.ARM_OP_REG for op in push.operands)
            or a.ARM_REG_LR not in [op.reg for op in push.operands]
            or sub is None or sub.id != a.ARM_INS_SUB or sub.size != 2
            or len(sub.operands) != 2 or sub.operands[0].type != a.ARM_OP_REG
            or sub.operands[0].reg != a.ARM_REG_SP
            or sub.operands[1].type != a.ARM_OP_IMM):
        return None
    frame = sub.operands[1].imm
    if not 4 <= frame <= 0xfc or frame & 3:
        return None
    initial_sp = FRAME_SP + frame + 4 * len(push.operands)
    function = facts.function(CodeAddress(entry), budget=2048,
        initial_registers={a.ARM_REG_SP: initial_sp}, symbolic_registers={})
    if not function.complete or function.unresolved:
        return None
    tables, evidence = [], {(entry, 4)}
    registers = {a.ARM_REG_SP: FRAME_SP}
    pc = entry + 4
    # shortcut: fixed unconditional table-copy prologues only; extend when a
    # conditional/local-copy setup has its own source and frame proof.
    while pc < min(entry + 0x40, loop):
        site = CodeAddress(pc)
        ins = facts.decode(site)
        if ins is None or site not in function.instructions:
            return None
        if ins.id == a.ARM_INS_BL:
            args = [registers.get(register)
                    for register in (a.ARM_REG_R0, a.ARM_REG_R1, a.ARM_REG_R2)]
            if any(type(value) is not int for value in args):
                return None
            destination, source, size = args
            if (not 0 < size <= frame or not 0 <= source <= len(image) - size
                    or not FRAME_SP <= destination <= FRAME_SP + frame - size
                    or any(destination < FRAME_SP + off + length
                           and FRAME_SP + off < destination + size
                           for off, _src, length in tables)
                    or not function.dominates(site, CodeAddress(loop))):
                return None
            target = facts.thumb_call_target(pc)
            if target is None:
                return None
            leaf = facts.function(CodeAddress(target), budget=256,
                                  initial_registers={}, symbolic_registers={})
            if not leaf.complete or leaf.unresolved or not leaf.instructions:
                return None
            extent = max(at.address + facts.decode(at).size for at in leaf.instructions) - target
            proof = bounded_copy_evidence(image, target | 1, source, destination, size,
                code_start=target, code_size=extent, stack_pointer=FRAME_SP)
            if proof is None:
                return None
            tables.append((destination - FRAME_SP, source, size))
            evidence.update(proof['code_spans']); evidence.add((source, size))
            for register in (a.ARM_REG_R0, a.ARM_REG_R1, a.ARM_REG_R2, a.ARM_REG_R3, a.ARM_REG_R12):
                registers.pop(register, None)
        elif (ins.id not in (a.ARM_INS_LDR, a.ARM_INS_MOV, a.ARM_INS_ADD)
              or a.ARM_REG_SP in ins.regs_access()[1]):
            break
        elif ins.id == a.ARM_INS_LDR:
            literal = facts.literal(site)
            if literal is None:
                break
            evidence.add((literal.pool, 4))
            registers[ins.operands[0].reg] = literal.value
        else:
            if (len(ins.operands) not in (2, 3)
                    or ins.operands[0].type != a.ARM_OP_REG
                    or any(op.shift.type or op.subtracted for op in ins.operands)):
                return None
            values = [op.imm if op.type == a.ARM_OP_IMM else
                      registers.get(op.reg) if op.type == a.ARM_OP_REG else None
                      for op in ins.operands[1:]]
            if any(type(value) is not int for value in values):
                return None
            if ins.id == a.ARM_INS_MOV and len(values) == 1:
                value = values[0]
            elif ins.id == a.ARM_INS_ADD and len(values) == 2:
                value = sum(values)
            else:
                return None
            registers[ins.operands[0].reg] = value
        evidence.add((pc, ins.size))
        pc += ins.size
        if len(tables) == 2:
            return tuple(tables), tuple(sorted(evidence))
    return None
