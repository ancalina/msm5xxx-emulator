from msm5xxx_emulator.core.board_inputs import BoardStatusInput
from capstone import arm

from msm5xxx_emulator.detection.facts import facts_for, CodeAddress


def unique(facts, region, site, reg):
    defs = facts.reaching_definitions(region, site, reg)
    return defs[0] if defs and len(defs) == 1 and defs[0] is not None else None


def comparison(facts, region, site, base):
    ins = facts.decode(site)
    if (not ins or ins.id != arm.ARM_INS_CMP or len(ins.operands) != 2 or
            ins.operands[0].type != arm.ARM_OP_REG or
            ins.operands[1].type != arm.ARM_OP_IMM):
        return None
    value = ins.operands[1].imm
    at = unique(facts, region, site, ins.operands[0].reg)
    shift = None
    for kind in (arm.ARM_INS_LSR, arm.ARM_INS_LSL):
        ins = facts.decode(at) if at else None
        if (not ins or ins.id != kind or len(ins.operands) != 3 or
                ins.operands[1].type != arm.ARM_OP_REG or
                ins.operands[2].type != arm.ARM_OP_IMM):
            return None
        amount = ins.operands[2].imm
        if not 16 <= amount < 32 or (shift is not None and shift != amount):
            return None
        shift = amount
        at = unique(facts, region, at, ins.operands[1].reg)
    mask = (1 << (32 - shift)) - 1
    if (value < 0 or value > mask or not at or
            not any(a.instruction == at and a.operation == 'read' and
                    a.width == 2 and a.address == base + 12
                    for a in region.accesses)):
        return None
    return mask, value


def mask_returns_zero(facts, region, site):
    branch = facts.decode(CodeAddress(site.address + 2, site.isa, site.phase, site.bank))
    if (not branch or branch.id != arm.ARM_INS_B or
            branch.cc not in (arm.ARM_CC_EQ, arm.ARM_CC_NE)):
        return False
    if not branch.operands or branch.operands[0].type != arm.ARM_OP_IMM:
        return False
    pc = branch.operands[0].imm if branch.cc == arm.ARM_CC_EQ else site.address + 4
    zero = False
    popped = set()
    # shortcut: return paths are limited to five instructions; widen for a proved longer path.
    for _ in range(5):
        at = CodeAddress(pc, site.isa, site.phase, site.bank)
        ins = facts.decode(at)
        if not ins:
            return False
        if (ins.id == arm.ARM_INS_MOV and len(ins.operands) == 2 and
                ins.operands[0].type == arm.ARM_OP_REG and
                ins.operands[0].reg == arm.ARM_REG_R0):
            source = ins.operands[1]
            if source.type == arm.ARM_OP_IMM:
                zero = source.imm == 0
            elif source.type == arm.ARM_OP_REG:
                value = facts.register_value(region, at, source.reg)
                zero = value is not None and value.kind == 'const' and value.value == 0
            else:
                return False
        elif (ins.id == arm.ARM_INS_ADD and len(ins.operands) == 3 and
              ins.operands[0].type == arm.ARM_OP_REG and
              ins.operands[0].reg == arm.ARM_REG_R0 and
              ins.operands[1].type == arm.ARM_OP_REG and
              ins.operands[2].type == arm.ARM_OP_IMM and ins.operands[2].imm == 0):
            value = facts.register_value(region, at, ins.operands[1].reg)
            zero = value is not None and value.kind == 'const' and value.value == 0
        elif (ins.id == arm.ARM_INS_B and ins.cc == arm.ARM_CC_AL and
              ins.operands and ins.operands[0].type == arm.ARM_OP_IMM):
            pc = ins.operands[0].imm
            continue
        elif ins.id == arm.ARM_INS_POP:
            popped = {op.reg for op in ins.operands if op.type == arm.ARM_OP_REG}
            if arm.ARM_REG_PC in popped:
                return zero
        elif (ins.id == arm.ARM_INS_BX and ins.operands and
              ins.operands[0].type == arm.ARM_OP_REG):
            return zero and ins.operands[0].reg in popped | {arm.ARM_REG_LR}
        else:
            return False
        pc += ins.size
    return False


def detect_gpio_board(image):
    facts = facts_for(image)
    matches = set()
    for base in (0x03000660, 0x03000720):
        for ref in facts.literal_references(base):
            if ref.instruction.isa != 'thumb':
                continue
            # shortcut: flow is limited to 256 instructions; widen for a proved longer path.
            region = facts.function(ref.instruction, budget=256)
            if not region.complete or region.truncated:
                continue
            if not all(any(a.operation == 'write' and a.width == 2 and
                           a.address == base + off for a in region.accesses)
                       for off in (8, 20)):
                continue
            pairs = {v for site in region.instructions
                     if (v := comparison(facts, region, site, base)) is not None}
            for mask in {m for m, _ in pairs}:
                values = {v for m, v in pairs if m == mask}
                if (mask in values and len(values - {0, mask}) >= 2 and
                        any(comparison(facts, region, site, base) == (mask, mask) and
                            mask_returns_zero(facts, region, site)
                            for site in region.instructions)):
                    matches.add(BoardStatusInput(base + 12, mask, mask, "pad", "pad comparison and zero return"))
    return next(iter(matches)) if len(matches) == 1 else None
