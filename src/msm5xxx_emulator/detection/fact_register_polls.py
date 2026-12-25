"""Offline bit/field polls anchored by the register access report."""
from dataclasses import dataclass
from heapq import heappop, heappush

from capstone import arm as a

from .facts import CodeAddress, facts_for
from .fact_register_access_discovery import _in_range
from .register_access_roots import _ACCESS_WIDTHS
from .register_access import RegisterAccess, register_access


@dataclass(frozen=True, slots=True)
class RegisterPoll:
    read: RegisterAccess
    branch: int
    mask: int
    comparison: str
    value: int


def _shift(bits, distance):
    return (bits << distance) & 0xffffffff if distance >= 0 else bits >> -distance


@dataclass(frozen=True, slots=True)
class _Field:
    # Mask in the current register, displacement from original load bits.
    bits: int
    shift: int = 0

    def test(self, mask):
        return _Field(self.bits & mask, self.shift)


def _condition(field, compare, carry, cc, taken):
    """Translate a branch outcome into a predicate on the unshifted load."""
    if cc in (a.ARM_CC_HS, a.ARM_CC_LO) and carry is not None:
        field = carry
        cc = a.ARM_CC_NE if cc == a.ARM_CC_HS else a.ARM_CC_EQ
        compare = 0
    elif cc in (a.ARM_CC_MI, a.ARM_CC_PL) and field and compare == 0:
        field = field.test(1 << 31)
        cc = a.ARM_CC_NE if cc == a.ARM_CC_MI else a.ARM_CC_EQ
    if not field or not field.bits or compare is None or compare < 0:
        return None
    mask = _shift(field.bits, -field.shift)
    value = _shift(compare, -field.shift)
    if cc in (a.ARM_CC_EQ, a.ARM_CC_NE) and not compare & ~field.bits:
        equal = (cc == a.ARM_CC_EQ) == taken
        if not equal and mask.bit_count() == 1:
            return mask, '==', value ^ mask
        return mask, '==' if equal else '!=', value
    if cc in (a.ARM_CC_HS, a.ARM_CC_LO, a.ARM_CC_HI, a.ARM_CC_LS):
        threshold = compare + (cc in (a.ARM_CC_HI, a.ARM_CC_LS))
        if 0 < threshold <= field.bits and _shift(_shift(threshold, -field.shift), field.shift) == threshold:
            above = (cc in (a.ARM_CC_HS, a.ARM_CC_HI)) == taken
            return mask, '>=' if above else '<', _shift(threshold, -field.shift)
    return None


def _retries(facts, read, branch, start):
    """Follow direct control flow, including timeout and watchdog paths."""
    # Prefer the innermost retry. Both outcomes can reach the same load
    # when a driver polls once per byte in an outer transfer loop.
    pending = [(-min(start, read.pc, branch), start)]
    seen = set()
    # shortcut: local loops only, widen for out-of-line retry paths.
    while pending and len(seen) < 96:
        low, at = heappop(pending)
        if at == read.pc:
            return -low
        if at in seen or abs(at - read.pc) > 256:
            continue
        seen.add(at)
        ins = facts.decode(CodeAddress(at, read.isa))
        if ins is None:
            continue
        if ins.id == a.ARM_INS_B:
            target = ins.operands[0].imm
            heappush(pending, (max(low, -target), target))
            if ins.cc == a.ARM_CC_AL:
                continue
        elif ins.id not in (a.ARM_INS_BL, a.ARM_INS_BLX) and (
                ins.id == a.ARM_INS_BX or a.ARM_REG_PC in ins.regs_access()[1]):
            continue
        heappush(pending, (low, at + ins.size))
    return -1


def _shared_retry(facts, isa, at, target):
    """Two successive tests can branch to the very same retry label."""
    for _ in range(8):
        ins = facts.decode(CodeAddress(at, isa))
        if ins is None:
            break
        if ins.id == a.ARM_INS_B:
            return ins.cc != a.ARM_CC_AL and ins.operands[0].imm == target
        if a.ARM_REG_PC in ins.regs_access()[1]:
            break
        at += ins.size
    return False


def _local_constant(facts, pc, reg):
    """A mask can be loaded just before the retry label."""
    step = 2 if pc.isa == 'thumb' else 4
    for distance in range(step, 9 * step, step):
        if distance > pc.address:
            break
        prev = CodeAddress(pc.address - distance, pc.isa)
        ins = facts.decode(prev)
        if (ins is None or ins.size != step or ins.cc != a.ARM_CC_AL or
                ins.id in (a.ARM_INS_B, a.ARM_INS_BL, a.ARM_INS_BLX, a.ARM_INS_BX)):
            break
        writes = ins.regs_access()[1]
        if a.ARM_REG_PC in writes:
            break
        if reg in writes:
            if ins.id in (a.ARM_INS_MOV, a.ARM_INS_MOVS) and ins.operands[1].type == a.ARM_OP_IMM:
                return ins.operands[1].imm & 0xffffffff
            literal = facts.literal(prev, instruction=ins)
            return literal.value if literal else None
    return None


def _polls(facts, read):
    first = facts.decode(CodeAddress(read.pc, read.isa))
    if first is None or first.cc != a.ARM_CC_AL:
        return
    values = {first.operands[0].reg: _Field((1 << (8 * read.width)) - 1)}
    field = carry = compare = None
    at = read.pc + first.size
    visited = {read.pc}
    # shortcut: straight-line flag producers, extend for interprocedural tests.
    for _ in range(32):
        if at in visited or abs(at - read.pc) > 256:
            return
        visited.add(at)
        pc = CodeAddress(at, read.isa)
        ins = facts.decode(pc)
        if ins is None:
            return
        at += ins.size
        ops = ins.operands
        if ins.id == a.ARM_INS_B and ins.cc == a.ARM_CC_AL:
            # Optimizers share a test above the load with the first iteration.
            at = ops[0].imm
            continue
        if ins.id == a.ARM_INS_B:
            target = ops[0].imm
            if field or carry:
                jump = _retries(facts, read, pc.address, target)
                fall = _retries(facts, read, pc.address, at)
                if (jump == fall != -1 and target <= read.pc <= pc.address and
                        _shared_retry(facts, read.isa, at, target)):
                    # The fallthrough clears this test, independently of
                    # whether the following field also permits progress.
                    fall = -1
                if jump != fall:
                    test = _condition(field, compare, carry, ins.cc, fall > jump)
                    if test:
                        yield RegisterPoll(read, pc.address, *test)
                    # A following test may use another bit from the same
                    # sample. Stay on the retry path past an early return.
                    if jump > fall:
                        at = target
                elif jump == -1:
                    return
            continue
        if ins.cc != a.ARM_CC_AL or ins.id in (a.ARM_INS_BL, a.ARM_INS_BLX, a.ARM_INS_BX):
            return
        writes = ins.regs_access()[1]
        if a.ARM_REG_PC in writes:
            return
        args = [op.imm & 0xffffffff if op.type == a.ARM_OP_IMM else
                values.get(op.reg) if op.type == a.ARM_OP_REG and not op.shift.type
                else None for op in ops]
        if ins.id in (a.ARM_INS_TST, a.ARM_INS_AND, a.ARM_INS_CMP, a.ARM_INS_BIC):
            for index in (-2, -1):
                op = ops[index]
                if (args[index] is None and op.type == a.ARM_OP_REG and not op.shift.type
                        and isinstance(args[-3 - index], _Field)):
                    args[index] = _local_constant(facts, pc, op.reg)
        result = shifted_out = None
        rhs = 0
        if ins.id in (a.ARM_INS_MOV, a.ARM_INS_MOVS):
            result = args[1]
        elif ins.id == a.ARM_INS_LDR:
            literal = facts.literal(pc, instruction=ins)
            if literal:
                result = literal.value
        elif ins.id in (a.ARM_INS_LSL, a.ARM_INS_LSR, a.ARM_INS_ASR):
            src, amount = args[-2:]
            if isinstance(amount, int) and 0 < amount <= 32:
                distance = amount if ins.id == a.ARM_INS_LSL else -amount
                if isinstance(src, _Field):
                    bit = 32 - amount if distance > 0 else amount - 1
                    shifted_out = src.test(1 << bit)
                    result = _Field(_shift(src.bits, distance), src.shift + distance)
                elif isinstance(src, int):
                    result = _shift(src, distance)
        elif ins.id in (a.ARM_INS_AND, a.ARM_INS_TST, a.ARM_INS_BIC):
            left, right = args[-2:]
            if isinstance(right, _Field) and ins.id != a.ARM_INS_BIC:
                left, right = right, left
            if isinstance(left, _Field):
                if isinstance(right, int):
                    result = left.test(~right if ins.id == a.ARM_INS_BIC else right)
                elif left == right:
                    result = left
        elif ins.id in (a.ARM_INS_CMP, a.ARM_INS_SUB, a.ARM_INS_ADD):
            left, right = args[-2:]
            if isinstance(left, _Field) and isinstance(right, int):
                result, rhs = left, right if ins.id != a.ARM_INS_ADD else -right
        if ins.update_flags:
            field = result if isinstance(result, _Field) else None
            compare, carry = rhs, shifted_out
        for reg in writes:
            values.pop(reg, None)
        if (result is not None and not rhs and ops[0].reg in writes and
                ins.id not in (a.ARM_INS_TST, a.ARM_INS_CMP)):
            values[ops[0].reg] = result
        if not field and not any(isinstance(v, _Field) for v in values.values()):
            return


def _reads(facts, accesses):
    # A conditional exit can terminate a discovery root before a second
    # poll using the same unmodified base. Follow only its fallthrough.
    reads = {(r.pc, r.isa, r.address): r for r in accesses if r.operation == 'read'}
    for access in accesses:
        ins = facts.decode(CodeAddress(access.pc, access.isa))
        if not ins or ins.writeback or len(ins.operands) != 2:
            continue
        mem = ins.operands[1]
        if mem.type != a.ARM_OP_MEM or mem.mem.index or mem.mem.base == a.ARM_REG_PC:
            continue
        base = mem.mem.base
        for _ in range(24):
            if base in ins.regs_access()[1]:
                break
            at = ins.address + ins.size
            ins = facts.decode(CodeAddress(at, access.isa))
            if ins is None or ins.id in (a.ARM_INS_BL, a.ARM_INS_BLX, a.ARM_INS_BX):
                break
            if ins.id == a.ARM_INS_B and ins.cc != a.ARM_CC_AL:
                continue
            if a.ARM_REG_PC in ins.regs_access()[1]:
                break
            if ins.id not in _ACCESS_WIDTHS or len(ins.operands) != 2 or ins.writeback:
                continue
            src = ins.operands[1]
            if src.type != a.ARM_OP_MEM or src.mem.base != base or src.mem.index:
                continue
            address = access.address - mem.mem.disp + src.mem.disp
            width = _ACCESS_WIDTHS[ins.id]
            if ins.mnemonic.startswith('ldr') and _in_range(address, width):
                key = at, access.isa, address
                if key in reads:
                    break
                reads[key] = RegisterAccess(*key, width, 'read')
    return reads.values()


def register_polls(image: bytes, accesses=None) -> tuple[RegisterPoll, ...]:
    """Return local exit predicates, without assuming the loops are reachable."""
    facts = facts_for(image)
    if accesses is None:
        accesses = register_access(image)
    return tuple(poll for read in _reads(facts, accesses)
                 for poll in _polls(facts, read))
