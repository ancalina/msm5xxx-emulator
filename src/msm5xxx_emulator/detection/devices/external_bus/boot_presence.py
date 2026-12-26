"""Evidence for a reset-linked inactive external boot interface."""
from __future__ import annotations

from capstone import arm as a

from msm5xxx_emulator.detection.facts import CodeAddress, facts_for
from msm5xxx_emulator.detection.values import SymbolicValue
from .boot_download import _supervisor_entry
from .observations import _reset_called, _reset_helper_source_spans
from msm5xxx_emulator.detection.signatures import find_all


def find_boot_presence(image: bytes):
    """Find the reset-linked external boot inputs."""
    facts = facts_for(image)
    for target in _reset_called(image) or ():
        if not target & 1:
            continue
        function = facts.function(CodeAddress(target & ~1), budget=1024)
        if not function.complete or function.unresolved or function.truncated:
            continue
        released = _released_service_strap(facts, function, image, target)
        if released is not None:
            return released
        writes = [use for use in function.accesses if use.operation == 'write'
                  and use.address == 0x09000000 and use.width in (2, 4)
                  and use.predicate == a.ARM_CC_AL]
        halfword_setup = {0xe040, 0x2000} <= {use.value for use in writes if use.width == 2}
        if not halfword_setup and not any(use.width == 4 for use in writes):
            continue
        for read in function.accesses:
            if (read.operation, read.address, read.width) != ('read', 0x09000070, 2):
                continue
            at = read.instruction.address
            code = [facts.decode(CodeAddress(at + offset)) for offset in (0, 2, 4, 6, 8)]
            if any(ins is None or ins.size != 2 for ins in code):
                continue
            read_ins, left, right, compare, branch = code
            register = read_ins.operands[0].reg
            if (left.id != a.ARM_INS_LSL or right.id != a.ARM_INS_LSR
                    or any(len(ins.operands) != 3 or ins.operands[0].reg != register
                           or ins.operands[1].reg != register
                           or ins.operands[2].type != a.ARM_OP_IMM or ins.operands[2].imm != 27
                           for ins in (left, right))
                    or compare.id != a.ARM_INS_CMP or compare.operands[0].reg != register
                    or compare.operands[1].type != a.ARM_OP_IMM or compare.operands[1].imm != 0x1f
                    or branch.id != a.ARM_INS_B or branch.cc != a.ARM_CC_EQ
                    or branch.operands[0].type != a.ARM_OP_IMM):
                continue
            skip = CodeAddress(branch.operands[0].imm, 'thumb')
            absent = facts.function(skip, budget=32)
            returns = [pc for pc in absent.instructions if _is_return(facts.decode(pc))]
            if not returns:
                scratch_return = _scratch_pop_return(facts, function, absent)
                if scratch_return is not None:
                    returns = [scratch_return]
            if (not absent.complete or absent.unresolved or absent.truncated
                    or absent.calls or absent.accesses or not returns
                    or any(facts.register_value(absent, pc, a.ARM_REG_R0, follow_stack=True)
                           != SymbolicValue.const(0) for pc in returns)):
                continue
            if not any(function.dominates(use.instruction, read.instruction)
                       and (use.width == 4 or halfword_setup and use.value == 0xe040)
                       for use in writes):
                continue
            if halfword_setup and not any(use.value == 0x2000 and use.instruction.address > at for use in writes):
                continue
            first = min(pc.address for pc in (*function.instructions, *absent.instructions))
            end = max(pc.address + facts.decode(pc).size
                      for pc in (*function.instructions, *absent.instructions))
            return {'value': 0x1f, 'read_mask': 0x1f, 'sites': [{
                'at': at, 'branch': at + 8,
                'span': [first, end - first], 'extra_spans': [
                    *[[literal.pool, 4] for literal in (*function.literals, *absent.literals)],
                    *_reset_helper_source_spans(image, target)]}]}
    return None


def _released_service_strap(facts, function, image, reset_target):
    """Recognize a reset-linked external service strap that skips a supervisor call."""
    setup = [use for use in function.accesses
             if use.operation == 'write' and use.address == 0x09000000
             and use.width in (2, 4) and use.predicate == a.ARM_CC_AL]
    for read in function.accesses:
        if (read.operation, read.address, read.width) != ('read', 0x09000070, 1):
            continue
        at = read.instruction.address
        load = facts.decode(read.instruction)
        register = load.operands[0].reg if load and len(load.operands) == 2 else None
        if (load is None or load.id != a.ARM_INS_LDRB or register is None
                or load.operands[1].type != a.ARM_OP_MEM
                or load.operands[1].mem.base != register):
            continue
        shift = facts.decode(CodeAddress(at + 2))
        branch = facts.decode(CodeAddress(at + 4))
        if (shift is None or shift.id != a.ARM_INS_LSL or len(shift.operands) != 3
                or shift.operands[0].reg != register or shift.operands[1].reg != register
                or shift.operands[2].type != a.ARM_OP_IMM or shift.operands[2].imm not in (27, 31)
                or branch is None or branch.id != a.ARM_INS_B or branch.cc != a.ARM_CC_MI
                or len(branch.operands) != 1 or branch.operands[0].type != a.ARM_OP_IMM):
            continue
        if not setup or not any(function.dominates(use.instruction, read.instruction)
                                for use in setup):
            continue
        skip = CodeAddress(branch.operands[0].imm)
        back = facts.decode(skip)
        if (back is None or back.id != a.ARM_INS_B or back.cc != a.ARM_CC_AL
                or back.operands[0].type != a.ARM_OP_IMM
                or back.operands[0].imm >= at):
            continue
        # The low-input path enters the loader just before the loop back edge.
        call = CodeAddress(skip.address - 4)
        target = next((dest for site, dest in function.calls if site == call), None)
        if (target is None or target.isa != 'thumb' or
                not function.dominates(CodeAddress(at + 6), call) or
                _supervisor_entry(image, target.address) is None):
            continue
        dispatch = facts.function(target, budget=128)
        if not dispatch.complete or dispatch.unresolved or dispatch.truncated:
            continue
        site = _source_span(facts, function, 0)
        helper = _source_span(facts, dispatch, 0)
        site['extra_spans'].extend([helper['span'], *helper['extra_spans']])
        site['extra_spans'].extend(_reset_helper_source_spans(image, reset_target))
        mask = 1 << (31 - shift.operands[2].imm)
        return {'value': mask, 'read_mask': mask, 'address': read.address,
                'branch_target': skip.address,
                'sites': [{'at': at, 'branch': at + 4, **site}]}
    return None


def _is_return(ins):
    if ins is None:
        return False
    if (ins.id == a.ARM_INS_BX and ins.operands
            and ins.operands[0].type == a.ARM_OP_REG
            and ins.operands[0].reg == a.ARM_REG_LR):
        return True
    return (ins.id == a.ARM_INS_POP and any(
        operand.type == a.ARM_OP_REG and operand.reg == a.ARM_REG_PC
        for operand in ins.operands))


def _scratch_pop_return(facts, parent, absent):
    """Recognize a zero-return tail that pops saved LR into a scratch reg."""
    instructions = set(absent.instructions)
    if (not absent.complete or absent.unresolved or absent.truncated
            or absent.calls or absent.accesses or not instructions):
        return None
    push = facts.decode(parent.entry)
    if push is None or push.id != a.ARM_INS_PUSH:
        return None
    saved = [operand.reg for operand in push.operands
             if operand.type == a.ARM_OP_REG]
    callee_saved = tuple(range(a.ARM_REG_R4, a.ARM_REG_R11 + 1))
    if (not saved or saved[-1] != a.ARM_REG_LR
            or saved != sorted(saved[:-1]) + [a.ARM_REG_LR]
            or any(reg not in callee_saved for reg in saved[:-1])):
        return None

    def direct_branch(pc):
        ins = facts.decode(pc)
        if (ins is None or ins.id != a.ARM_INS_B or ins.cc != a.ARM_CC_AL
                or len(ins.operands) != 1 or ins.operands[0].type != a.ARM_OP_IMM):
            return None
        return CodeAddress(ins.operands[0].imm, 'thumb',
                           absent.entry.phase, absent.entry.bank)

    zero_pc = direct_branch(absent.entry)
    if zero_pc is None:
        return None
    zero = facts.decode(zero_pc)
    if (zero is None or zero.mnemonic != 'movs' or len(zero.operands) != 2
            or zero.operands[0].type != a.ARM_OP_REG
            or zero.operands[0].reg != a.ARM_REG_R0
            or zero.operands[1].type != a.ARM_OP_IMM
            or zero.operands[1].imm != 0):
        return None
    tail_pc = CodeAddress(zero_pc.address + zero.size, 'thumb',
                          absent.entry.phase, absent.entry.bank)
    epilogue_pc = direct_branch(tail_pc)
    if epilogue_pc is None:
        return None
    first_pop = facts.decode(epilogue_pc)
    if first_pop is None or first_pop.id != a.ARM_INS_POP:
        return None
    popped = [operand.reg for operand in first_pop.operands
              if operand.type == a.ARM_OP_REG]
    if popped != saved[:-1]:
        return None
    scratch_pc = CodeAddress(epilogue_pc.address + first_pop.size, 'thumb',
                             absent.entry.phase, absent.entry.bank)
    scratch_pop = facts.decode(scratch_pc)
    if (scratch_pop is None or scratch_pop.id != a.ARM_INS_POP
            or len(scratch_pop.operands) != 1
            or scratch_pop.operands[0].type != a.ARM_OP_REG):
        return None
    scratch = scratch_pop.operands[0].reg
    if scratch in saved or scratch in (a.ARM_REG_LR, a.ARM_REG_PC, a.ARM_REG_SP):
        return None
    return_pc = CodeAddress(scratch_pc.address + scratch_pop.size, 'thumb',
                            absent.entry.phase, absent.entry.bank)
    bx = facts.decode(return_pc)
    if (bx is None or bx.id != a.ARM_INS_BX or len(bx.operands) != 1
            or bx.operands[0].type != a.ARM_OP_REG
            or bx.operands[0].reg != scratch):
        return None
    if instructions != {absent.entry, zero_pc, tail_pc, epilogue_pc,
                        scratch_pc, return_pc}:
        return None
    expected_epilogue = {epilogue_pc, scratch_pc}
    pushes = []
    for pc in parent.instructions:
        ins = facts.decode(pc)
        if ins.id == a.ARM_INS_PUSH:
            pushes.append(pc)
            if pc != parent.entry:
                return None
        elif ins.id == a.ARM_INS_POP:
            registers = [operand.reg for operand in ins.operands
                         if operand.type == a.ARM_OP_REG]
            if pc in expected_epilogue:
                continue
            if registers != saved[:-1] + [a.ARM_REG_PC]:
                return None
        elif any((operand.type == a.ARM_OP_REG
                  and operand.reg == a.ARM_REG_SP)
                 or (operand.type == a.ARM_OP_MEM
                     and operand.mem.base == a.ARM_REG_SP)
                 for operand in ins.operands):
            return None
    if pushes != [parent.entry]:
        return None
    return return_pc


def _source_span(facts, function, source):
    if not function.instructions:
        return None
    begin = min(pc.address for pc in function.instructions)
    end = max(pc.address + facts.decode(pc).size for pc in function.instructions)
    spans = [[source + begin - facts.base, end - begin]]
    spans.extend([source + literal.pool - facts.base, 4]
                 for literal in function.literals)
    return {'span': spans[0], 'extra_spans': spans[1:]}


def _reset_linked_functions(facts, reset, *, max_functions=256):
    """Walk reset-linked calls and code targets, allowing a partial reset root."""
    pending = [(reset, (reset,))]
    visited = {reset.entry}
    while pending and len(visited) <= max_functions:
        function, path = pending.pop(0)
        yield function, path
        if (function.entry != reset.entry
                and (not function.complete or function.unresolved or function.truncated)):
            continue
        links = {callee for _, callee in function.calls}
        links.update(function.flow_targets)
        for callee in sorted(links, key=lambda item: (item.address, item.isa)):
            if callee in visited or not facts.view.covers(
                    callee.address, 2 if callee.isa == 'thumb' else 4,
                    phase=callee.phase, bank=callee.bank):
                continue
            visited.add(callee)
            child = facts.function(callee, budget=1024)
            pending.append((child, (*path, child)))


def _dominates_local(function, source, target):
    instructions = set(function.instructions)
    if source not in instructions or target not in instructions or function.truncated:
        return False
    edges = {}
    for start, end in function.control_edges:
        if start in instructions and end in instructions:
            edges.setdefault(start, set()).add(end)

    def reaches(blocked=None):
        pending = [function.entry]
        seen = set()
        while pending:
            current = pending.pop()
            if current == blocked or current in seen:
                continue
            if current == target:
                return True
            seen.add(current)
            pending.extend(edges.get(current, ()))
        return False

    return reaches() and not reaches(source)


def _presence_shape(facts, function, *, require_zero_suffix):
    if not function.instructions or function.truncated:
        return None
    instruction_set = set(function.instructions)
    for access in function.accesses:
        if (access.operation, access.address, access.width) != ('read', 0x48000050, 4):
            continue
        at = access.instruction.address
        sequence = [CodeAddress(at + off, access.instruction.isa,
                                access.instruction.phase, access.instruction.bank)
                    for off in (0, 2, 4, 6, 8)]
        if any(pc not in instruction_set for pc in sequence):
            continue
        load, left, right, compare, branch = [facts.decode(pc) for pc in sequence]
        if any(ins is None or ins.size != 2 for ins in
               (load, left, right, compare, branch)):
            continue
        register = load.operands[0].reg if len(load.operands) == 2 else None
        if (load.id != a.ARM_INS_LDR or register is None
                or left.id != a.ARM_INS_LSL or right.id != a.ARM_INS_LSR
                or any(len(ins.operands) != 3 or ins.operands[0].reg != register
                       or ins.operands[1].reg != register
                       or ins.operands[2].type != a.ARM_OP_IMM
                       or ins.operands[2].imm != 27 for ins in (left, right))
                or compare.id != a.ARM_INS_CMP
                or compare.operands[0].reg != register
                or compare.operands[1].type != a.ARM_OP_IMM
                or compare.operands[1].imm != 31
                or branch.id != a.ARM_INS_B or branch.cc != a.ARM_CC_EQ
                or not branch.operands or branch.operands[0].type != a.ARM_OP_IMM):
            continue
        target = CodeAddress(branch.operands[0].imm & ~1, 'thumb',
                             function.entry.phase, function.entry.bank)
        absent = facts.function(target, budget=128)
        if require_zero_suffix:
            returns = [pc for pc in absent.instructions
                       if _is_return(facts.decode(pc))]
            if (not absent.complete or absent.unresolved or absent.truncated
                    or not returns or any(
                        facts.register_value(absent, pc, a.ARM_REG_R0,
                                             follow_stack=True) != SymbolicValue.const(0)
                        for pc in returns)):
                continue
        setup = [use for use in function.accesses
                 if use.operation == 'write' and use.width in (2, 4)
                 and 0x48000000 <= use.address < 0x48000050
                 and use.instruction.address < at]
        if not setup or not any(_dominates_local(function, use.instruction,
                                                  access.instruction)
                                for use in setup):
            continue
        return target, absent, at, at + 8
    return None


def _word_released_board_input(facts, function, source):
    """Recognize the qualified released-key board initialization form."""
    # shortcut: fixed linked inputs cover this qualified 99-pin board form;
    # upgrade when other boards' released-key boot behavior is validated.
    # This initializer indexes 99 packed pin records, programs mux/pull fields,
    # then writes the five GPIO output-enable banks. Literal offsets may move.
    body = bytes.fromhex(
        '4f4e810071580e04360eff2e3ed0ce03f70f0e072ed1012f2cd1202805d201268640'
        '67463743bc4624e0272807d2061ce03637063f0e0126be4032431ae0372807d2061c'
        '273e37043f0c0126be40334310e0432807d2061c373e37043f0c0126be40344306e0'
        '061c433e37043f0c0126be403543272801d3432808d3314f38620e07b60e4903890f'
        '3143796208e00927ff0638630e07b60e4903890f3143796301306328acd327486746'
        'c76002610921c9060b604c604561f0bd')
    image = facts.image
    for offset in find_all(image, body[2:0x7c]):
        at = offset - 2
        if at < 0 or at & 1:
            continue
        code = image[at:at + len(body)]
        if (len(code) != len(body) or any(code[i] != byte for i, byte in enumerate(body)
                if i not in (0, 0x7c, 0xa6))):
            continue
        pc = at + facts.base
        table = facts.literal(CodeAddress(pc, 'thumb'))
        mux = facts.literal(CodeAddress(pc + 0x7c, 'thumb'))
        output = facts.literal(CodeAddress(pc + 0xa6, 'thumb'))
        if (table is None or mux is None or output is None
                or mux.value != 0x80002200 or output.value != 0x80002200):
            continue
        registers = table.value - 0x54
        if registers not in {literal.value for literal in function.literals}:
            continue
        raw = facts.view.read(registers, 0x54 + 99 * 4)
        if (raw is None or int.from_bytes(raw[0x1c:0x20], 'little') != 0x48000040
                or int.from_bytes(raw[0x40:0x44], 'little') != 0x48000050
                # GPIO32 distinguishes the qualified board reset setup. It is
                # not a key-sense pin; do not infer KEYSENSE from this alone.
                or raw[0x54 + 32 * 4:0x54 + 33 * 4] != b'\x10\x20\x06\x00'
                # KEYSENSE[0..4]: GPIO62,63,46,47,48, all input/pull-up.
                or any(raw[0x54 + pin * 4:0x54 + (pin + 1) * 4]
                       != bytes((bank << 4, pin, 6, 0))
                       for pin, bank in ((62, 3), (63, 3), (46, 2), (47, 2), (48, 2)))):
            continue
        return [[source + registers - facts.base, len(raw)],
                [source + at, len(body)],
                *[[source + literal.pool - facts.base, 4]
                  for literal in (table, mux, output)]]
    return None


def find_word_boot_presence(facts, reset, source=0):
    """Recognize reset presence for the qualified inactive-input board forms."""
    if not reset.instructions:
        return None
    candidates = [(function, path if len(path) > 1 else None)
                  for function, path in _reset_linked_functions(facts, reset)]
    candidates[0] = (reset, None)
    for function, path in candidates:
        linked = path is not None
        if linked and (not function.complete or function.unresolved or function.truncated):
            continue
        shape = _presence_shape(facts, function, require_zero_suffix=linked)
        if shape is None:
            continue
        # A helper's absence branch describes a possible input, not its state.
        # Preserve direct-reset admission; the linked extension is qualified
        # only for the released-key board setup below. Other board forms keep
        # the previous control-window behavior until their boot is validated.
        pullup = _word_released_board_input(facts, function, source) if linked else []
        if pullup is None:
            continue
        absent_target, absent, read_at, branch_at = shape
        owners = list(path[:-1]) if path else []
        evidence = [item for item in (
            _source_span(facts, reset, source),
            _source_span(facts, function, source),
            _source_span(facts, absent, source),
            *(_source_span(facts, owner, source) for owner in owners),
        ) if item is not None]
        return {'value': 31, 'read_mask': 31, 'address': 0x48000050,
                'branch_target': absent_target.address,
                'span': evidence[1]['span'],
                'extra_spans': [*pullup, *[span for item in evidence
                                for span in (item.get('extra_spans', [])
                                    + [item['span']]) if span != evidence[1]['span']]],
                'sites': [{'at': source + read_at - facts.base,
                           'branch': source + branch_at - facts.base}]}
    return None
