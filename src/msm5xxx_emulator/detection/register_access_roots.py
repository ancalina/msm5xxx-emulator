"""Bounded decoded probes used to filter register-access roots."""
import struct

from capstone import arm as a

from .values import CodeAddress


_DIRECT_WRITE_EVIDENCE = (
    frozenset((0x04800020, 0x030007a0, 0x03000a04, 0x03000cc4, 0x03000ccc)) |
    frozenset(range(0x03000660, 0x03000680, 4)) |
    frozenset(range(0x03000780, 0x03000790, 4))
)
_DIRECT_READ_EVIDENCE = (
    frozenset((0x030007b4, 0x03000f14, 0x03000620, 0x03000c80, 0x03000a80,
               0x04800020, 0x03000c40, 0x030007a0, 0x03000a00)) |
    frozenset(range(0x03000660, 0x03000680, 4)) |
    frozenset(range(0x03000780, 0x03000790, 4))
)
_ACCESS_WIDTHS = {
    a.ARM_INS_LDR: 4, a.ARM_INS_LDRB: 1, a.ARM_INS_LDRH: 2,
    a.ARM_INS_LDRSB: 1, a.ARM_INS_LDRSH: 2,
    a.ARM_INS_STR: 4, a.ARM_INS_STRB: 1, a.ARM_INS_STRH: 2,
}


def standalone_layout_access(address, width, operation):
    if operation == 'write':
        return (address in _DIRECT_WRITE_EVIDENCE and
                (address != 0x03000a04 or width == 4))
    return operation == 'read' and address in _DIRECT_READ_EVIDENCE


def complete_probe_accesses(accesses):
    return bool(accesses) and all(item[3] == 'write' for item in accesses)


def direct_needs_cfg(facts, seed, accesses, limit=32, *, instruction=None):
    """Keep CFG work for tests, branches, and later accesses."""
    # shortcut: direct layout evidence needs no CFG; preserve it for special
    # status/revision reads, ignored aliases, or accesses without a layout rule.
    if facts is None and accesses and all(
            standalone_layout_access(access.address, access.width, access.operation)
            for access in accesses):
        return False
    if any(access.address == 0x03000b14 or
           access.address == 0x03000fb0 and access.operation == 'read'
           for access in accesses):
        return True
    reads = any(access.operation == 'read' for access in accesses)
    literal = facts.literal(seed, instruction=instruction)
    pointers = {literal.register} if literal is not None else set()
    for access in accesses:
        current_pc = CodeAddress(access.pc, access.isa, seed.phase, seed.bank)
        current = facts.decode(current_pc)
        memory = (next((operand.mem for operand in current.operands
                        if operand.type == a.ARM_OP_MEM), None)
                  if current is not None else None)
        if memory is not None:
            pointers.add(memory.base)
    # shortcut: inspect 32 decoded instructions after direct reads; widen when
    # corpus evidence finds later uses without an intervening branch or access.
    next_pc = max(access.pc + (4 if seed.isa == 'arm' else 2) for access in accesses)
    for _ in range(limit):
        instruction_pc = CodeAddress(next_pc, seed.isa, seed.phase, seed.bank)
        instruction = facts.decode(instruction_pc)
        if instruction is None:
            return True
        if (instruction.id == a.ARM_INS_BX and instruction.operands and
                instruction.operands[0].reg == a.ARM_REG_LR):
            return False
        if instruction.id == a.ARM_INS_POP and a.ARM_REG_PC in instruction.regs_access()[1]:
            return False
        if instruction.id in (a.ARM_INS_B, a.ARM_INS_BL, a.ARM_INS_BLX,
                              a.ARM_INS_BX, a.ARM_INS_POP, a.ARM_INS_CBZ,
                              a.ARM_INS_CBNZ):
            return reads or bool(pointers)
        if reads and (instruction.update_flags or instruction.id in (a.ARM_INS_CMP, a.ARM_INS_TST)):
            return True
        memory = next((operand.mem for operand in instruction.operands
                       if operand.type == a.ARM_OP_MEM), None)
        if memory is not None and (memory.base in pointers or memory.index in pointers):
            return True
        if instruction.id in (a.ARM_INS_MOV, a.ARM_INS_MOVS) and len(instruction.operands) >= 2:
            destination, source = instruction.operands[:2]
            if destination.type == a.ARM_OP_REG:
                if source.type == a.ARM_OP_REG and source.reg in pointers:
                    pointers.add(destination.reg)
                else:
                    pointers.discard(destination.reg)
        elif (instruction.id in (a.ARM_INS_ADD, a.ARM_INS_SUB, a.ARM_INS_LSL,
                                 a.ARM_INS_ORR) and len(instruction.operands) >= 3 and
              instruction.operands[0].type == a.ARM_OP_REG and
              instruction.operands[1].type == a.ARM_OP_REG):
            destination, source = instruction.operands[:2]
            if source.reg in pointers and instruction.operands[2].type == a.ARM_OP_IMM:
                pointers.add(destination.reg)
            else:
                pointers.discard(destination.reg)
        else:
            pointers.difference_update(instruction.regs_access()[1])
        next_pc += instruction.size
    return True


def root_read_needs_cfg(facts, pc, address, limit=32):
    """Keep CFG analysis when a probed read has later dataflow or control use."""
    if address in (0x03000b14, 0x03000fb0):
        return True
    # shortcut: inspect 32 straight-line instructions after a probed read;
    # widen only if later code evidence appears beyond this window.
    next_pc = pc.address + (4 if pc.isa == 'arm' else 2)
    for _ in range(limit):
        instruction_pc = CodeAddress(next_pc, pc.isa, pc.phase, pc.bank)
        instruction = facts.decode(instruction_pc)
        if instruction is None:
            return True
        if (instruction.id == a.ARM_INS_BX and instruction.operands and
                instruction.operands[0].reg == a.ARM_REG_LR):
            return False
        if (instruction.id == a.ARM_INS_POP and
                a.ARM_REG_PC in instruction.regs_access()[1]):
            return False
        if instruction.id in (a.ARM_INS_B, a.ARM_INS_BL, a.ARM_INS_BLX,
                              a.ARM_INS_BX, a.ARM_INS_POP, a.ARM_INS_CBZ,
                              a.ARM_INS_CBNZ):
            return True
        if instruction.update_flags or instruction.id in (a.ARM_INS_CMP, a.ARM_INS_TST):
            return True
        if any(operand.type == a.ARM_OP_MEM for operand in instruction.operands):
            return True
        next_pc += instruction.size
    return True


def _linear_read_test_mask(facts, pc, width, limit=32):
    read = facts.decode(pc)
    if (read is None or not read.operands or
            read.operands[0].type != a.ARM_OP_REG):
        return None
    tracked = {read.operands[0].reg}
    constants = {}
    mask = 0
    width_mask = (1 << (8 * width)) - 1
    next_pc = pc.address + read.size
    for _ in range(limit):
        instruction_pc = CodeAddress(next_pc, pc.isa, pc.phase, pc.bank)
        instruction = facts.decode(instruction_pc)
        if instruction is None:
            return None
        if instruction.cc not in (a.ARM_CC_AL, a.ARM_CC_INVALID):
            return None
        if (instruction.id == a.ARM_INS_BX and instruction.operands and
                instruction.operands[0].reg == a.ARM_REG_LR):
            return mask
        if (instruction.id == a.ARM_INS_POP and
                a.ARM_REG_PC in instruction.regs_access()[1]):
            return mask
        if instruction.id in (a.ARM_INS_B, a.ARM_INS_BL, a.ARM_INS_BLX,
                              a.ARM_INS_BX, a.ARM_INS_CBZ, a.ARM_INS_CBNZ):
            return None
        if any(operand.type == a.ARM_OP_MEM for operand in instruction.operands):
            return None
        if instruction.id in (a.ARM_INS_TST, a.ARM_INS_AND, a.ARM_INS_CMP):
            operands = instruction.operands[-2:]
            uses_read = any(operand.type == a.ARM_OP_REG and operand.reg in tracked
                            for operand in operands)
            if uses_read:
                if any(operand.shift.type for operand in operands):
                    return None
                other = None
                other_reg = next((operand.reg for operand in operands
                                  if operand.type == a.ARM_OP_REG and
                                  operand.reg not in tracked), None)
                other_imm = next((operand.imm & 0xffffffff for operand in operands
                                  if operand.type == a.ARM_OP_IMM), None)
                if other_imm is not None:
                    other = other_imm
                elif other_reg in constants:
                    other = constants[other_reg]
                elif all(operand.type == a.ARM_OP_REG and operand.reg in tracked
                         for operand in operands):
                    other = width_mask
                if instruction.id == a.ARM_INS_CMP:
                    if len(operands) == 2 and all(
                            operand.type == a.ARM_OP_REG and operand.reg in tracked
                            for operand in operands):
                        pass
                    else:
                        mask |= width_mask
                elif other is None:
                    return None
                else:
                    mask |= other & width_mask
        elif instruction.id in (a.ARM_INS_MOV, a.ARM_INS_MOVS):
            operands = instruction.operands
            if len(operands) < 2 or operands[0].type != a.ARM_OP_REG:
                return None
            destination, source = operands[:2]
            if source.type == a.ARM_OP_REG and source.reg in tracked:
                tracked.add(destination.reg)
                constants.pop(destination.reg, None)
            elif source.type == a.ARM_OP_REG and source.reg in constants:
                constants[destination.reg] = constants[source.reg]
                tracked.discard(destination.reg)
            elif source.type == a.ARM_OP_IMM:
                constants[destination.reg] = source.imm & 0xffffffff
                tracked.discard(destination.reg)
            else:
                tracked.discard(destination.reg)
                constants.pop(destination.reg, None)
        else:
            written = set(instruction.regs_access()[1])
            tracked.difference_update(written)
            constants = {register: value for register, value in constants.items()
                         if register not in written}
            if instruction.update_flags:
                return None
        next_pc += instruction.size
    return None


def standalone_probe_read_masks(facts, accesses, state_at, instructions=()):
    """Return exact tested masks for probed reads that return without CFG use."""
    branch_ids = (a.ARM_INS_B, a.ARM_INS_BL, a.ARM_INS_BLX, a.ARM_INS_BX,
                  a.ARM_INS_CBZ, a.ARM_INS_CBNZ, a.ARM_INS_POP)
    reads = [item for item in accesses if item[3] == 'read']
    if not reads:
        return None
    masks = {}
    for pc, address, width, _, _ in reads:
        if pc.address < state_at.address:
            return None
        if any((instruction := facts.decode(instruction_pc)) is not None and
               instruction.id in branch_ids and instruction_pc.address < pc.address
               for instruction_pc in instructions):
            return None
        if address in (0x03000b14, 0x03000fb0):
            return None
        mask = _linear_read_test_mask(facts, pc, width)
        if mask is None:
            return None
        masks[pc] = mask
    return masks


def standalone_probe_read(facts, accesses, state_at, instructions=()):
    """Return whether a probed post-seed read has no later CFG use."""
    return standalone_probe_read_masks(facts, accesses, state_at, instructions) is not None


def root_analysis_mode(facts, seed, near_range, limit=16, *, access_out=None,
                       instructions_out=None, state_at=None, state_out=None,
                       state_complete_out=None, reason_out=None, launch=False):
    """Return whether a root needs a concrete or symbolic bounded CFG."""
    # shortcut: visit 16 distinct instructions and at most 64 branch states;
    # widen when verified accesses remain outside this bounded probe.
    pointers = {}
    constants = {}
    mode = None
    state_complete = True
    pending = [(seed, pointers, constants)]
    seen = set()
    seen_instructions = set()
    literal_pools = set()
    state_visits = 0
    needs_symbolic = False
    crossed_preseed_control = False
    reason = None

    while pending:
        pc, pointers, constants = pending.pop()
        signature = (pc, tuple(sorted(pointers.items())), tuple(sorted(constants.items())))
        if signature in seen:
            continue
        seen.add(signature)
        while True:
            if any(pool <= pc.address < pool + 4 for pool in literal_pools):
                break
            # shortcut: abandon roots with no MMIO value after four instructions;
            # widen when evidence shows a valid candidate builds its base later.
            if (state_at is None and len(seen_instructions) >= 4 and
                    not pointers and not constants and
                    not any(branch_pointers or branch_constants
                            for _, branch_pointers, branch_constants in pending)):
                pending.clear()
                break
            if (pc not in seen_instructions and len(seen_instructions) >= limit or
                    state_visits >= 64):
                needs_symbolic |= ((mode is None and bool(pointers or constants)) or
                                   any(branch_pointers or branch_constants
                                       for _, branch_pointers, branch_constants in pending))
                if needs_symbolic:
                    reason = 'probe-limit'
                pending.clear()
                break
            if state_out is not None and pc == state_at:
                state_out.clear()
                state_out.update(constants)
                state_out.update(pointers)
                if state_complete_out is not None:
                    state_complete_out[:] = [state_complete]
            instruction = facts.decode(pc)
            if instruction is None:
                needs_symbolic |= bool(pointers or constants)
                if needs_symbolic:
                    reason = 'undecodable-path'
                break
            state_visits += 1
            code_pc = CodeAddress(pc.address, pc.isa, pc.phase, pc.bank)
            if code_pc not in seen_instructions:
                seen_instructions.add(code_pc)
                if instructions_out is not None:
                    instructions_out.append(code_pc)
            loaded_literal = (facts.literal(pc, instruction=instruction)
                              if instruction.id == a.ARM_INS_LDR else None)
            if loaded_literal is not None:
                literal_pools.add(loaded_literal.pool)
            if state_out is not None and state_at is not None and pc.address < state_at.address:
                if instruction.cc != a.ARM_CC_AL:
                    state_complete = False
                operands = instruction.operands
                general = {getattr(a, f'ARM_REG_R{index}') for index in range(13)} | {a.ARM_REG_SP}
                written = set(instruction.regs_access()[1]) & general
                if instruction.id == a.ARM_INS_LDR:
                    state_complete &= loaded_literal is not None and near_range(loaded_literal.value)
                elif instruction.id == a.ARM_INS_ADR:
                    state_complete &= len(operands) >= 2 and operands[0].type == a.ARM_OP_REG and operands[1].type == a.ARM_OP_IMM
                elif instruction.id in (a.ARM_INS_MOV, a.ARM_INS_MOVS):
                    state_complete &= (len(operands) >= 2 and
                                       (operands[1].type == a.ARM_OP_IMM or
                                        operands[1].type == a.ARM_OP_REG and
                                        (operands[1].reg in pointers or operands[1].reg in constants)))
                elif instruction.id in (a.ARM_INS_LSL, a.ARM_INS_ADD, a.ARM_INS_SUB, a.ARM_INS_ORR):
                    state_complete &= (len(operands) >= 3 and operands[1].type == a.ARM_OP_REG and
                                       operands[2].type == a.ARM_OP_IMM and
                                       (operands[1].reg in pointers or operands[1].reg in constants))
                elif written:
                    state_complete = False
            memory = next((operand.mem for operand in instruction.operands
                           if operand.type == a.ARM_OP_MEM), None)
            pointer_memory_use = False
            if memory is not None:
                if memory.base in pointers:
                    index = 0
                    if memory.index:
                        if memory.index not in constants:
                            needs_symbolic = True
                            reason = 'unknown-index'
                            break
                        index = constants[memory.index] * memory.scale << memory.lshift
                    mode = 'concrete'
                    pointer_memory_use = True
                    width = _ACCESS_WIDTHS.get(instruction.id)
                    address = (pointers[memory.base] + memory.disp + index) & 0xffffffff
                    if width is not None and 0 <= address <= 0xffffffff - width:
                        operation = 'write' if instruction.id in (a.ARM_INS_STR, a.ARM_INS_STRB,
                                                                  a.ARM_INS_STRH) else 'read'
                        value = None
                        if operation == 'write':
                            source = instruction.operands[0]
                            if source.type == a.ARM_OP_REG:
                                value = constants.get(source.reg)
                            elif source.type == a.ARM_OP_IMM:
                                value = source.imm
                        item = (code_pc, address, width, operation, value)
                        if access_out is not None and item not in access_out:
                            access_out.append(item)
                        if operation == 'read':
                            if crossed_preseed_control:
                                if reason_out is not None:
                                    reason_out[:] = ['preseed-control']
                                return 'symbolic'
                            return mode
                if memory.index in pointers:
                    needs_symbolic = True
                    reason = 'pointer-index'
                    break
            if instruction.id in (a.ARM_INS_BX, a.ARM_INS_POP):
                if (instruction.id == a.ARM_INS_BX and instruction.operands and
                        instruction.operands[0].reg == a.ARM_REG_LR):
                    break
                if instruction.id == a.ARM_INS_POP and a.ARM_REG_PC in instruction.regs_access()[1]:
                    break
                if pointers or constants:
                    needs_symbolic = True
                    reason = 'indirect-control'
                break
            if instruction.id in (a.ARM_INS_B, a.ARM_INS_BL, a.ARM_INS_BLX,
                                  a.ARM_INS_CBZ, a.ARM_INS_CBNZ):
                if state_at is not None and pc.address < state_at.address:
                    crossed_preseed_control = True
                    state_complete = False
                    if state_complete_out is not None:
                        state_complete_out[:] = [False]
                    target_operand = (instruction.operands[1]
                                      if instruction.id in (a.ARM_INS_CBZ, a.ARM_INS_CBNZ)
                                      and len(instruction.operands) > 1 else
                                      instruction.operands[0] if instruction.operands else None)
                    if (instruction.id in (a.ARM_INS_B, a.ARM_INS_CBZ, a.ARM_INS_CBNZ) and
                            target_operand is not None and
                            target_operand.type == a.ARM_OP_IMM):
                        target = CodeAddress(target_operand.imm & 0xffffffff, pc.isa,
                                             pc.phase, pc.bank)
                        conditional = (instruction.id in (a.ARM_INS_CBZ, a.ARM_INS_CBNZ) or
                                       instruction.cc not in (a.ARM_CC_AL, a.ARM_CC_INVALID))
                        if conditional:
                            pending.append((CodeAddress(pc.address + instruction.size,
                                                        pc.isa, pc.phase, pc.bank),
                                            dict(pointers), dict(constants)))
                        if target.address < len(facts.image):
                            pending.append((target, dict(pointers), dict(constants)))
                        break
                    if pointers or constants:
                        if reason_out is not None:
                            reason_out[:] = ['preseed-control']
                        return 'symbolic'
                    return mode
                if not pointers and not constants:
                    break
                if instruction.id in (a.ARM_INS_B, a.ARM_INS_CBZ, a.ARM_INS_CBNZ):
                    target_operand = (instruction.operands[1]
                                      if instruction.id in (a.ARM_INS_CBZ, a.ARM_INS_CBNZ)
                                      and len(instruction.operands) > 1 else
                                      instruction.operands[0] if instruction.operands else None)
                    if target_operand is not None and target_operand.type == a.ARM_OP_IMM:
                        target = CodeAddress(target_operand.imm & 0xffffffff, pc.isa,
                                             pc.phase, pc.bank)
                        conditional = (instruction.id in (a.ARM_INS_CBZ, a.ARM_INS_CBNZ) or
                                       instruction.cc not in (a.ARM_CC_AL, a.ARM_CC_INVALID))
                        if any(pool <= target.address < pool + 4 for pool in literal_pools):
                            if conditional:
                                pending.append((CodeAddress(pc.address + instruction.size, pc.isa,
                                                            pc.phase, pc.bank),
                                                dict(pointers), dict(constants)))
                            break
                        if conditional:
                            pending.append((CodeAddress(pc.address + instruction.size, pc.isa,
                                                        pc.phase, pc.bank),
                                            dict(pointers), dict(constants)))
                        pending.append((target, dict(pointers), dict(constants)))
                        break
                needs_symbolic = True
                reason = 'call-or-indirect-branch'
                break
            if instruction.cc not in (a.ARM_CC_AL, a.ARM_CC_INVALID):
                memory = next((operand.mem for operand in instruction.operands
                               if operand.type == a.ARM_OP_MEM), None)
                writes = set(instruction.regs_access()[1])
                if ((memory is not None and
                     (memory.base in pointers or memory.index in pointers)) or
                        writes.intersection(pointers.keys() | constants.keys())):
                    pending.append((CodeAddress(pc.address + instruction.size, pc.isa,
                                                pc.phase, pc.bank),
                                    dict(pointers), dict(constants)))
            read_registers = instruction.regs_access()[0]
            if (not pointer_memory_use and any(register in pointers for register in read_registers) and
                    instruction.id not in (a.ARM_INS_MOV, a.ARM_INS_LSL, a.ARM_INS_ADD,
                                           a.ARM_INS_SUB, a.ARM_INS_ORR, a.ARM_INS_LDR,
                                           a.ARM_INS_ADR)):
                needs_symbolic = True
                reason = 'pointer-op'
                break
            if instruction.id == a.ARM_INS_LDR:
                loaded = loaded_literal
                if loaded is None:
                    if instruction.operands and instruction.operands[0].type == a.ARM_OP_REG:
                        destination = instruction.operands[0].reg
                        pointers.pop(destination, None)
                        constants.pop(destination, None)
                else:
                    pointers.pop(loaded.register, None)
                    constants.pop(loaded.register, None)
                    if near_range(loaded.value):
                        pointers[loaded.register] = loaded.value
            elif instruction.id == a.ARM_INS_ADR and len(instruction.operands) >= 2:
                destination, target = instruction.operands[:2]
                if destination.type == a.ARM_OP_REG and target.type == a.ARM_OP_IMM:
                    value = (((pc.address + 4) & ~3) + target.imm
                             if pc.isa == 'thumb' else target.imm)
                    if 0 <= value <= len(facts.image) - 4:
                        loaded = struct.unpack_from('<I', facts.image, value)[0]
                        if near_range(loaded):
                            pointers[destination.reg] = loaded
                        else:
                            pointers.pop(destination.reg, None)
                            constants[destination.reg] = value
                    elif near_range(value):
                        pointers[destination.reg] = value
                    else:
                        pointers.pop(destination.reg, None)
                        constants[destination.reg] = value
            elif instruction.id == a.ARM_INS_MOV and len(instruction.operands) >= 2:
                destination, source = instruction.operands[:2]
                if destination.type == a.ARM_OP_REG:
                    if source.type == a.ARM_OP_REG and source.reg in pointers:
                        pointers[destination.reg] = pointers[source.reg]
                        constants.pop(destination.reg, None)
                    elif source.type == a.ARM_OP_REG and source.reg in constants:
                        pointers.pop(destination.reg, None)
                        constants[destination.reg] = constants[source.reg]
                    elif source.type == a.ARM_OP_IMM:
                        pointers.pop(destination.reg, None)
                        constants[destination.reg] = source.imm
                        if near_range(source.imm):
                            pointers[destination.reg] = source.imm
                    else:
                        pointers.pop(destination.reg, None)
                        constants.pop(destination.reg, None)
            elif instruction.id == a.ARM_INS_LSL and len(instruction.operands) >= 3:
                destination, source, amount = instruction.operands[:3]
                if (destination.type == a.ARM_OP_REG and source.type == a.ARM_OP_REG and
                        amount.type == a.ARM_OP_IMM and source.reg in constants):
                    value = (constants[source.reg] << amount.imm) & 0xffffffff
                    constants[destination.reg] = value
                    pointers.pop(destination.reg, None)
                    if near_range(value):
                        pointers[destination.reg] = value
                elif (destination.type == a.ARM_OP_REG and source.type == a.ARM_OP_REG and
                      amount.type == a.ARM_OP_IMM and source.reg in pointers):
                    value = (pointers[source.reg] << amount.imm) & 0xffffffff
                    pointers[destination.reg] = value
                    constants.pop(destination.reg, None)
                elif source.type == a.ARM_OP_REG and source.reg in pointers:
                    needs_symbolic = True
                    reason = 'pointer-shift'
                    break
                elif destination.type == a.ARM_OP_REG:
                    pointers.pop(destination.reg, None)
                    constants.pop(destination.reg, None)
            elif (instruction.id in (a.ARM_INS_ADD, a.ARM_INS_SUB, a.ARM_INS_ORR) and
                  (len(instruction.operands) == 3 or not launch and len(instruction.operands) == 2)):
                # Thumb immediate ADD/SUB can use the destination as its input.
                destination = instruction.operands[0]
                source, amount = instruction.operands[-2:]
                if destination.type == a.ARM_OP_REG and source.type == a.ARM_OP_REG and amount.type == a.ARM_OP_IMM:
                    if source.reg in pointers:
                        if instruction.id == a.ARM_INS_ADD:
                            value = pointers[source.reg] + amount.imm
                        elif instruction.id == a.ARM_INS_SUB:
                            value = pointers[source.reg] - amount.imm
                        else:
                            value = pointers[source.reg] | amount.imm
                        value &= 0xffffffff
                        if near_range(value):
                            pointers[destination.reg] = value
                        else:
                            pointers.pop(destination.reg, None)
                        constants.pop(destination.reg, None)
                    elif source.reg in constants:
                        if instruction.id == a.ARM_INS_ADD:
                            value = constants[source.reg] + amount.imm
                        elif instruction.id == a.ARM_INS_SUB:
                            value = constants[source.reg] - amount.imm
                        else:
                            value = constants[source.reg] | amount.imm
                        constants[destination.reg] = value & 0xffffffff
                        pointers.pop(destination.reg, None)
                        if near_range(value):
                            pointers[destination.reg] = value & 0xffffffff
                    else:
                        pointers.pop(destination.reg, None)
                        constants.pop(destination.reg, None)
                elif (destination.type == a.ARM_OP_REG and source.type == a.ARM_OP_REG and
                      source.reg in pointers):
                    needs_symbolic = True
                    break
                elif destination.type == a.ARM_OP_REG:
                    pointers.pop(destination.reg, None)
                    constants.pop(destination.reg, None)
            else:
                for register in instruction.regs_access()[1]:
                    pointers.pop(register, None)
                    constants.pop(register, None)
            pc = CodeAddress(pc.address + instruction.size, pc.isa, pc.phase, pc.bank)
    if crossed_preseed_control:
        if reason_out is not None:
            reason_out[:] = ['preseed-control']
        return 'symbolic'
    if needs_symbolic:
        if reason_out is not None:
            reason_out[:] = [reason or 'unknown']
        return 'symbolic'
    if complete_probe_accesses(access_out):
        return 'standalone'
    return mode
