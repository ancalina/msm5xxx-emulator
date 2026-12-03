"""Bounded instruction variants of the existing MA-5 IRQ contracts."""
from __future__ import annotations

import re
import struct
from capstone import arm as a
from msm5xxx_emulator.detection.facts import facts_for
from msm5xxx_emulator.detection.fact_bodies import thumb_body
from msm5xxx_emulator.detection.values import CodeAddress


def _record(image, entry, size):
    # shortcut: Thumb-16 plus BL only; add checked Thumb-2 decoding when a
    # verified IRQ consumer needs it.
    if entry & 1 or not 0 <= entry <= len(image) - size:
        return None
    facts = facts_for(image)
    calls, literals, instructions = [], [], []
    pc = entry
    while pc < entry + size:
        ins = facts.decode(CodeAddress(pc))
        if ins is None or ins.size not in (2, 4) or pc + ins.size > entry + size:
            return None
        if ins.id == a.ARM_INS_BL:
            calls.append(pc - entry)
        elif ins.size != 2:
            return None
        literal = facts.literal(CodeAddress(pc))
        if literal is not None:
            literals.append(pc - entry)
        instructions.append(ins)
        pc += ins.size
    body = thumb_body(facts, entry, size, call_offsets=calls, literal_offsets=literals)
    if body is None or any(target & 1 or not 0 <= target < len(image) - 1 for _, target in body.calls):
        return None
    record = dict(entry=entry, size=size, calls=dict(body.calls),
                  literals={offset: value for offset, _, value, _ in body.literals}, pins={},
                  dependencies=[[entry, size]] + [[target, 2] for _, target in body.calls]
                  + [[pool, 4] for _, _, _, pool in body.literals])
    return record, body.normalized, instructions


def _parent(image, entry, templates):
    # The caller separately proves its constant index is in 1..30. The bounds
    # guards and complete successful path remain exact; only assertion argument
    # construction may vary. shortcut: static in-range callers only; extend the
    # error-path contract before admitting a dynamic index.
    canonical = next((row for row in templates if bytes.fromhex(row[0])[:2] == struct.pack('<H', 0xb5f0)), None)
    if canonical is None or not 0 <= entry <= len(image) - 28:
        return None
    expected = bytes.fromhex(canonical[0])
    branch = struct.unpack_from('<H', image, entry + 0x1a)[0]
    if branch & 0xff00 != 0xdb00:
        return None
    tail = 0x1e + (branch & 255) * 2
    old_tail = 0x1e + expected[0x1a] * 2
    if not 0x24 <= tail <= 0x30:
        return None
    parsed = _record(image, entry, tail + len(expected) - old_tail)
    if parsed is None:
        return None
    record, normalized, instructions = parsed
    prefix = bytearray(normalized[:0x1c]);prefix[0x1a] = expected[0x1a]
    if prefix != expected[:0x1c] or normalized[tail:] != expected[old_tail:]:
        return None
    line, string_ready, abort, asserted, error_offset = None, False, False, False, None
    error_instructions = [ins for ins in instructions if entry + 0x1c <= ins.address < entry + tail]
    for ins in error_instructions:
        offset = ins.address - entry
        word = struct.unpack_from('<H', image, ins.address)[0]
        operands = ins.operands
        literal = facts_for(image).literal(CodeAddress(ins.address))
        if ins.id == a.ARM_INS_BL:
            if line is not None and 0 <= line <= 0xffff and string_ready and not asserted:
                asserted = True
            elif not abort and line is None and not string_ready and not asserted:
                abort = True
            else:
                return None
            line, string_ready = None, False
        elif literal is not None and literal.register == a.ARM_REG_R0:
            line = literal.value
        elif (literal is not None and literal.register == a.ARM_REG_R1) or word & 0xff00 == 0xa100:
            pointer = literal.value if literal is not None else ((ins.address + 4) & ~3) + (word & 255) * 4
            end = image.find(b'\0', pointer, min(pointer + 128, len(image))) if 0 <= pointer < len(image) else -1
            if error_offset is not None or not 0 <= pointer < len(image) or end < pointer:
                return None
            error_offset = offset;record['literals'][offset] = pointer
            record['dependencies'].append([pointer, end - pointer + 1]);string_ready = True
        elif ins.id == a.ARM_INS_MOV and len(operands) == 2:
            if operands[0].reg == a.ARM_REG_R0 and operands[1].type == a.ARM_OP_IMM:
                line = operands[1].imm
            elif not (operands[0].reg == a.ARM_REG_R2 and operands[1].type == a.ARM_OP_REG and operands[1].reg == a.ARM_REG_R4):
                return None
        elif (ins.id == a.ARM_INS_ADD and len(operands) == 3
              and operands[0].reg == a.ARM_REG_R2 and operands[1].reg == a.ARM_REG_R4
              and operands[2].type == a.ARM_OP_IMM and operands[2].imm == 0):
            pass
        elif (ins.id == a.ARM_INS_LSL and len(operands) == 3 and line is not None
              and operands[0].reg == operands[1].reg == a.ARM_REG_R0 and operands[2].type == a.ARM_OP_IMM):
            line = (line << operands[2].imm) & 0xffffffff
        else:
            return None
    if not asserted or error_offset is None or not error_instructions or error_instructions[-1].id != a.ARM_INS_BL:
        return None
    # The canonical successful suffix has one literal table load and unlock.
    unlock = next(offset for offset in canonical[1] if offset >= old_tail)
    record['parent_offsets'] = (tail + 2, tail + unlock - old_tail, error_offset)
    return record


def _irq_casts(image, entry, templates):
    canonical = next(row for row in templates if len(bytes.fromhex(row[0])) == 84)
    parsed = _record(image, entry, 88)
    if parsed is None:
        return None
    record, normalized, instructions = parsed
    by_offset = {ins.address - entry: ins for ins in instructions}
    for offset, opcode, dst, source, shift in ((0x1e, a.ARM_INS_LSL, a.ARM_REG_R4, a.ARM_REG_R0, 24),
            (0x20, a.ARM_INS_LSR, a.ARM_REG_R4, a.ARM_REG_R4, 24),
            (0x2c, a.ARM_INS_LSL, a.ARM_REG_R0, a.ARM_REG_R0, 24),
            (0x2e, a.ARM_INS_LSR, a.ARM_REG_R0, a.ARM_REG_R0, 16)):
        ins = by_offset.get(offset)
        if (ins is None or ins.id != opcode or len(ins.operands) != 3
                or ins.operands[0].reg != dst or ins.operands[1].reg != source
                or ins.operands[2].type != a.ARM_OP_IMM or ins.operands[2].imm != shift):
            return None
    expected = bytes.fromhex(canonical[0])
    folded = normalized[:0x1e] + expected[0x1e:0x20] + normalized[0x22:0x2c] + expected[0x2a:0x2c] + normalized[0x30:]
    if folded != expected:
        return None
    # The route also binds both reads to the proven unsigned-byte accessor.
    record['irq_offsets'] = (2, (0x14, 0x24, 0x4e), (0x1a, 0x28), 0x3e)
    return record


def _zero_cache_install(image, entry, templates):
    # shortcut: retain the existing single-override predicate; require another
    # live-gate proof before admitting additional callback-selection flags.
    expected, calls, literals, pins = templates[0]
    expected = bytes.fromhex(expected)[:0x5c]
    facts = facts_for(image)
    pc = entry + len(expected)
    while pc < min(entry + 192, len(image) - 1):
        ins = facts.decode(CodeAddress(pc))
        if ins is None or ins.size != 2:
            return None
        if ins.id == a.ARM_INS_B:
            if ins.cc != a.ARM_CC_AL or ins.operands[0].imm != entry + 0x2e:
                return None
            break
        pc += ins.size
    else:
        return None
    parsed = _record(image, entry, pc + 2 - entry)
    if parsed is None:
        return None
    record, normalized, instructions = parsed
    prefix = bytearray(normalized[:len(expected)])
    for offset in pins:
        if offset < len(prefix):
            record['pins'][offset] = prefix[offset];prefix[offset] = 0
    if prefix != expected:
        return None
    function = facts.function(CodeAddress(entry), budget=128)
    writes = {access.instruction.address: access for access in function.accesses if access.operation == 'write'}
    zero_writes = []
    for ins in instructions:
        if ins.address < entry + len(expected) or ins.address == pc:
            continue
        ops = ins.operands
        if ins.id in (a.ARM_INS_STR, a.ARM_INS_STRB):
            access = writes.get(ins.address)
            if (access is None or access.value != 0 or ops[0].reg != a.ARM_REG_R4
                    or access.address % access.width
                    or not 0x01000000 <= access.address <= 0x02000000 - access.width):
                return None
            zero_writes.append([access.address, access.width])
        elif facts.literal(CodeAddress(ins.address)) is not None:
            if ops[0].reg != a.ARM_REG_R0:
                return None
        elif ins.id in (a.ARM_INS_MOV, a.ARM_INS_ADD, a.ARM_INS_LSL):
            if ops[0].reg != a.ARM_REG_R0 or any(op.type == a.ARM_OP_REG and op.reg not in (a.ARM_REG_R0, a.ARM_REG_R1) for op in ops[1:]):
                return None
        else:
            return None
    if not function.complete or not zero_writes:
        return None
    record['zero_writes'] = zero_writes
    return record


def variant_span(image, entry, role):
    from .contracts import _SPANS
    if entry & 1 or not 0 <= entry < len(image):
        return None
    if role == 'parent_register':
        return _parent(image, entry, _SPANS[role])
    if role == 'chip_isr':
        return _irq_casts(image, entry, _SPANS[role])
    if role == 'install_conditional':
        return _zero_cache_install(image, entry, _SPANS[role])
    return None


def variant_entries(image, role):
    from .contracts import _SPANS
    if role not in ('chip_isr', 'install_conditional'):
        return ()
    row = next(row for row in _SPANS[role] if role != 'chip_isr' or len(bytes.fromhex(row[0])) == 84)
    encoded, calls, literals, pins = row
    code = bytes.fromhex(encoded)[:0x1e if role == 'chip_isr' else 0x5c]
    erased = set(literals) | set(pins) | {position for offset in calls for position in range(offset, offset + 4)}
    pattern = b''.join(b'.' if i in erased else re.escape(bytes([byte])) for i, byte in enumerate(code))
    entries = []
    for match in re.finditer(b'(?=(' + pattern + b'))', image, re.DOTALL):
        entry = match.start()
        if not entry & 1 and variant_span(image, entry, role) is not None:
            entries.append(entry)
            if len(entries) > 64:
                from .contracts import _Reject
                raise _Reject(role + '-search-limit')
    return entries
