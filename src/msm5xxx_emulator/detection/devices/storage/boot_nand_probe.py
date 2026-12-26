"""Relocated byte-command NAND driver and its good-block boot loader."""

import struct

from capstone import arm as a

from ...facts import CodeAddress, facts_for
from ...fact_sequences import match_function_sequence as _sequence
from .boot_nand import _commands, _constant_result, _HIGH

_PAGE = 512
_BLOCK = 32 * _PAGE
_BOOT = 16 * _PAGE


def _drivers(image):
    prefix = image[:_BOOT]
    if len(prefix) != _BOOT or any(struct.pack('<I', address) not in prefix
                                  for address in (0x64000210, 0x64000300, 0x80001600)):
        return
    high = facts_for(prefix, base=_HIGH)
    reset = high.function(CodeAddress(_HIGH, 'arm'), budget=768)
    if (not reset.complete or reset.truncated or reset.unresolved
            or not any(l.value == 0x64000210 and l.register == a.ARM_REG_R0
                       and _sequence(high, reset, l.instruction.address + 4, 'mov sp, r0')
                       for l in reset.literals)
            or not any(t.isa == 'thumb' and 0x64000000 <= t.address < 0x64000210
                       for _, t in reset.calls)):
        return
    # The reset routine copies the driver and its adjacent function table
    # with consecutive LDM/STM loops before calling the relocated entry.
    literals = {l.instruction.address: l for l in reset.literals}
    copies = []
    for pc, src in sorted(literals.items()):
        dst, length = literals.get(pc + 4), literals.get(pc + 8)
        if (not dst or not length or (src.register, dst.register, length.register)
                != (a.ARM_REG_R0, a.ARM_REG_R1, a.ARM_REG_R2)
                or not _HIGH <= src.value < src.value + length.value <= _HIGH + _BOOT
                or not 0 < dst.value < dst.value + length.value <= 0x02000000):
            continue
        loop = _sequence(high, reset, pc + 12,
            'mov r8, r0;mov sb, r1;mov sl, r2;add sl, sl, r8;'
            'ldm r8!, {r0, r1, r2, r3, r4, r5, r6, r7};'
            'stm sb!, {r0, r1, r2, r3, r4, r5, r6, r7};cmp r8, sl;blt')
        if loop and loop[-1].operands[0].imm & 0xffffffff == loop[4].address:
            copies.append((src.value - _HIGH, dst.value, length.value, src.instruction))
    for (start, base, size, first), (offset, dest, count, second) in zip(copies, copies[1:]):
        if (start + size != offset or base + size != dest
                or not any(t == CodeAddress(base, 'arm') and reset.dominates(first, pc)
                           and reset.dominates(second, pc) for pc, t in reset.calls)):
            continue
        facts = facts_for(prefix[start:offset + count], base=base)
        entry = facts.function(CodeAddress(base, 'arm'), budget=512, initial_memory=True)
        calls = [t for _, t in entry.calls if t.isa == 'thumb']
        if len(calls) != 2 or count < 56:
            continue
        op = facts.function(calls[0], budget=128)
        # A single entry is tried via slot 9. Multi-part lists do not
        # establish which manufacturer or device the board exposes.
        for _, target in op.calls:
            select = facts.function(target, budget=128)
            for literal in select.literals:
                if literal.value != dest or literal.register != a.ARM_REG_R6:
                    continue
                steps = _sequence(facts, select, literal.instruction.address + 2,
                    'movs r4, #0;movs r5, #1;movs;muls r0, r4, r0;adds r0, r0, r6;'
                    'ldr r1, [r0, #0x24];blx r1;cmp r0, #0;bne')
                if (steps and steps[2].operands[0].reg == a.ARM_REG_R0
                        and steps[2].operands[1].imm == count
                        and _sequence(facts, select, steps[-1].operands[0].imm,
                                      'adds r4, #1;cmp r4, r5;blt')):
                    yield facts, entry, calls[1], dest


def loaded_stage(image, profile=None):
    """Return the initial contiguous stage only when proved by the loader."""
    if profile is None:
        profile = find_byte_boot(image)
    if profile:
        start = profile['stage_source']
        return image[start:start + profile['stage_size']], profile['evidence']
    return None


def _part(facts, table):
    slots = struct.unpack_from('<14I', facts.image, table - facts.base)
    if any(not slots[i] & 1 or not facts.base <= slots[i] - 1 < table
           for i in (1, 2, 3, 4, 5, 6, 7, 9, 13)):
        return None
    getters = [_constant_result(facts, CodeAddress(v - 1)) for v in slots[1:7]]
    if not all(getters):
        return None
    maker, device, blocks, pages, size, raw = (item[0] for item in getters)
    if (not 0 < maker < 256 or not 0 < device < 256 or not 256 <= blocks <= 16384
            or blocks & (blocks - 1) or (pages, size, raw) != (32, 512, 528)):
        return None
    init, marker = (facts.function(CodeAddress(slots[i] - 1), budget=768,
        initial_registers={a.ARM_REG_R0: table}, initial_memory=True) for i in (9, 7))
    if (any(not fn.complete or fn.truncated or fn.unresolved for fn in (init, marker))
            or _commands(init) != (0, 7, 5, 6) or not _page_reader(facts, table, slots[13] - 1)):
        return None
    for status in init.accesses:
        if (status.operation, status.address, status.width) != ('read', 0x64000308, 4):
            continue
        fields = _sequence(facts, init, status.instruction.address,
            'ldr r7, [r7, #8];ldr r1, [r4, #4];adds r0, r4, #0;blx r1;'
            'lsls r1, r7, #1;lsrs r1, r1, #0x18;cmp r0, r1;bne;'
            'ldr r1, [r4, #8];adds r0, r4, #0;blx r1;lsls r1, r7, #9;'
            'lsrs r1, r1, #0x18;cmp r0, r1;bne')
        calls = {site.address: t.address for site, t in init.calls}
        if (fields and fields[7].operands[0].imm == fields[-1].operands[0].imm
                and calls.get(fields[3].address) == slots[1] - 1
                and calls.get(fields[10].address) == slots[2] - 1):
            break
    else:
        return None
    for port in marker.accesses:
        if (port.operation, port.address, port.width) != ('read', 0x64000320, 4):
            continue
        check = _sequence(facts, marker, port.instruction.address,
            'ldr r3, [r4, #0x20];cmp r3, #0xff;beq;adds r5, r2, #0;adds r1, #1;'
            'lsls r1, r1, #0x10;lsrs r1, r1, #0x10;adds r0, #1;cmp r1, #2;blo')
        if (check and check[2].operands[0].imm == check[4].address
                and _sequence(facts, marker, check[-1].operands[0].imm,
                              'lsls r3, r0, #9;adds r3, #5;str r3, [r4, #4];str r6, [r4]')
                and any((u.operation, u.address, u.width, u.value) == ('write', 0x64000300, 4, 2)
                        and marker.dominates(u.instruction, port.instruction) for u in marker.accesses)):
            break
    else:
        return None
    return blocks, (maker << 23) | (device << 15)


def _page_reader(facts, table, address):
    # Two distinct page arguments distinguish addressing from a constant.
    for page in (3, 7):
        read = facts.function(CodeAddress(address), budget=768, initial_memory=True,
            initial_registers={a.ARM_REG_R0: table, a.ARM_REG_R1: page})
        ports = [u for u in read.accesses if u.address in (0x64000300, 0x64000304, 0x64000308)]
        if (not read.complete or read.truncated or read.unresolved
                or [(u.operation, u.address, u.width) for u in ports] != [
                    ('write', 0x64000304, 4), ('write', 0x64000300, 1), ('read', 0x64000308, 4)]
                or (ports[0].value, ports[1].value) != (page * _PAGE, 1)
                or any(u.predicate != a.ARM_CC_AL for u in ports)
                or not read.dominates(ports[0].instruction, ports[1].instruction)
                or not read.dominates(ports[1].instruction, ports[2].instruction)):
            return False
    # Slot 13 saves the destination in the frame, then copies one page
    # from the controller SRAM back to that same argument.
    if not _sequence(facts, read, read.entry.address, 'push {r0, r1, r2, r4, r5, r6, r7, lr}'):
        return False
    for call in read.call_sites:
        args = dict(call.registers)
        if (args.get(a.ARM_REG_R1), args.get(a.ARM_REG_R2)) != (0x64000000, _PAGE):
            continue
        if (not read.dominates(ports[-1].instruction, call.site)
                or not _sequence(facts, read, call.site.address - 2, 'ldr r0, [sp, #8];blx')):
            continue
        copy = facts.function(call.target, budget=256)
        if (copy.complete and not copy.truncated and not copy.unresolved and
                any(_sequence(facts, copy, pc.address,
                    'ldmhs r1!, {r3, r4, ip, lr};stmhs r0!, {r3, r4, ip, lr};'
                    'ldmhs r1!, {r3, r4, ip, lr};stmhs r0!, {r3, r4, ip, lr};'
                    'subshs r2, r2, #0x20;bhs') for pc in copy.instructions)):
            return True
    return False


def _load_record(facts, entry, target):
    # The indirect handoff reads the same word the loader filled from the
    # destination field. The only unresolved calls are the five table calls.
    handoffs = [u.address for u in entry.accesses if u.operation == 'read' and u.width == 4
                and _sequence(facts, entry, u.instruction.address, 'ldr r0, [r0];mov pc, r0')]
    fn = facts.function(target, budget=512, initial_memory=True)
    if (entry.truncated or len(handoffs) != 1 or type(handoffs[0]) is not int
            or len(entry.unresolved) != 2 or fn.truncated or len(fn.unresolved) != 5
            or not any(t == target and _sequence(facts, entry, pc.address + 4, 'cmp r0, #0;bne')
                       for pc, t in entry.calls)):
        return None
    scan, header, select, read, advance = sorted(p.address for p in fn.unresolved)
    first = _sequence(facts, fn, scan - 24,
        'movs r0, #1;strb r0, [r5];movs r7, #0;strb r7, [r5];ldr;b;'
        'ldr r0, [r4, #0x1c];adds r0, #1;str r0, [r4, #0x1c];ldr r0, [r4];'
        'ldr r2, [r0, #0x1c];ldr r1, [r4, #0x1c];blx r2;adds r3, r0, #2;beq')
    if (not first or first[5].operands[0].imm != first[8].address
            or first[-1].operands[0].imm != first[6].address
            or not _sequence(facts, fn, header - 14,
                'muls r0, r2, r0;adds r1, r0, #0;ldr r0, [r4];ldr;ldr r3, [r0, #0x34];'
                'adds r4, #0x28;adds r2, r4, #0;blx r3;cmp r0, #0;bne')
            or not all(_sequence(facts, fn, pc - 12,
                'ldr r0, [r6, #0x1c];adds r0, #1;str r0, [r6, #0x1c];ldr r0, [r6];'
                'ldr r2, [r0, #0x1c];ldr r1, [r6, #0x1c];blx r2;adds r3, r0, #2;beq')
                       for pc in (select, advance))
            or not _sequence(facts, fn, read - 8,
                'adds r2, r4, #0;ldr r0, [r0];adds r1, r7, #0;ldr r3, [r0, #0x34];'
                'blx r3;cmp r0, #0;beq')
            or not any(_sequence(facts, fn, pc.address,
                'ldr r0, [r0, #0xc];subs r5, r5, r0;adds r4, r4, r0;cmp r5, #0;beq;'
                'adds r7, #1;adds r6, #1') for pc in fn.instructions)):
        return None
    limit = _sequence(facts, fn, advance + 6, 'movs;lsls;cmp r4, r0;blo')
    if (not limit or limit[0].operands[0].reg != a.ARM_REG_R0
            or limit[1].operands[0].reg != a.ARM_REG_R0
            or limit[1].operands[1].reg != a.ARM_REG_R0
            or limit[0].operands[-1].type != a.ARM_OP_IMM
            or limit[1].operands[-1].type != a.ARM_OP_IMM):
        return None
    length = limit[0].operands[-1].imm << limit[1].operands[-1].imm
    if not _BLOCK <= length <= 0x40000 or length % _BLOCK:
        return None
    literals = {item.instruction.address: item.value for item in fn.literals
                if item.register == a.ARM_REG_R2 and header < item.instruction.address < select}
    # All unresolved edges here are the validated table dispatches above.
    # Their return edges must reach the checks before the payload copy.
    for pc, magic in literals.items():
        fields = _sequence(facts, fn, pc,
            'ldr;ldr r1, [r4];adds r0, r4, #0;cmp r1, r2;bne;ldr;ldr r1, [r0, #4];'
            'cmp r1, r2;bne;ldr r1, [r0, #8];cmp r1, #2;bne;ldr r4, [r0, #0xc];'
            'ldr r5, [r0, #0x10];str r4, [r6, #0x24]')
        if (fields and fields[5].address in literals
                and len({fields[k].operands[0].imm for k in (4, 8, 11)}) == 1
                and all(fn.dominates_local(CodeAddress(header), CodeAddress(fields[k].address))
                        and fn.dominates_local(CodeAddress(fields[k].address), CodeAddress(read))
                        for k in (4, 8, 11))
                and any(u.instruction.address == fields[-1].address and u.address == handoffs[0]
                        for u in fn.accesses)):
            return magic, literals[fields[5].address], length
    return None


def _stage(image, blocks, record):
    main = blocks * _BLOCK
    if len(image) != main + main // 32 or main < 3 * _BLOCK:
        return None
    first, second, length = record
    # shortcut: contiguous good blocks only, follow remaps when a remapped boot is observed.
    start = 2 * _BLOCK
    x, y, version, dest, size = struct.unpack_from('<5I', image, _BLOCK)
    if ((x, y, version, dest) != (first, second, 2, 0)
            or not length <= size <= main - start or size % _PAGE):
        return None
    markers = [main + (32 * block + page) * 16 + 5
               for block in range(1, 2 + length // _BLOCK) for page in (0, 1)]
    if any(image[pos] != 0xff for pos in markers):
        return None
    return {'blocks': blocks, 'stage_source': start, 'stage_size': length,
            'evidence': [{'span': [0, _BOOT]}, {'span': [_BLOCK, 20]},
                         {'span': [start, length]}, *({'span': [p, 1]} for p in markers)]}


def find_byte_boot(image):
    if not isinstance(image, bytes):
        return None
    profiles = []
    for facts, entry, target, table in _drivers(image):
        part = _part(facts, table)
        if not part:
            continue
        record = _load_record(facts, entry, target)
        if record and (profile := _stage(image, part[0], record)):
            profiles.append(dict(profile, identity_status=part[1]))
    return profiles[0] if len(profiles) == 1 else None
