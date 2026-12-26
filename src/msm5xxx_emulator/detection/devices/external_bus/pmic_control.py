"""Source evidence for GPIO PMIC control links."""
import hashlib
import struct
from .gpio_pmic import _instructions, _body_end, _literal, _irq_pair_closed
from ...facts import CodeAddress, facts_for
from ...fact_memory_map import detect_linker_memory_map

# Complete instruction bodies, with relocation operands normalized; constants,
# GPIO operations, loop bounds and local branch destinations remain significant.
# shortcut: only reviewed complete bodies are admitted; add a signature after
# tracing a new writer/reader variant and its descriptor.
_SIGNATURES = {
    'ba95b8de630009bb2d3fa19ccedb9ee745e545efda2aa35942df192f3c92cceb':
        ('076dcdbd96b7c28c0ab7d775da76111973b78118322fd934146d0f46ced560f0', 0),
    '7197d7ab4c19a788e5f2ae6baaf88dda97d3f5a890322ff2d463deea1cb2772d':
        ('3f19e234dc0c26b707892d15cb4700f333d9f1660b44470c467d00474d8d225e', 0),
    'f1976706dd7190ac6379ceb037f9d4f594f4d6be64a83b9393028f95c75326b7':
        ('a3243fe6518c0d73617342ea246f1425570fbe5ba7b18bdeaa6115a83a5764ab', 3),
    '0edf0308bc7b58ca2eef84faef3d38290b148efab62dc265c17c52ca4226fb26':
        ('3d4864d5370bce12caa722d71b61f6fccb8c416d3e275d2ce6dc70b032acfefc', 1),
    'e6e1d8ff4fbba77d5530be29d84315c7d6a131f9c8624f7e8bab0555d25d1cd4':
        ('a62acb52f2e57d3a29cc5eca7fd3905983cd5da8226c77a862b268517a9fa9b4', 2),
}


def _body(image, start):
    insns = _instructions(image, start)
    end = _body_end(insns)
    if end is None:
        return None
    body = tuple(i for i in insns if i.address < end)
    literals, calls, normalized = [], [], []
    for insn in body:
        operand = insn.op_str
        literal = _literal(image, insn)
        if literal is not None:
            if literal[1] not in literals:
                literals.append(literal[1])
            operand = operand.split(',')[0] + ', literal' + str(literals.index(literal[1]))
        elif insn.mnemonic == 'bl':
            target = int(operand[1:], 16)
            if target not in calls:
                calls.append(target)
            operand = 'call' + str(calls.index(target))
        elif insn.mnemonic.startswith('b') and operand.startswith('#'):
            operand = str(int(operand[1:], 16) - start)
        normalized.append(insn.mnemonic + ' ' + operand)
    digest = hashlib.sha256('\n'.join(normalized).encode()).hexdigest()
    return digest, body, literals, calls


def _defaults(image, start):
    """Decode the bounded selector switch, including every selected return arm."""
    head = _instructions(image, start, 22)
    wide = bool(head and head[0].op_str == '{r4, r5, r6, r7, lr}')
    if wide:
        head = (head[0],) + tuple(i for i in head[1:] if i.mnemonic != 'sub' or i.op_str != 'sp, #0x1c')
    initial = None
    if len(head) > 1 and head[1].mnemonic == 'movs' and head[1].op_str.startswith('r4, #'):
        initial = int(head[1].op_str.split('#')[1], 0)
        head = (head[0],) + head[2:]
    if len(head) < 7 or [(i.mnemonic, i.op_str) for i in head[:3]] != [
            ('push', '{r4, r5, r6, r7, lr}' if wide else '{r4, lr}'), ('cmp', 'r0, #9'), ('bhs', head[2].op_str)]:
        return None
    if [(i.mnemonic, i.op_str) for i in head[4:7]] != [
            ('ldrb', 'r3, [r3, r0]'), ('lsls', 'r3, r3, #1'), ('add', 'pc, r3')]:
        return None
    adr = head[3]
    if adr.mnemonic != 'adr' or not adr.op_str.startswith('r3, #'):
        return None
    table = ((adr.address + 4) & ~3) + int(adr.op_str.split('#')[1], 0)
    if not 0 <= table <= len(image) - 9:
        return None
    values = []
    spans = [(start, head[6].address + 2 - start), (table, 9)]
    for selector in range(1, 9):
        target = head[6].address + 4 + 2 * image[table + selector]
        arm = _instructions(image, target, 4)
        if len(arm) != 2:
            return None
        if arm[0].mnemonic == 'adds' and arm[0].op_str == 'r0, r4, #0' and initial is not None:
            value, tail_address = initial, target
        elif arm[0].mnemonic == 'b' and initial is not None:
            value, tail_address = initial, int(arm[0].op_str[1:], 16)
        elif arm[0].mnemonic == 'movs' and arm[0].op_str.startswith('r4, #') and arm[1].mnemonic == 'b':
            value = int(arm[0].op_str.split('#')[1], 0)
            tail_address = int(arm[1].op_str[1:], 16)
        else:
            return None
        if not 0 <= value <= 31:
            return None
        tail = _instructions(image, tail_address, 10 if wide else 8)
        expected_tail = [('adds', 'r0, r4, #0')]
        if wide:
            expected_tail += [('add', 'sp, #0x1c')]
        expected_tail += [('pop', '{r4, r5, r6, r7}' if wide else '{r4}'), ('pop', '{r3}'), ('bx', 'r3')]
        if [(i.mnemonic, i.op_str) for i in tail] != expected_tail:
            return None
        values.append(value)
        spans.extend(((target, 4), (tail[0].address, 10 if wide else 8)))
    return values, spans


def _gpio_serial_descriptor(image, descriptor):
    """Resolve the three GPIO pointers through the initialized-data copy."""
    memory, _ = detect_linker_memory_map(image)
    if memory is None:
        return None
    if type(descriptor) is not int or descriptor < 0:
        return None
    regions = [r for r in memory['regions']
               if r['load'] is not None and r['exec'] <= descriptor
               and descriptor + 0x24 <= r['exec'] + r['size']]
    if len(regions) != 1:
        return None
    region = regions[0]
    table_offset = region['evidence'].get('table_offset')
    if type(table_offset) is not int or table_offset < 0 or table_offset + 20 > len(image):
        return None
    raw = region['load'] + descriptor - region['exec']
    if raw < 0 or raw + 0x24 > len(image):
        return None
    ports = tuple(struct.unpack_from('<I', image, raw + offset)[0]
                  for offset in (0x10, 0x18, 0x20))
    if ports != (0x03000724, 0x03000730, 0x03000728):
        return None
    return raw, region, ports


def _paired_link(facts, wrapper, check):
    """Follow the masked status read through select, transfer and release."""
    if not wrapper.complete or len(wrapper.calls) != 5:
        return None
    select, reader, release = (facts.function(target, budget=128)
                               for _, target in wrapper.calls[1:4])
    if len(reader.calls) != 2 or len(reader.literals) != 1:
        return None
    writer, sampler = (facts.function(target, budget=128) for _, target in reader.calls)
    bodies = (wrapper, select, reader, release, writer, sampler)
    if any(not body.complete or body.unresolved or body.truncated
           or body.entry.isa != 'thumb' for body in bodies):
        return None
    descriptor = reader.literals[0].value
    if any({lit.value for lit in body.literals} != {descriptor}
           for body in (select, release, writer, sampler)):
        return None

    def operations(body):
        return [f'{ins.mnemonic} {ins.op_str}'
                for pc in body.instructions if (ins := facts.decode(pc)) is not None]

    if (not {'lsls r2, r2, #9', 'orrs r0, r2', 'ldr r1, [r1, #0x20]',
             'strh r0, [r1]'}.issubset(operations(select))
            or not {'lsls r3, r3, #9', 'bics r1, r3', 'ldr r2, [r0, #0x20]',
                    'strh r1, [r2]'}.issubset(operations(release))):
        return None
    # Command is (reg << 2) | 2. Turn around the bit-14 direction line
    # before sampling, then apply the caller's mask.
    read = operations(reader)
    if (read[1:5] != ['adds r7, r1, #0', 'lsls r0, r0, #2', 'movs r1, #2', 'orrs r0, r1']
            or not {'lsls r3, r3, #0xe', 'bics r1, r3', 'ldr r0, [r0, #0x18]',
                    'strh r1, [r0]', 'ands r0, r7'}.issubset(read)):
        return None
    write, sample = operations(writer), operations(sampler)
    # The writer builds high and low clock versions of each data level.
    # Each of the eight samples follows a high/low pair on the same port.
    shifts = [op.split(', ', 1)[1] for op in write if op.startswith('lsrs ')
              and ', r0, #' in op]
    if (not {'ldr r1, [r2, #0x10]', 'ldrh r2, [r2, #0x1c]', 'movs r3, #0x41',
             'lsls r3, r3, #8', 'orrs r2, r3', 'bics r4, r3',
             'lsls r3, r3, #6', 'bics r7, r3'}.issubset(write)
            or shifts != [f'r0, #{bit}' for bit in range(8, 0, -1)]
            or 'ldr r0, [r2, #0x10]' not in sample
            or sum(sample[i:i + 2] == ['strh r7, [r0]', 'strh r2, [r0]']
                   and sample[i + 2].startswith('ldrh ') and sample[i + 2].endswith('[r0]')
                   and sample[i + 3].startswith('lsrs ') and sample[i + 3].endswith(', #0xf')
                   for i in range(len(sample) - 3)) != 8):
        return None
    copied = _gpio_serial_descriptor(facts.image, descriptor)
    if copied is None:
        return None
    raw, region, _ = copied
    spans = [check, (raw + 0x10, 0x14), (region['evidence']['table_offset'], 20)]
    for body in bodies:
        start = body.entry.address
        end = max(pc.address + facts.decode(pc).size for pc in body.instructions)
        spans.append((start, end - start))
        spans.extend((lit.pool, 4) for lit in body.literals)
    return dict(variant=4, reset=[2] + [0] * 7, writer=writer.entry.address,
                reader=reader.entry.address, expected=None, waiter=check[0],
                spans=sorted(set(spans)))


def _gpio_serial_control_profile(image):
    facts = facts_for(image)
    # MOVS r1,#2; MOVS r0,#0x20. Follow the call only when a zero result
    # selects the shutdown branch.
    for start in facts.string_candidates(struct.pack('<HH', 0x2102, 0x2020)):
        if start & 1:
            continue
        call, test, branch = (facts.decode(CodeAddress(start + offset))
                              for offset in (4, 8, 10))
        if (call is None or call.mnemonic != 'bl' or test is None or
                test.mnemonic != 'cmp' or test.op_str != 'r0, #0' or
                branch is None or branch.mnemonic != 'beq'):
            continue
        wrapper = facts.function(CodeAddress(call.operands[0].imm), budget=64)
        profile = _paired_link(facts, wrapper, (start, 12))
        if profile is not None:
            return profile
    return None


def find_pmic_control(image):
    """Return a linked writer, reader and status consumer."""
    if not isinstance(image, bytes):
        return None
    variant4 = _gpio_serial_control_profile(image)
    if variant4 is not None:
        return variant4
    cursor = 0
    while (cursor := image.find(b'\xf8\xb5\x0e\x1c\x40\x06\x04\x0e', cursor)) >= 0:
        start = cursor
        cursor += 2
        writer = _body(image, start)
        if writer is None or writer[0] not in _SIGNATURES:
            continue
        read_hash, variant = _SIGNATURES[writer[0]]
        reader_start = writer[1][-1].address + 2
        reader = _body(image, reader_start)
        if reader is None or reader[0] != read_hash:
            continue
        # Both routines share their interrupt-mask veneers and descriptor.
        if not writer[3] or set(writer[3]) != set(reader[3]):
            continue
        irq = next((t for t in writer[3] if _irq_pair_closed(image, t)), None)
        spans = [(start, reader[1][-1].address + 2 - start)]
        if irq is None:
            veneers = [t for t in writer[3] if 0 <= t <= len(image) - 16 and image[t:t + 12] == bytes.fromhex('7847c04600c09fe51cff2fe1')]
            if len(veneers) != 2:
                continue
            targets = [struct.unpack_from('<I', image, t + 12)[0] & ~1 for t in veneers]
            irq = min(targets)
            if not _irq_pair_closed(image, irq) or sorted(targets) != [irq, irq + 0x18]:
                continue
            spans.extend((t, 16) for t in veneers)
        spans.append((irq, 0x30))
        for body in (writer[1], reader[1]):
            spans.extend((lit[0], 4) for insn in body if (lit := _literal(image, insn)) is not None)
        if variant in (0, 3):
            table = writer[2][1]
            if table not in reader[2] or image[table:table + 12] != struct.pack('<3I', 0x030006e8, 0x03000720, 0x030006f4):
                continue
            spans.append((table, 12))
        else:
            descriptor = writer[2][0]
            if descriptor != reader[2][0]:
                continue
            memory, _ = detect_linker_memory_map(image)
            regions = [] if memory is None else [r for r in memory['regions'] if r['load'] is not None and r['exec'] <= descriptor and descriptor + 48 <= r['exec'] + r['size']]
            if len(regions) != 1:
                continue
            region = regions[0]
            raw = region['load'] + descriptor - region['exec']
            if struct.unpack_from('<3I', image, raw + 32) != (0x03000668, 0x03000668, 0x03000678):
                continue
            spans.extend(((raw + 32, 12), (region['evidence']['table_offset'], 20)))
        end = reader[1][-1].address + 2
        for helper in range(end, min(end + 0x60, len(image) - 16), 2):
            defaults = _defaults(image, helper)
            if defaults is None:
                continue
            values, default_spans = defaults
            # The expected helper must feed the actual read/compare/retry path.
            for poll in range(helper + 16, min(helper + 0xc0, len(image) - 80), 2):
                if image[poll:poll + 4] not in (b'\x70\xb5\x05\x1c', b'\x70\xb5\x04\x1c'):
                    continue
                body = _instructions(image, poll, 0x60)
                poll_end = _body_end(body)
                if poll_end is None:
                    continue
                body = tuple(i for i in body if i.address < poll_end)
                calls = [(i.address, int(i.op_str[1:], 16)) for i in body if i.mnemonic == 'bl']
                if not {start, reader_start, helper}.issubset(t for _, t in calls):
                    continue
                closed = False
                for n in range(len(body) - 3):
                    accumulator = 'r5' if body[1].op_str == 'r4, r0, #0' else 'r4'
                    if [(i.mnemonic, i.op_str) for i in body[n:n + 3]] == [('lsls', f'r1, {accumulator}, #0x1b'), ('lsrs', 'r1, r1, #0x1b'), ('cmp', 'r1, r0')]:
                        branch = body[n + 3]
                        closed = branch.mnemonic == 'bne' and any(target == reader_start and int(branch.op_str[1:], 16) <= at < body[n].address for at, target in calls)
                if closed:
                    spans.extend(default_spans + [(poll, poll_end - poll)])
                    return dict(variant=variant, reset=values, writer=start, reader=reader_start,
                                expected=helper, waiter=poll, spans=sorted(set(spans)))
    return None


def control_property(original, loaded):
    if not isinstance(original, bytes) or not isinstance(loaded, bytes):
        return None
    profile = find_pmic_control(original)
    if profile is None or any(original[a:a + size] != loaded[a:a + size] for a, size in profile['spans']):
        return None
    return 'pmic-control=' + str(profile['variant']) + ':' + bytes(profile['reset']).hex()
