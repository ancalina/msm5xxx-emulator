"""Reset-linked evidence for the high bootstrap shadow."""
from __future__ import annotations

import struct

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from capstone import arm as a

from msm5xxx_emulator.detection.facts import facts_for
from msm5xxx_emulator.detection.startup_entry import reset_vector_entry
from .boot_rules import _event_500_sequence, has_boot_ebi_config_reset, saved_context_address


REQUIRES = {'controller_initializer': ('external_bus.boot_config', 'controller_initializer')}


def _reset_calls(image: bytes):
    """Yield high targets of reachable ARM LDR r0, literal / BLX r0 pairs."""
    facts = facts_for(image)
    entry = reset_vector_entry(facts)
    if not entry or entry.isa != 'arm' or facts.base or entry.address >= 0x10000:
        return
    function = facts.function(entry, budget=512)
    sites = {pc.address for pc in function.instructions}
    for ref in function.literals:
        pc = ref.instruction.address
        if (pc + 4 in sites and ref.register == a.ARM_REG_R0 and
                0xffff0000 <= ref.value < 0xffff3000 and
                struct.unpack_from('<I', image, pc)[0] & 0xfffff000 == 0xe59f0000 and
                struct.unpack_from('<I', image, pc + 4)[0] == 0xe12fff30):
            yield function, ref.value - 0xffff0000


def context_boot_properties(image: bytes) -> list[str]:
    """Match reset scratch use and a high Thumb call to its ROM implementation."""
    if len(image) < 0x3000 or image[3] != 0xea:
        return []
    entry = 8 + int.from_bytes(image[:3], 'little', signed=True) * 4
    if entry < 0 or entry + 68 > min(len(image), 0x10000):
        return []
    context = saved_context_address(image, entry)
    words = struct.unpack_from('<17I', image, entry)
    flag = (words[0] & 0xfffff000 == 0xe59fb000 and words[1] == 0xe59ba000 and
            words[3] == 0xe15a000b and words[5] & 0xfffff000 == 0xe59fd000 and
            words[6:8] == (0xe24dd048, 0xe58de044))
    push = (words[:2] == (0xe321f0d1, 0xe1a08000) and
            words[14] & 0xfffff000 == 0xe59f0000 and words[15:] == (0xe1a0d000, 0xe92d1ff8))
    if context is not None:
        # Banked saves occupy up to 256 bytes in a single scratch page.
        if context < 0xffff2000 or context & 3 or (context & 0xfff) > 0xf00:
            return []
    elif not (flag or push or _event_500_sequence(image, entry)):
        return []

    facts = facts_for(image)
    if not facts.view.covers(0, 0x3000, phase='reset', bank='primary'):
        return []
    for function, target in _reset_calls(image):
        if not target & 1:
            continue
        literals = {ref.instruction.address: ref.value for ref in function.literals}
        if context is not None and literals.get(entry) != context:
            return []
        if flag:
            # The retained word is immediately above the stack and its 72-byte frame.
            stack = literals.get(entry + 20, 0)
            if (stack & 3 or not 0xffff2000 + 72 <= stack <= 0xffff3000 - 8 or
                    literals.get(entry) != stack + 4):
                return []
        if push:
            stack = literals.get(entry + 56, 0)
            if stack & 3 or not 0xffff2000 + 40 <= stack <= 0xffff3000:
                return []
        accesses = {(use.address, use.operation, use.width) for use in function.accesses}
        if not accesses.intersection({(0x80001600, 'write', 4), (0x80000500, 'write', 4)}):
            return []
        at = target - 1
        properties = ['boot-shadow=ram', 'standalone-boot-events=on']
        if (context is not None and (0x600000b0, 'write', 4) in accesses and
                _control_initializer(image, at)):
            properties.append('boot-ebi-config=on')
            if (0x58000070, 'read', 4) in accesses or (0x58000008, 'write', 2) in accesses:
                properties.append('boot-board-580=on')
        elif at + 24 <= 0x3000 and controller_initializer(image, at):
            mode = 8
            if (0x48000008, 'write', 4) in accesses:
                mode |= 1
                if (0x60000044, 'read', 4) in accesses:
                    mode |= 2
            properties.append(f'boot-inputs={mode:x}')
        elif not (flag and at + 8 <= 0x3000 and
                  facts.thumb_literal_value(at, 1) == 0x80001b00 and
                  struct.unpack_from('<3H', image, at + 2) == (0xb520, 0x2001, 0x63c8)):
            continue
        if context is not None and context >= 0xffff3000:
            properties.append(f'signal-memory={context & ~0xfff:x}:1000')
        return properties
    return []


def _control_initializer(image: bytes, offset: int) -> bool:
    # shortcut: only short Thumb control initializers are admitted; extend when another form is traced.
    if offset < 0 or offset + 16 > min(len(image), 0x2000):
        return False
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    decoder.detail = True
    instructions = list(decoder.disasm(image[offset:offset + 16], offset))
    if len(instructions) < 5:
        return False
    load, zero = instructions[:2]
    if (load.id != a.ARM_INS_LDR or len(load.operands) != 2 or
            load.operands[0].type != a.ARM_OP_REG or
            load.operands[1].type != a.ARM_OP_MEM or
            load.operands[1].mem.base != a.ARM_REG_PC or
            zero.id != a.ARM_INS_MOV or len(zero.operands) != 2 or
            zero.operands[0].type != a.ARM_OP_REG or
            zero.operands[1].type != a.ARM_OP_IMM or zero.operands[1].imm != 0):
        return False
    base_reg = load.operands[0].reg
    value_reg = zero.operands[0].reg
    if base_reg == value_reg:
        return False
    literal = ((offset + 4) & ~3) + load.operands[1].mem.disp
    if literal < 0 or literal + 4 > min(len(image), 0x2000):
        return False
    base = struct.unpack_from('<I', image, literal)[0]
    index = 2
    if instructions[index].id == a.ARM_INS_SUB:
        sub = instructions[index]
        if (len(sub.operands) != 2 or sub.operands[0].type != a.ARM_OP_REG or
                sub.operands[0].reg != base_reg or sub.operands[1].type != a.ARM_OP_IMM):
            return False
        base -= sub.operands[1].imm
        index += 1
    if base != 0x60000080:
        return False
    for displacement in (0, 8):
        if index >= len(instructions):
            return False
        store = instructions[index]
        if (store.id != a.ARM_INS_STR or len(store.operands) != 2 or
                store.operands[0].type != a.ARM_OP_REG or
                store.operands[0].reg != value_reg or
                store.operands[1].type != a.ARM_OP_MEM or
                store.operands[1].mem.base != base_reg or
                store.operands[1].mem.disp != displacement):
            return False
        index += 1
    if index < len(instructions) and instructions[index].id == a.ARM_INS_MOV:
        value = instructions[index]
        if (len(value.operands) != 2 or value.operands[0].type != a.ARM_OP_REG or
                value.operands[0].reg != value_reg or
                value.operands[1].type != a.ARM_OP_IMM or value.operands[1].imm != 0x11):
            return False
        index += 1
        if index >= len(instructions):
            return False
        store = instructions[index]
        if (store.id != a.ARM_INS_STR or len(store.operands) != 2 or
                store.operands[0].type != a.ARM_OP_REG or store.operands[0].reg != value_reg or
                store.operands[1].type != a.ARM_OP_MEM or
                store.operands[1].mem.base != base_reg or store.operands[1].mem.disp != 4):
            return False
        index += 1
    if index >= len(instructions):
        return False
    ret = instructions[index]
    return (ret.id == a.ARM_INS_BX and len(ret.operands) == 1 and
            ret.operands[0].type == a.ARM_OP_REG and ret.operands[0].reg == a.ARM_REG_LR)


def has_boot_shadow_reset(image: bytes) -> bool:
    """Resolve the reset high call to its matching low-image initializer."""
    if not has_boot_ebi_config_reset(image):
        return False
    vector = struct.unpack_from('<I', image)[0]
    displacement = (vector & 0xffffff) << 2
    if displacement & 0x02000000:
        displacement -= 0x04000000
    entry = 8 + displacement
    for pc in range(entry, min(entry + 0x260, len(image) - 7), 4):
        load, call = struct.unpack_from('<2I', image, pc)
        if load & 0xfffff000 != 0xe59f0000 or call != 0xe12fff30:
            continue
        literal = pc + 8 + (load & 0xfff)
        if literal > len(image) - 4:
            return False
        target = struct.unpack_from('<I', image, literal)[0]
        if 0xffff0001 <= target < 0xffff2000 and target & 1:
            return _control_initializer(image, target & 0xfffe)
    return False


def has_boot_shadow_ram_reset(image: bytes) -> bool:
    """Find the reset-linked clear of writable high bootstrap memory."""
    if not has_boot_shadow_reset(image):
        return False
    vector = struct.unpack_from('<I', image)[0]
    displacement = (vector & 0xffffff) << 2
    if displacement & 0x02000000:
        displacement -= 0x04000000
    entry = 8 + displacement
    # shortcut: only the reset clear loop is scanned; extend when another startup form is traced.
    for pc in range(entry, min(entry + 0x260, len(image) - 31), 4):
        words = struct.unpack_from('<8I', image, pc)
        if (words[0] & 0xfffff000 != 0xe59f0000 or
                words[1] & 0xfffff000 != 0xe59f1000 or
                words[2:] != (0xe0802001, 0xe3a03000, 0xe5803000,
                              0xe2800004, 0xe1500002, 0xbafffffb)):
            continue
        refs = (pc + 8 + (words[0] & 0xfff), pc + 12 + (words[1] & 0xfff))
        if any(at > len(image) - 4 for at in refs):
            continue
        begin, size = (struct.unpack_from('<I', image, at)[0] for at in refs)
        view = facts_for(image).view
        if (begin & 3 or not size or size & 3 or begin < 0xffff0000 or
                begin + size > 0xffff3000 or
                not view.covers(pc, 32, phase='reset', bank='primary') or
                not all(view.covers(at, 4, phase='reset', bank='primary') for at in refs)):
            continue
        return True
    return False


def boot_shadow_low_ram_reset(image: bytes) -> tuple[int, int] | None:
    """Resolve reset copies and clear into one executable low SRAM range."""
    if not has_boot_shadow_reset(image) or has_boot_shadow_ram_reset(image):
        return None
    vector = struct.unpack_from('<I', image)[0]
    displacement = (vector & 0xffffff) << 2
    if displacement & 0x02000000:
        displacement -= 0x04000000
    entry = 8 + displacement
    view = facts_for(image).view
    copies = []
    # shortcut: only reset-local copy and clear loops are admitted; extend for other startup forms.
    for pc in range(entry, min(entry + 0x260, len(image) - 43), 4):
        words = struct.unpack_from('<11I', image, pc)
        if (any(words[i] & 0xfffff000 != (0xe59f0000 | (i << 12)) for i in range(3)) or
                words[3:] != (0xe1a08000, 0xe1a09001, 0xe1a0a002,
                              0xe08aa008, 0xe8b800ff, 0xe8a900ff,
                              0xe158000a, 0xbafffffb)):
            continue
        refs = tuple(pc + i * 4 + 8 + (words[i] & 0xfff) for i in range(3))
        if any(at > len(image) - 4 for at in refs):
            continue
        source, dest, size = (struct.unpack_from('<I', image, at)[0] for at in refs)
        copied = (size + 31) & ~31
        if (not size or size > 0x10000 or source & 3 or dest & 3 or
                not 0xffff0000 <= source < 0xffff3000 or
                source + copied > 0xffff3000 or dest + copied > 0x10000000 or
                not view.covers(pc, 44, phase='reset', bank='primary') or
                not all(view.covers(at, 4, phase='reset', bank='primary') for at in refs) or
                not view.covers(source & 0xffff, copied, phase='reset', bank='primary')):
            continue
        copies.append((pc, source, dest, copied))
    for pc in range(entry, min(entry + 0x260, len(image) - 39), 4):
        words = struct.unpack_from('<10I', image, pc)
        if (words[0] & 0xfffff000 != 0xe59f0000 or
                words[1] & 0xfffff000 != 0xe59f1000 or
                words[2:8] != (0xe0802001, 0xe3a03000, 0xe5803000,
                               0xe2800004, 0xe1500002, 0xbafffffb) or
                words[8] & 0xfffff000 != 0xe59f0000 or words[9] != 0xe12fff30):
            continue
        refs = (pc + 8 + (words[0] & 0xfff), pc + 12 + (words[1] & 0xfff),
                pc + 40 + (words[8] & 0xfff))
        if any(at > len(image) - 4 for at in refs):
            continue
        dest, size, target = (struct.unpack_from('<I', image, at)[0] for at in refs)
        selected = [copy for copy in copies if copy[0] < pc]
        if (not selected or dest & 3 or not size or size & 3 or
                dest + size > 0x10000000 or not (target & 1) or
                not view.covers(pc, 40, phase='reset', bank='primary') or
                not all(view.covers(at, 4, phase='reset', bank='primary') for at in refs)):
            continue
        code = target & ~1
        sources = [source + code - start for _, source, start, length in selected
                   if start <= code < start + length]
        if len(sources) != 1:
            continue
        file_pc = sources[0] & 0xffff
        if (file_pc + 2 > len(image) or image[file_pc:file_pc + 2] in
                (b'\x00\x00', b'\xff\xff')):
            continue
        decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        if next(decoder.disasm(image[file_pc:file_pc + 4], file_pc), None) is None:
            continue
        spans = sorted([(start, start + length) for _, _, start, length in selected] +
                       [(dest, dest + size)])
        end = spans[0][1]
        for begin, limit in spans[1:]:
            if begin > end:
                break
            end = max(end, limit)
        else:
            base = spans[0][0] & ~0xfff
            end = (end + 0xfff) & ~0xfff
            if base >= 0x10000 and 0 < end - base <= 0x10000:
                return base, end - base
    return None


def handoff_stack_page(image: bytes) -> int | None:
    """Resolve the descending reset stack above the two word-copy pages."""
    for function, target in _reset_calls(image):
        if target & 3:
            continue
        sites = {p.address for p in function.instructions}
        for ref in function.literals:
            pc = ref.instruction.address
            if (ref.register == a.ARM_REG_R0 and pc + 4 in sites and
                    0xffffe000 <= ref.value <= 0xfffff000 and not ref.value & 0xfff and
                    struct.unpack_from('<I', image, pc + 4)[0] == 0xe1a0d000):
                return ref.value - 0x1000
    return None


def handoff_copy(image: bytes) -> tuple[int, int, int] | None:
    """Resolve a high ARM initializer's word-copy table outside the boot shadow."""
    facts = facts_for(image)
    if not facts.view.covers(0, 0x3000, phase='reset', bank='primary'):
        return None
    for _, at in _reset_calls(image):
        if at & 3 or at + 8 > 0x3000:
            continue
        push, call = struct.unpack_from('<2I', image, at)
        if push != 0xe92d4008 or call >> 24 != 0xeb:
            continue
        loop = at + 12 + int.from_bytes(image[at + 4:at + 7], 'little', signed=True) * 4
        if not 0 <= loop <= 0x3000 - 48:
            continue
        words = struct.unpack_from('<12I', image, loop)
        if (words[0] & 0xfffff000 != 0xe59f0000 or words[1] & 0xfffff000 != 0xe59f1000 or
                words[2:5] != (0xe5900000, 0xe5911000, 0xe0802001) or
                words[5] & 0xfffff000 != 0xe59f1000 or
                words[6:] != (0xe5911000, 0xe1500002, 0x34913004, 0x34803004,
                              0x3afffffb, 0xe12fff1e)):
            continue
        refs = [loop + i * 4 + 8 + (words[i] & 0xfff) for i in (5, 0, 1)]
        if any(ref & 3 or ref + 4 > 0x3000 for ref in refs):
            continue
        table, dest, count = (struct.unpack_from('<I', image, ref)[0] for ref in refs)
        if (table & 3 or not 0xffff0000 <= table <= 0xffff3000 - 12 or
                (dest, count) != (table + 4, table + 8)):
            continue
        source, target, size = struct.unpack_from('<3I', image, table & 0xffff)
        # shortcut: one page per span below the handoff stack, extend for larger proven tables.
        if ((source | target | size) & 3 or not size or source >> 12 == target >> 12 or
                any(not 0xffff3000 <= base < 0xffffd000 or (base & 0xfff) + size > 0x1000
                    for base in (source, target)) or
                not facts.view.covers(source & 0xffff, size, phase='reset', bank='primary')):
            continue
        return source, target, size
    return None
