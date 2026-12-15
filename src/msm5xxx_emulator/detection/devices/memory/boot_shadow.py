"""Reset-linked evidence for the high bootstrap shadow."""
from __future__ import annotations

import struct

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from capstone import arm as a

from msm5xxx_emulator.detection.facts import facts_for
from .boot_rules import has_boot_ebi_config_reset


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
