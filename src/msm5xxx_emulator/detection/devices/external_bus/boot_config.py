"""Reset-linked board input and bootstrap shadow evidence."""
from __future__ import annotations

import struct

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from capstone import arm as a

from msm5xxx_emulator.detection.facts import CodeAddress, facts_for

_INPUT_MASKS = {0x48000050: 0x10, 0x60000044: 1, 0x80005320: 0x10}


def _controller_tail(image: bytes, at: int) -> bool:
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    decoder.detail = True
    ins = list(decoder.disasm(image[at:at + 16], at))
    if len(ins) != 8:
        return False
    def mov(i, register, value):
        operands = ins[i].operands
        return (ins[i].id == a.ARM_INS_MOV and len(operands) == 2 and
                operands[0].type == a.ARM_OP_REG and operands[0].reg == register and
                operands[1].type == a.ARM_OP_IMM and operands[1].imm == value)
    def store(i, value, base, offset):
        operands = ins[i].operands
        return (ins[i].id == a.ARM_INS_STR and len(operands) == 2 and
                operands[0].type == a.ARM_OP_REG and operands[0].reg == value and
                operands[1].type == a.ARM_OP_MEM and operands[1].mem.base == base and
                operands[1].mem.disp == offset)
    shift = ins[3].operands
    return (mov(0, a.ARM_REG_R1, 1) and store(1, a.ARM_REG_R1, a.ARM_REG_R0, 4) and
            mov(2, a.ARM_REG_R2, 0xc7) and ins[3].id == a.ARM_INS_LSL and
            len(shift) == 3 and shift[0].reg == shift[1].reg == a.ARM_REG_R2 and
            shift[2].type == a.ARM_OP_IMM and shift[2].imm == 23 and
            store(4, a.ARM_REG_R1, a.ARM_REG_R2, 0) and mov(5, a.ARM_REG_R3, 0) and
            store(6, a.ARM_REG_R3, a.ARM_REG_R2, 8) and
            store(7, a.ARM_REG_R1, a.ARM_REG_R0, 0x2c))


def controller_initializer(image: bytes, at: int) -> bool:
    """Match the paired memory controller and auxiliary port writes."""
    facts = facts_for(image)
    if not facts.view.covers(at, 24, phase='reset', bank='primary'):
        return False
    words = struct.unpack_from('<4H', image, at)
    return (words[0] & 0xff00 == 0x4900 and words[1] & 0xff00 == 0x4800 and
            words[2] & 0xff00 == 0xb500 and words[3] == 0x6001 and
            facts.thumb_literal_value(at + 2, 0) == 0x60000100 and
            _controller_tail(image, at + 8))


def boot_config_inputs(image: bytes) -> frozenset[int]:
    if len(image) < 4:
        return frozenset()
    vector = struct.unpack_from('<I', image)[0]
    if vector & 0xff000000 != 0xea000000:
        return frozenset()
    displacement = (vector & 0xffffff) << 2
    if displacement & 0x02000000:
        displacement -= 0x04000000
    entry = 8 + displacement
    if entry < 0 or entry + 12 > min(len(image), 0x10000):
        return frozenset()
    candidates = []
    # shortcut: only nearby reset inputs are scanned; extend when later paths are linked.
    for pc in range(entry, min(entry + 0x300, len(image) - 11), 4):
        load, read, mask = struct.unpack_from('<3I', image, pc)
        if load & 0xffff0000 != 0xe59f0000:
            continue
        literal = pc + 8 + (load & 0xfff)
        if literal > len(image) - 4:
            continue
        address = struct.unpack_from('<I', image, literal)[0]
        expected = _INPUT_MASKS.get(address)
        base, value = (load >> 12) & 15, (read >> 12) & 15
        if (expected is not None and read & 0xfff00fff == 0xe5900000 and
                (read >> 16) & 15 == base and mask & 0xffe00fff == 0xe2000000 | expected and
                (mask >> 16) & 15 == value):
            candidates.append((pc, literal, address))
    if not candidates:
        return frozenset()
    facts = facts_for(image)
    function = facts.function(CodeAddress(entry, 'arm', 'reset', 'primary'), budget=512)
    instructions = {pc.address for pc in function.instructions}
    return frozenset(address for pc, literal, address in candidates
                     if pc in instructions and
                     facts.view.covers(literal, 4, phase='reset', bank='primary'))


def config_boot_features(image: bytes) -> tuple[bool, bool]:
    """Resolve high reset calls and their low-image control initializer."""
    inputs = boot_config_inputs(image)
    if not inputs:
        return False, False
    vector = struct.unpack_from('<I', image)[0]
    displacement = (vector & 0xffffff) << 2
    if displacement & 0x02000000:
        displacement -= 0x04000000
    entry = 8 + displacement
    facts = facts_for(image)
    function = facts.function(CodeAddress(entry, 'arm', 'reset', 'primary'), budget=512)
    instructions = {pc.address for pc in function.instructions}
    shadow = controller = False
    # shortcut: only direct literal high calls are followed; extend for other reset forms.
    for pc in range(entry, min(entry + 0x300, len(image) - 7), 4):
        load, call = struct.unpack_from('<2I', image, pc)
        if pc not in instructions or load & 0xfffff000 != 0xe59f0000 or call != 0xe12fff30:
            continue
        literal = pc + 8 + (load & 0xfff)
        if literal > len(image) - 4 or not facts.view.covers(literal, 4, phase='reset', bank='primary'):
            continue
        target = struct.unpack_from('<I', image, literal)[0]
        if not 0xffff0000 <= target < 0xffff3000:
            continue
        at = target & 0xfffe
        if at + 16 > len(image) or not facts.view.covers(at, 16, phase='reset', bank='primary'):
            continue
        if target & 1:
            words = struct.unpack_from('<4H', image, at)
            if words[0] & 0xff00 == 0x4900 and words[1:] == (0x2001, 0x7008, 0x4770):
                ref = ((at + 4) & ~3) + (words[0] & 0xff) * 4
                if (ref <= len(image) - 4 and facts.view.covers(ref, 4, phase='reset', bank='primary') and
                        0xffff0000 <= struct.unpack_from('<I', image, ref)[0] < 0xffff3000):
                    shadow = True
            if controller_initializer(image, at):
                shadow = controller = True
        elif 0x80005320 in inputs and at + 28 <= len(image):
            words = struct.unpack_from('<7I', image, at)
            if (words[0] == 0xe92d4008 and words[1] & 0xff000000 == 0xeb000000 and
                    words[2] & 0xff000000 == 0xeb000000 and
                    words[3] & 0xfffff000 == 0xe59f0000 and
                    words[4:6] == (0xe5900320, 0xe3100010)):
                ref = at + 20 + (words[3] & 0xfff)
                if (ref <= len(image) - 4 and facts.view.covers(ref, 4, phase='reset', bank='primary') and
                        struct.unpack_from('<I', image, ref)[0] == 0x80005000):
                    shadow = True
    return shadow, controller
