"""Alternative ARM startup evidence for captures without leading vectors."""
import re
import struct

from ...arm import arm_b_target, arm_literal_value


def _copy_entry(image):
    # Two post-increment copy loops followed by a transfer after installing vectors.
    loop = struct.pack('<4I', 0xe4903004, 0xe4813004, 0xe1510002, 0x3afffffb)
    for match in re.finditer(re.escape(loop), image):
        first = match.start()
        second = first + 28
        if first < 20 or first % 4 or not image.startswith(loop, second):
            continue
        source = arm_literal_value(image, first - 20, 2)
        dest = arm_literal_value(image, second - 12, 1)
        size = arm_literal_value(image, first - 8, 2)
        entry = arm_literal_value(image, second + 16, 15)
        length = arm_literal_value(image, second - 8, 2)
        if (length and length >= 32 and dest == 0 and source and size and entry and not entry % 4
                and image.startswith(struct.pack('<I', 0xe0820000), first - 16)
                and all(image.startswith(struct.pack('<I', 0xe0812002), pos - 4)
                        for pos in (first, second))
                and source + size + length <= len(image)
                and all(arm_b_target(image, source + size + n) is not None for n in range(0, 32, 4))):
            return f'ARM copy loops at {first:#x}, vectors at {source + size:#x}, entry {entry:#x}'


def _banked_entry(image):
    # shortcut: extend these instruction forms when another startup ABI is verified.
    # SVC startup shares the initial SP across undefined and abort modes.
    stacks = struct.pack('<5I', 0xe321f0db, 0xe1a0d000, 0xe321f0d7, 0xe1a0d000, 0xe321f0d3)
    for match in re.finditer(re.escape(stacks), image):
        pc = match.start() - 4
        if pc % 4 or pc < 12 or pc + 36 > len(image):
            continue
        if struct.unpack_from('<I', image, pc)[0] not in (0xe1a0d000, 0xe1a0000d):
            continue
        if not any(pc >= n and image.startswith(struct.pack('<I', 0xe321f0d3), pc - n) for n in (12, 16, 20)):
            continue
        for call in (pc + 28, pc + 32):
            op, = struct.unpack_from('<I', image, call)
            if op & 0xfffffff0 != 0xe12fff30:
                continue
            target = arm_literal_value(image, call - 4, op & 15)
            if target and target != 0xffffffff:
                return f'ARM banked stacks at {pc:#x}, BLX literal {target:#x}'


# Require a reset branch, four exception slots and both interrupt slots.
_SLOT = rb'(?:...\xea|.[\xf0-\xff][\x1f\x9f]\xe5)'
_TABLE = re.compile(rb'(?=...\xea' + _SLOT + rb'{4}....' + _SLOT + rb'{2})', re.S)


def _embedded_vectors(image):
    for match in _TABLE.finditer(image):
        vector = match.start()
        if vector % 4:
            continue
        pc = arm_b_target(image, vector)
        if pc is None or pc < 0 or pc + 36 > len(image):
            continue
        ops = struct.unpack_from('<9I', image, pc)
        # Mode-specific stack loads, a literal stack followed by MOV SP,
        # or SVC initialization walking a function table through IRQ mode.
        if ((ops[:6:2] == (0xe321f0d7, 0xe321f0db, 0xe321f0d1)
             and all(arm_literal_value(image, pc + n, 13) for n in (4, 12, 20)))
            or (ops[1] == 0xe1a0d000 and arm_literal_value(image, pc, 0))
            or (ops[0] == 0xe321f0d3 and arm_literal_value(image, pc + 4, 4)
                and ops[5:] == (0xe321f0d2, 0xe1a0e004, 0xe321f0d3, 0xe12fff30))):
            return f'ARM vectors at {vector:#x}, reset initialization at {pc:#x}'


def startup_evidence(image):
    return _banked_entry(image) or _copy_entry(image) or _embedded_vectors(image)
