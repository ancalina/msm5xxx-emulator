"""Evidence-based discovery of on-chip register layouts.

Offsets in evidence refer to bytes in the supplied firmware image.
"""
from dataclasses import dataclass
import re
import struct

from .arm import arm_literal_value


@dataclass(frozen=True, slots=True)
class Evidence:
    address: int
    instruction: int
    literal: int | None


@dataclass(frozen=True, slots=True)
class BlockLayout:
    variant: str
    base: int | None
    confidence: str
    evidence: tuple[Evidence, ...]
    reason: str = ""


@dataclass(frozen=True, slots=True)
class ChipLayout:
    family: str
    uart: BlockLayout
    irq: BlockLayout
    timer: BlockLayout
    gpio: BlockLayout
    sbi: BlockLayout
    watchdog: BlockLayout
    confidence: str
    evidence: tuple[Evidence, ...]
    reason: str = ""
    uart_secondary: BlockLayout = BlockLayout('unknown', None, 'unknown', ())


# Each entry is a register address, block, layout name and block base.
_REGISTERS = {
    0x030007b4: ('uart', '7ac', 0x030007ac),
    0x030007c0: ('uart', '7ac', 0x030007ac),
    0x03000f14: ('uart', 'f0c', 0x03000f0c),
    0x03000b14: ('uart', 'b0c', 0x03000b0c),
    0x03000e94: ('uart', 'e8c', 0x03000e8c),
    0x03000620: ('irq', '620', 0x03000620),
    0x03000c80: ('irq', 'c80', 0x03000c80),
    0x03000fb0: ('irq', 'fb0', 0x03000fb0),
    0x03000a80: ('irq', 'a80', 0x03000a80),
    0x04800020: ('timer', 'pause', 0x04800020),
    **{addr: ('gpio', '660', 0x03000660) for addr in range(0x03000660, 0x03000680, 4)},
    **{addr: ('sbi', '780', 0x03000780) for addr in range(0x03000780, 0x03000790, 4)},
}
_THUMB_LOAD = re.compile(b'[\\x48-\\x4f]')
_UART_800_LITERAL = re.compile(b'\x10\x0f\x00\x80')


def _b0c_transmit(image, root, status_reg):
    """Recognize the linked Thumb status-bit-2 transmit loop."""
    # shortcut: this compiler grammar uses stack slots and a backward branch;
    # upgrade with bounded dataflow for other register allocation strategies.
    status_slots = set()
    data_slots = set()
    data_regs = set()
    for pc in range(root + 2, min(root + 0x48, len(image) - 1), 2):
        op = struct.unpack_from('<H', image, pc)[0]
        if op & 0xfe00 == 0x1c00 and (op >> 6) & 7 == 4 and (op >> 3) & 7 == status_reg:
            data_regs.add(op & 7)
        if op & 0xf800 == 0x9000:
            reg, slot = (op >> 8) & 7, op & 255
            if reg == status_reg:
                status_slots.add(slot)
            if reg in data_regs:
                data_slots.add(slot)
    if not status_slots or not data_slots:
        return False
    end = min(root + 0x300, len(image) - 8)
    for pc in range(root + 2, end, 2):
        load, read, shift, branch = struct.unpack_from('<HHHH', image, pc)
        reg = (load >> 8) & 7
        if (load & 0xf800 != 0x9800 or load & 255 not in status_slots or
            read != 0x7800 | (reg << 3) | reg or
            shift != (29 << 6) | (reg << 3) | reg or branch & 0xff00 != 0xd400):
            continue
        displacement = branch & 255
        target = pc + 10 + (displacement if displacement < 128 else displacement - 256) * 2
        if not root <= target < pc:
            continue
        for point in range(target, pc, 2):
            op, store = struct.unpack_from('<HH', image, point)
            reg = (op >> 8) & 7
            if (op & 0xf800 == 0x9800 and op & 255 in data_slots and
                store & 0xffc0 == 0x7000 and (store >> 3) & 7 == reg):
                return True
    return False


_FOUND_KEYS = (
    'uart', 'irq', 'timer', 'gpio', 'sbi', 'watchdog',
    'revision', 'irq_c40', 'tick_timer', 'sbi_a00', 'third_bank',
)


def _record_access(target, address, width, is_read, evidence):
    entry = _REGISTERS.get(address)
    if entry is not None:
        name, variant, base = entry
        # Status addresses can have write aliases or belong to another device.
        if name in ('uart', 'irq') and not is_read:
            return
        target[name].setdefault((variant, base), evidence)
        return
    if address == 0x03000c40 and is_read:
        target['irq_c40'].setdefault(('c40', 0x03000c40), evidence)
    elif address == 0x030007a0:
        target['tick_timer'].setdefault(('tick', 0x030007a0), evidence)
    elif (address == 0x03000a00 and is_read) or (address == 0x03000a04 and not is_read and width == 4):
        target['sbi_a00'].setdefault(('a00', 0x03000a00), evidence)
    elif address in (0x03000cc4, 0x03000ccc) and not is_read:
        target['third_bank'].setdefault(address, evidence)


def _block(variants):
    if not variants:
        return BlockLayout('unknown', None, 'unknown', (), 'no supported instruction path')
    evidence = tuple(variants.values())
    if len(variants) != 1:
        return BlockLayout('unknown', None, 'unknown', evidence, 'multiple layouts have instruction evidence')
    variant, base = next(iter(variants))
    return BlockLayout(variant, base, 'medium', evidence)


def _thumb_literal_roots(image, value, *, minimum_size=10):
    def positions():
        if value == 0x80000f10:
            yield from (match.start() for match in _UART_800_LITERAL.finditer(image))
            return
        needle = struct.pack('<I', value)
        pos = 0
        while (pos := image.find(needle, pos)) >= 0:
            yield pos
            pos += 1

    def roots_in_window(begin, end):
        for match in _THUMB_LOAD.finditer(image, begin, end):
            pc = match.start() - 1
            if pc & 1 or pc + minimum_size > len(image):
                continue
            op = struct.unpack_from('<H', image, pc)[0]
            literal = ((pc + 4) & ~3) + (op & 255) * 4
            if (literal + 4 <= len(image) and
                    struct.unpack_from('<I', image, literal)[0] == value):
                yield pc, (op >> 8) & 7, literal

    begin = end = None
    for literal in positions():
        if literal & 3:
            continue
        start = max(1, literal - 1023)
        if begin is None:
            begin, end = start, literal
        elif start <= end:
            end = literal
        else:
            yield from roots_in_window(begin, end)
            begin, end = start, literal
    if begin is None:
        return
    yield from roots_in_window(begin, end)


def _uart_800(image):
    for pc, base, literal in _thumb_literal_roots(image, 0x80000f10):
        read, shift, branch, write = struct.unpack_from('<4H', image, pc + 2)
        value = read & 7
        displacement = branch & 255
        if displacement & 128:
            displacement -= 256
        if (read & 0xf800 == 0x7800 and (read >> 3) & 7 == base
                and (read >> 6) & 31 == 4
                and shift == (29 << 6) | (value << 3) | value
                and branch & 0xff00 == 0xd500
                and pc + 10 + displacement * 2 == pc + 2
                and write & 0xf800 == 0x7000 and (write >> 3) & 7 == base
                and (write >> 6) & 31 == 8):
            return Evidence(0x80000f14, pc + 2, literal)
    return None


def _irq_800(image):
    # shortcut: a bounded lexical window recognizes this dispatch grammar;
    # upgrade to control-flow dataflow for other dispatch implementations.
    required = ((0x6800, 0), (0x6800, 4), (0x6000, 0x14), (0x6000, 0x18))
    for pc, base, literal in _thumb_literal_roots(image, 0x80000c80):
        stage = 0
        for point in range(pc + 2, min(pc + 0x140, len(image) - 1), 2):
            op = struct.unpack_from('<H', image, point)[0]
            if stage < len(required) and (op >> 3) & 7 == base:
                access = (op & 0xf800, ((op >> 6) & 31) * 4)
                if access == required[stage]:
                    stage += 1
            if stage == len(required) and op & 0xff87 == 0x4780:
                return Evidence(0x80000c80, pc + 2, literal)
    return None


def chip_layout(image: bytes) -> ChipLayout:
    """Identify independently evidenced block layouts from immutable bytes."""
    if type(image) is not bytes:
        raise TypeError('image must be bytes')
    from .facts import facts_for
    return facts_for(image).memo('chip-layout', (), lambda: _detect_layout(image))


def _add_access_evidence(found, accesses):
    """Add unambiguous access evidence where the original path has no result."""
    candidates = {name: {} for name in _FOUND_KEYS}
    for access in accesses:
        if access.address == 0x03000b14:
            # This status alias is accepted only through a linked polling loop.
            continue
        is_read = access.operation == 'read'
        evidence = Evidence(access.address, access.pc, None)
        _record_access(candidates, access.address, access.width, is_read, evidence)
        if (access.address == 0x03000fb0 and is_read and access.tested_mask & 0x100):
            found['revision'].setdefault(('fb0', access.address), evidence)
    for name in ('uart', 'irq', 'timer', 'gpio', 'sbi', 'watchdog',
                 'irq_c40', 'tick_timer', 'sbi_a00'):
        # Preserve established paths; isolated extra addresses can be aliases
        # or secondary devices and do not invalidate those paths.
        if not found[name]:
            found[name].update(candidates[name])
    # Keep the second UART when other accesses already establish the primary.
    for key, evidence in candidates['uart'].items():
        if key[0] == 'e8c':
            found['uart'].setdefault(key, evidence)
    # Some drivers service both ports through one loop. Require status,
    # command and data or ISR accesses. Initialization writes alone can
    # refer to an unused port.
    for primary, variant, base in ((('7ac', 0x030007ac), '3ac', 0x030003ac),
                                   (('b0c', 0x03000b0c), 'b8c', 0x03000b8c)):
        if len(found['uart']) != 1 or primary not in found['uart']:
            continue
        port = {(item.address - base, item.operation): item for item in accesses
                if item.width == 1 and base <= item.address <= base + 20}
        status = port.get((8, 'read'))
        if (status and (16, 'write') in port and
                ((12, 'read') in port or (12, 'write') in port or (20, 'read') in port or
                 ((16, 'read') in port and (20, 'write') in port))):
            found['uart'][(variant, base)] = Evidence(status.address, status.pc, None)
    for address, evidence in candidates['third_bank'].items():
        found['third_bank'].setdefault(address, evidence)


def _b0c_status_offset_evidence(image, access):
    """Recognize an adjacent byte read at offset four from the b0c base."""
    if (access.isa != 'thumb' or access.address != 0x03000b14 or
            access.width != 1 or access.operation != 'read' or access.pc < 2 or
            access.pc & 1 or
            access.pc + 2 > len(image)):
        return None
    root = access.pc - 2
    load, read = struct.unpack_from('<HH', image, root)
    if (load & 0xf800 != 0x4800 or read & 0xf800 != 0x7800 or
            (read >> 3) & 7 != (load >> 8) & 7 or (read >> 6) & 31 != 4):
        return None
    literal = ((root + 4) & ~3) + (load & 255) * 4
    if (literal + 4 > len(image) or
            struct.unpack_from('<I', image, literal)[0] != 0x03000b10):
        return None
    return Evidence(access.address, root, literal)


def _detect_layout(image):
    from .register_access import register_access
    found = {name: {} for name in _FOUND_KEYS}
    accesses = register_access(image, launch=True)
    seen_b0c_roots = set()
    if b'\x14\x0b\x00\x03' in image:
        for pc, register, literal in _thumb_literal_roots(image, 0x03000b14):
            root = (pc, register, literal)
            seen_b0c_roots.add(root)
            if _b0c_transmit(image, pc, register):
                found['uart'].setdefault(('b0c', 0x03000b0c),
                                         Evidence(0x03000b14, pc, literal))
    for access in accesses:
        if access.isa != 'thumb' or access.address != 0x03000b14 or access.operation != 'read':
            continue
        begin = max(0, access.pc - 0x300)
        for match in _THUMB_LOAD.finditer(image, begin + 1, access.pc + 1):
            pc = match.start() - 1
            if pc & 1 or pc >= access.pc:
                continue
            op = struct.unpack_from('<H', image, pc)[0]
            literal = ((pc + 4) & ~3) + (op & 255) * 4
            if literal + 4 > len(image):
                continue
            if struct.unpack_from('<I', image, literal)[0] not in (0x03000b10, 0x03000b14):
                continue
            root = (pc, (op >> 8) & 7, literal)
            if root in seen_b0c_roots:
                continue
            seen_b0c_roots.add(root)
            if _b0c_transmit(image, root[0], root[1]):
                found['uart'].setdefault(('b0c', 0x03000b0c),
                                         Evidence(0x03000b14, pc, literal))
    has_a80_irq = any(access.address == 0x03000a80 and access.operation == 'read'
                      for access in accesses)
    for access in accesses:
        evidence = _b0c_status_offset_evidence(image, access)
        if evidence is None or found['uart'] and not has_a80_irq:
            continue
        if ('b0c', 0x03000b0c) not in found['uart']:
            # The exact status read is family-specific when paired with a80 IRQ evidence.
            found['uart'] = {('b0c', 0x03000b0c): evidence}
        break
    # Keep linked special cases ahead of single-access evidence; this helper
    # only fills blocks that have no established path.
    _add_access_evidence(found, accesses)
    if (('f0c', 0x03000f0c) in found['uart'] and
            any(variant == 'c80' for variant, _ in found['irq'])):
        for pc, _, literal in _thumb_literal_roots(image, 0x03000fb0, minimum_size=2):
            found['revision'].setdefault(('fb0', 0x03000fb0),
                                         Evidence(0x03000fb0, pc, literal))
    if not found['uart'] and not found['irq'] and not found['irq_c40']:
        uart = _uart_800(image)
        irq = _irq_800(image) if uart else None
        if uart and irq:
            found['uart'][('800-f0c', 0x80000f0c)] = uart
            found['irq'][('800-c80', 0x80000c80)] = irq
    return _build_layout(found)


def _build_layout(found):
    revision = tuple(found['revision'].values())
    third_bank = (tuple(found['third_bank'].values())
                  if len(found['third_bank']) == 2 else ())
    irq_variants = dict(found['irq']) or dict(found['irq_c40'])
    if ({v for v, _ in irq_variants} == {'c80', 'fb0'}
            and ('f0c', 0x03000f0c) in found['uart']
            and (revision or third_bank)):
        irq_variants = {('c80', 0x03000c80): irq_variants[('c80', 0x03000c80)]}
    uart_variants = dict(found['uart'])
    secondary_key = next((key for key in uart_variants if key[0] in ('3ac', 'b8c', 'e8c')), None)
    secondary_uart = uart_variants.pop(secondary_key, None)
    if ({v for v, _ in uart_variants} == {'f0c', '7ac'}
            and len(irq_variants) == 1 and ('c80', 0x03000c80) in irq_variants):
        uart_variants = {('f0c', 0x03000f0c): uart_variants[('f0c', 0x03000f0c)]}
    if not uart_variants and secondary_uart is not None:
        uart_variants[secondary_key] = secondary_uart
        secondary_uart = None
    timer_variants = found['timer'] or found['tick_timer']
    sbi_variants = found['sbi_a00'] or found['sbi']
    blocks = (
        _block(uart_variants),
        _block(irq_variants),
        _block(timer_variants),
        _block(found['gpio']),
        _block(sbi_variants),
        _block(found['watchdog']),
    )
    secondary_block = (_block({secondary_key: secondary_uart})
                       if secondary_uart is not None else
                       BlockLayout('unknown', None, 'unknown', ()))
    evidence = (tuple(e for block in blocks for e in block.evidence) +
                secondary_block.evidence)
    # A load of the later-generation fb0 register or third-bank IRQ writes
    # supplement the shared f0c/c80 layout; without them this is MSM5100-style.
    uart, irq = blocks[0].variant, blocks[1].variant
    extra = revision or third_bank
    if uart == '7ac' and irq == 'c40':
        family = 'MSM3100-style'
    elif uart == '7ac' and irq == '620':
        family = 'MSM5000-style'
    elif uart == '7ac' and irq == 'fb0':
        family = 'MSM5105-style'
    elif uart == 'b0c' and irq == 'a80':
        family = 'MSM6000-style'
    elif uart == '800-f0c' and irq == '800-c80':
        family = 'MSM6xxx-style'
    elif uart == 'f0c' and irq == 'c80':
        family = 'MSM5500-style' if extra else 'MSM5100-style'
    else:
        family = 'unknown'
    reason = ('no distinctive combination of UART and IRQ evidence' if family == 'unknown'
              else 'shared f0c/c80 layout; MSM5500 without fb0 evidence is indistinguishable'
              if family == 'MSM5100-style' else '')
    return ChipLayout(family, *blocks, 'medium' if family != 'unknown' else 'unknown',
                      evidence + extra, reason, secondary_block)


def display_family(layout: ChipLayout, image: bytes, chipset: str, confidence: str) -> tuple[str, str, str]:
    """Describe the hardware evidence without selecting a machine or chipset."""
    # Both ORR encodings set the instruction-cache bit in CP15 c1.
    # Register layouts alone can be shared across core generations.
    for mask in (0xe3800d40, 0xe3800a01):
        control = struct.pack('<3I', 0xee110f10, mask, 0xee010f10)
        cp = next((m.start() for m in re.finditer(re.escape(control), image)
                   if not m.start() % 4), None)
        if cp is None:
            continue
        evidence = f'CP15 instruction cache enable at {cp:#x}'
        if layout.uart.variant == '800-f0c' and layout.irq.variant == '800-c80':
            return ('MSM6xxx-class', 'medium',
                    f'{evidence}, UART 0x80000f0c and IRQ 0x80000c80')
        for reg, sequence, addresses in (
            # Write one repeatedly, or combine adjacent status fields.
            (0, (0xe3a01001, 0xe5801000, 0xeafffffb), (0x8003400c, 0x8001800c, 0xb800010c)),
            (0, (0xe5902518, 0xe590051c, 0xe1a02222, 0xe1820e00), (0x80005000,)),
            # Three bank writes using the same data register.
            (4, (0xe5845000, 0xe59f4030, 0xe5845000, 0xe59f402c, 0xe5845000), (0x80001120,)),
        ):
            pattern = struct.pack(f'<{len(sequence)}I', *sequence)
            for match in re.finditer(re.escape(pattern), image):
                pc = match.start() - 4
                address = arm_literal_value(image, pc, reg)
                if address in addresses:
                    return ('MSM6xxx-class', 'medium',
                            f'{evidence}, register {address:#x} via LDR at {pc:#x}')
    if chipset in ('MSM5000', 'MSM5100', 'MSM5105', 'MSM5500'):
        return chipset, confidence, f'detected chipset {chipset}'
    return 'unknown', 'unknown', 'no specific chipset or independent core evidence'
