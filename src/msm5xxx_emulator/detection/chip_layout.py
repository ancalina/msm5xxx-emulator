"""Evidence-based discovery of on-chip register layouts.

Offsets in evidence refer to bytes in the supplied firmware image.
"""
from dataclasses import dataclass
import re
import struct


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
_AUX_ADDRESSES = (0x03000c40, 0x030007a0, 0x03000a00, 0x03000a04, 0x03000cc4, 0x03000ccc)
_THUMB_LOAD = re.compile(b'[\\x48-\\x4f]')
_PAUSE_SUFFIX = re.compile(b'\x80\x04')
_BELOW_PAUSE_SUFFIX = re.compile(b'\x7f\x04')
_UART_800_LITERAL = re.compile(b'\x10\x0f\x00\x80')
_LITERAL_VALUES = frozenset(address - width * offset
                            for address in (*_REGISTERS, *_AUX_ADDRESSES)
                            for width in (1, 2, 4) for offset in range(32)) | {0x03000fb0}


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


def _scan(image):
    found = {name: {} for name in _FOUND_KEYS}
    view = memoryview(image)

    def scan_sites(begin, end):
        # shortcut: only adjacent Thumb literal loads and memory accesses;
        # upgrade with bounded dataflow for other instruction sequences.
        for match in _THUMB_LOAD.finditer(image, begin + 1, end + 1):
            pc = match.start() - 1
            if pc & 1 or pc + 4 > len(view):
                continue
            op, access = struct.unpack_from('<HH', view, pc)
            literal = ((pc + 4) & ~3) + 4 * (op & 255)
            if literal + 4 > len(view):
                continue
            value = struct.unpack_from('<I', view, literal)[0]
            if value not in _LITERAL_VALUES:
                continue
            if value == 0x03000fb0:
                found['revision'].setdefault(('fb0', value), Evidence(value, pc, literal))
            if value == 0x03000b14 and _b0c_transmit(view, pc, (op >> 8) & 7):
                found['uart'].setdefault(('b0c', 0x03000b0c), Evidence(value, pc, literal))
            opcode = access & 0xf800
            width = {0x6000: 4, 0x6800: 4, 0x7000: 1, 0x7800: 1,
                     0x8000: 2, 0x8800: 2}.get(opcode)
            if width is None or (access >> 3) & 7 != (op >> 8) & 7:
                continue
            address = value + ((access >> 6) & 31) * width
            is_read = opcode in (0x6800, 0x7800, 0x8800)
            _record_access(found, address, width, is_read, Evidence(address, pc, literal))

    # Merge overlapping PC-relative reach windows before visiting load sites.
    # No image-sized index, decoded copy, or per-literal rescanning is needed.
    def suffix_positions(suffix, prefix_size):
        if suffix == b'\x80\x04':
            yield from (match.start() for match in _PAUSE_SUFFIX.finditer(image))
            return
        if suffix == b'\xff\x7f\x04':
            for match in _BELOW_PAUSE_SUFFIX.finditer(image):
                pos = match.start() - 1
                if pos >= 0 and image[pos] == 0xff:
                    yield pos
            return
        pos = 0
        while (pos := image.find(suffix, pos)) >= 0:
            yield pos
            # A literal must be word-aligned, so skip suffix positions that
            # cannot be the end of an aligned literal.
            pos += ((prefix_size - pos) & 3) or 4

    for suffix, prefix_size in ((b'\x00\x03', 2), (b'\xff\x7f\x04', 1), (b'\x80\x04', 2)):
        begin = end = -1
        for pos in suffix_positions(suffix, prefix_size):
            literal = pos - prefix_size
            if literal < 0 or literal & 3 or literal + 4 > len(view):
                continue
            if struct.unpack_from('<I', view, literal)[0] not in _LITERAL_VALUES:
                continue
            start = max(0, literal - 1024)
            if begin < 0:
                begin, end = start, literal
            elif start <= end:
                end = literal
            else:
                scan_sites(begin, end)
                begin, end = start, literal
        if begin >= 0:
            scan_sites(begin, end)
    return found


def _block(variants):
    if not variants:
        return BlockLayout('unknown', None, 'unknown', (), 'no supported instruction path')
    evidence = tuple(variants.values())
    if len(variants) != 1:
        return BlockLayout('unknown', None, 'unknown', evidence, 'multiple layouts have instruction evidence')
    variant, base = next(iter(variants))
    return BlockLayout(variant, base, 'medium', evidence)


def _thumb_literal_roots(image, value):
    # shortcut: at most 8192 literal matches; upgrade to a compact index if
    # dense images need evidence beyond this limit.
    def positions():
        if value == 0x80000f10:
            yield from (match.start() for match in _UART_800_LITERAL.finditer(image))
            return
        needle = struct.pack('<I', value)
        pos = 0
        while (pos := image.find(needle, pos)) >= 0:
            yield pos
            pos += 1

    for count, literal in enumerate(positions()):
        if count >= 8192:
            break
        if literal & 3:
            continue
        for match in _THUMB_LOAD.finditer(image, max(1, literal - 1023), literal):
            pc = match.start() - 1
            if pc & 1 or pc + 10 > len(image):
                continue
            op = struct.unpack_from('<H', image, pc)[0]
            if ((pc + 4) & ~3) + (op & 255) * 4 == literal:
                yield pc, (op >> 8) & 7, literal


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
        is_read = access.operation == 'read'
        evidence = Evidence(access.address, access.pc, None)
        _record_access(candidates, access.address, access.width, is_read, evidence)
        if (access.address == 0x03000fb0 and is_read and access.tested_mask & 0x100):
            found['revision'].setdefault(('fb0', access.address), evidence)
    # Keep the second UART when other accesses already establish the primary.
    for key, evidence in candidates['uart'].items():
        if key[0] == 'e8c':
            found['uart'].setdefault(key, evidence)
    for name in ('uart', 'irq', 'timer', 'gpio', 'sbi', 'watchdog',
                 'irq_c40', 'tick_timer', 'sbi_a00'):
        # Preserve established paths; isolated extra addresses can be aliases
        # or secondary devices and do not invalidate those paths.
        if not found[name]:
            found[name].update(candidates[name])
    for address, evidence in candidates['third_bank'].items():
        found['third_bank'].setdefault(address, evidence)


def _detect_layout(image):
    from .register_access import register_access
    found = _scan(image)
    _add_access_evidence(found, register_access(image))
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
    secondary_uart = uart_variants.pop(('e8c', 0x03000e8c), None)
    if ({v for v, _ in uart_variants} == {'f0c', '7ac'}
            and len(irq_variants) == 1 and ('c80', 0x03000c80) in irq_variants):
        uart_variants = {('f0c', 0x03000f0c): uart_variants[('f0c', 0x03000f0c)]}
    if not uart_variants and secondary_uart is not None:
        uart_variants[('e8c', 0x03000e8c)] = secondary_uart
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
    secondary_block = (_block({('e8c', 0x03000e8c): secondary_uart})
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
