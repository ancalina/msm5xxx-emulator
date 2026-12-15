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


# Each entry is a register address, block, layout name and block base.
_REGISTERS = {
    0x030007b4: ('uart', '7ac', 0x030007ac),
    0x03000f14: ('uart', 'f0c', 0x03000f0c),
    0x03000b14: ('uart', 'b0c', 0x03000b0c),
    0x03000620: ('irq', '620', 0x03000620),
    0x03000c80: ('irq', 'c80', 0x03000c80),
    0x03000fb0: ('irq', 'fb0', 0x03000fb0),
    0x04800020: ('timer', 'pause', 0x04800020),
    0x03000660: ('gpio', '660', 0x03000660),
    0x03000780: ('sbi', '780', 0x03000780),
}
_THUMB_LOAD = re.compile(b'[\\x48-\\x4f]')
_LITERAL_VALUES = frozenset(address - width * offset for address in _REGISTERS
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


def _scan(image):
    found = {name: {} for name in ('uart', 'irq', 'timer', 'gpio', 'sbi', 'watchdog', 'revision')}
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
            width = {0x6000: 4, 0x6800: 4, 0x7000: 1, 0x7800: 1,
                     0x8000: 2, 0x8800: 2}.get(access & 0xf800)
            if width is None or (access >> 3) & 7 != (op >> 8) & 7:
                continue
            address = value + ((access >> 6) & 31) * width
            entry = _REGISTERS.get(address)
            if entry is not None:
                name, variant, base = entry
                found[name].setdefault((variant, base), Evidence(address, pc, literal))

    # Merge overlapping PC-relative reach windows before visiting load sites.
    # No image-sized index, decoded copy, or per-literal rescanning is needed.
    for suffix, prefix_size in ((b'\x00\x03', 2), (b'\xff\x7f\x04', 1), (b'\x80\x04', 2)):
        pos = 0
        begin = end = -1
        while (pos := image.find(suffix, pos)) >= 0:
            literal = pos - prefix_size
            pos += 1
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


def chip_layout(image: bytes) -> ChipLayout:
    """Identify independently evidenced block layouts from immutable bytes."""
    if type(image) is not bytes:
        raise TypeError('image must be bytes')
    from .facts import facts_for
    return facts_for(image).memo('chip-layout', (), lambda: _detect_layout(image))


def _add_access_evidence(found, accesses):
    """Add unambiguous access evidence where the original path has no result."""
    candidates = {name: {} for name in ('uart', 'irq', 'timer', 'gpio', 'sbi', 'watchdog')}
    for access in accesses:
        entry = _REGISTERS.get(access.address)
        if entry is None:
            continue
        name, variant, base = entry
        # Status addresses can have write aliases or belong to another device.
        if name in ('uart', 'irq') and access.operation != 'read':
            continue
        evidence = Evidence(access.address, access.pc, None)
        candidates[name].setdefault((variant, base), evidence)
        if (access.address == 0x03000fb0 and access.operation == 'read'
                and access.tested_mask & 0x100):
            found['revision'].setdefault(('fb0', access.address), evidence)
    for name, variants in candidates.items():
        # Preserve established paths; isolated extra addresses can be aliases
        # or secondary devices and do not invalidate those paths.
        if not found[name]:
            found[name].update(variants)


def _detect_layout(image):
    from .register_access import register_access
    found = _scan(image)
    _add_access_evidence(found, register_access(image))
    return _build_layout(found)


def _build_layout(found):
    blocks = tuple(_block(found[name]) for name in ('uart', 'irq', 'timer', 'gpio', 'sbi', 'watchdog'))
    evidence = tuple(e for block in blocks for e in block.evidence)
    # A load of the later-generation fb0 register supplements the shared
    # f0c/c80 layout; without it this is the common MSM5100-style layout.
    uart, irq = blocks[0].variant, blocks[1].variant
    revision = tuple(found['revision'].values())
    if uart == '7ac' and irq == '620':
        family = 'MSM5000-style'
    elif uart == '7ac' and irq == 'fb0':
        family = 'MSM5105-style'
    elif uart == 'f0c' and (irq == 'c80' or (revision and any(variant == 'c80' for variant, _ in found['irq']))):
        family = 'MSM5500-style' if revision else 'MSM5100-style'
    else:
        family = 'unknown'
    reason = ('no distinctive combination of UART and IRQ evidence' if family == 'unknown'
              else 'shared f0c/c80 layout; MSM5500 without fb0 evidence is indistinguishable'
              if family == 'MSM5100-style' else '')
    return ChipLayout(family, *blocks, 'medium' if family != 'unknown' else 'unknown',
                      evidence + revision, reason)
