"""Evidence-based discovery of on-chip register layouts.

Offsets in evidence refer to bytes in the supplied firmware image.
"""
from dataclasses import dataclass
from functools import lru_cache
import re
import struct


@dataclass(frozen=True, slots=True)
class Evidence:
    address: int
    instruction: int
    literal: int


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
_THUMB_LOAD = re.compile(b'(?=[\\x00-\\xff][\\x48-\\x4f])')


def _scan(image):
    found = {name: {} for name in ('uart', 'irq', 'timer', 'gpio', 'sbi', 'watchdog')}
    # shortcut: only adjacent Thumb literal loads and memory accesses, upgrade
    # with bounded control-flow/dataflow proof for other instruction sequences.
    for match in _THUMB_LOAD.finditer(image):
        pc = match.start()
        if pc & 1 or pc + 4 > len(image):
            continue
        op, access = struct.unpack_from('<HH', image, pc)
        literal = ((pc + 4) & ~3) + 4 * (op & 255)
        if literal + 4 > len(image):
            continue
        value = struct.unpack_from('<I', image, literal)[0]
        width = {0x6000: 4, 0x6800: 4, 0x7000: 1, 0x7800: 1,
                 0x8000: 2, 0x8800: 2}.get(access & 0xf800)
        if width is None or (access >> 3) & 7 != (op >> 8) & 7:
            continue
        address = value + ((access >> 6) & 31) * width
        entry = _REGISTERS.get(address)
        if entry is None:
            continue
        name, variant, base = entry
        found[name].setdefault((variant, base), Evidence(address, pc, literal))
    return found


def _block(variants):
    if not variants:
        return BlockLayout('unknown', None, 'unknown', (), 'no supported instruction path')
    evidence = tuple(variants.values())
    if len(variants) != 1:
        return BlockLayout('unknown', None, 'unknown', evidence, 'multiple layouts have instruction evidence')
    variant, base = next(iter(variants))
    return BlockLayout(variant, base, 'medium', evidence)


@lru_cache(maxsize=1)
def chip_layout(image: bytes) -> ChipLayout:
    """Identify independently evidenced block layouts from immutable bytes."""
    if not isinstance(image, bytes):
        raise TypeError('image must be bytes')
    found = _scan(image)
    blocks = tuple(_block(found[name]) for name in ('uart', 'irq', 'timer', 'gpio', 'sbi', 'watchdog'))
    evidence = tuple(e for block in blocks for e in block.evidence)
    # The later UART and IRQ combination is shared by both generations.
    families = {('7ac', '620'): 'MSM5000', ('7ac', 'fb0'): 'MSM5105',
                ('f0c', 'c80'): 'MSM5100/MSM5500'}
    family = families.get((blocks[0].variant, blocks[1].variant), 'unknown')
    reason = ('block evidence does not distinguish chip families' if family == 'unknown'
              else 'MSM5100 and MSM5500 share these block layouts' if '/' in family else '')
    return ChipLayout(family, *blocks, 'medium' if family != 'unknown' else 'unknown', evidence, reason)
