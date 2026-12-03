"""Source-bound whole-primary Atmel ID command path and NV partition."""
from __future__ import annotations
import hashlib
import struct

# shortcut: only this paired-return reset/copier class; upgrade when another reset path is proven.
_ROOT = '49ba7560c99929200524c26bdc6550210631655b26b9868bbc400f4505f700b3'
_APP = 'c1577c3b3d88498857c5e3a220d986d3461a6a9ab2ceaeb33b14c0c246195e31'
_COPY = '7c3f7603efe3de0118c32efb0ae06dbdb5356e7bc2a0ebf53b2697f7dfc0ccbc'
_READER = '7c0bdb60ce3cdade40c91a162f9cd5750ef0b40f32a2352c08fb88565c96a49d'


def find_atmel_primary_profile(image: bytes, ram_base: int, ram_size: int):
    """Resolve one reset-copied ARM ID reader selected by a ROM descriptor."""
    def word(at):
        return struct.unpack_from('<I', image, at)[0] if 0 <= at <= len(image) - 4 else None

    def body(at, size, digest):
        return (at is not None and 0 <= at <= len(image) - size and
                hashlib.sha256(image[at:at + size]).hexdigest() == digest)

    def branch(at, opcode):
        op = word(at)
        if op is None or op >> 24 != opcode:
            return None
        delta = (op & 0xffffff) << 2
        return at + 8 + delta - (0x4000000 if delta & 0x2000000 else 0)

    def literal(at):
        op = word(at)
        if op is None or op & 0x0f7f0000 != 0x051f0000:
            return None
        return word(at + 8 + (op & 0xfff) * (1 if op & 0x800000 else -1))

    def thumb_literal(at):
        if not 0 <= at <= len(image) - 2:
            return None
        op = struct.unpack_from('<H', image, at)[0]
        return word(((at + 4) & ~3) + (op & 255) * 4) if op & 0xf800 == 0x4800 else None

    def ram(at, size):
        return at is not None and size > 0 and ram_base <= at < at + size <= ram_base + ram_size

    if (not isinstance(image, (bytes, bytearray)) or type(ram_base) is not int or type(ram_size) is not int or ram_size <= 0 or
            ram_base < 0 or ram_base + ram_size > 0x100000000 or len(image) != 0x200000):
        return None
    root = branch(0, 0xea)
    if not body(root, 0xc8, _ROOT):
        return None
    app = branch(root + 0xc8, 0xea)
    if not body(app, 0x28, _APP):
        return None
    pointer = literal(root + 0x6c)
    if pointer is None or not pointer & 1:
        return None
    copy = pointer - 1
    if not body(copy, 0x98, _COPY):
        return None
    table = app + 0x28
    if any(thumb_literal(copy + offset) != table + field for offset, field in
           ((0x50, 4), (0x54, 8), (0x5a, 0), (0x76, 12), (0x7a, 16))):
        return None
    source, target, size, zero, zero_size = struct.unpack_from('<5I', image, table)
    if (not ram(target, size) or not ram(zero, zero_size) or zero != target + size or
            (source | target | size | zero | zero_size) & 3 or size < 0xf0 or source + size > len(image) or
            not body(source + 0x50, 0x9c, _READER)):
        return None
    global_address = word(source + 0xec)
    if (not ram(global_address, 12) or global_address & 3 or not target + 8 <= global_address <= target + size - 12):
        return None
    pool = source + global_address - target
    descriptor, end, base, wrapper, last = struct.unpack_from('<5I', image, pool - 8)
    if (end != 0 or base != 0 or last != 0 or not wrapper & 1 or
            descriptor & 3 or not 0 <= descriptor <= len(image) - 0x40):
        return None
    # The source-owned partition uses the last five 64 KiB sectors. The full
    # bottom-boot geometry comes from the AT49BV1614 data sheet (0925K).
    if (struct.unpack_from('<6I', image, descriptor + 4) != (5, *([0x10000] * 5)) or
            struct.unpack_from('<5I', image, descriptor + 28) !=
            (0x00c0001f, 0, 2, 0xd8000, 0x28000)):
        return None
    callbacks = struct.unpack_from('<4I', image, descriptor + 48)
    if any(not address & 1 or not 0 <= address - 1 < len(image) - 2 for address in callbacks):
        return None
    wrapper -= 1
    if (wrapper & 3 or not 0 <= wrapper <= len(image) - 0x16 or
            image[wrapper:wrapper + 2] != bytes.fromhex('00b5') or
            image[wrapper + 4:wrapper + 8] != bytes.fromhex('18470000') or
            thumb_literal(wrapper + 2) != wrapper + 8 or
            branch(wrapper + 8, 0xeb) != target + 0x50 or
            literal(wrapper + 12) != (wrapper + 0x14) | 1):
        return None
    regions = ((8, 0x2000), (2, 0x8000), (30, 0x10000))
    return 0, 0x200000, regions, 0x1f, 0xc0
