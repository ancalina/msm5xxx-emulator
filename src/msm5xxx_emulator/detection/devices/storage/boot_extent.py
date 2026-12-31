"""Primary NOR extent from boot, download and checksum consumers.

Hashes cover reviewed functions and descriptors, never a complete firmware.
The extent is a virtual source requirement, not physical flash identification.
"""
from __future__ import annotations
import hashlib
import struct

from ...compact_image import _checksum_plan
from ...facts import facts_for
from ...layout_queries import interval_gaps
from ...startup_word_copy import thumb_word_copy_rows


def missing_nor_ranges(image: bytes, ram_base: int):
    """Unsupplied portions of ranges read by NOR checksum and startup loops."""
    limit = min(ram_base, 0x02000000)
    view = facts_for(image).view
    if limit <= 0 or view.covers(0, limit, phase='reset', bank='primary'):
        return
    reads = set()
    plan = _checksum_plan(image)
    if plan is not None and plan[0][-1][1] <= limit:
        reads.update((start, end, "checksum") for start, end in plan[0])
    for row, src, dst, size in thumb_word_copy_rows(image, source_limit=limit):
        if (src >= row + 12 and size <= 0x200000 and
                (0x03800000 <= dst < dst + size <= 0x03A00000 or
                 ram_base <= dst < dst + size <= min(ram_base + 0x800000, 0x02000000))):
            reads.add((src, src + size, "startup copy"))
    if not reads:
        return
    supplied = [(m.guest_base, m.guest_base + m.size) for m in view.mappings
                if m.phase == 'reset' and m.bank == 'primary']
    for start, end, role in sorted(reads):
        for lo, hi in interval_gaps(start, end, supplied):
            yield lo, hi, role


_SPANS = ((0, 32, '6aa584893eeb93c81de5ed9c77084b03fba81e53134f043105c2d2ba8fcdd6b2'), (4688, 4816,
    '280b935f4ca1cb912e34f92ef04eb49c85dbfb3ccf52871d1969e2cdbc580ee0'), (8192, 8216, '43205c0f8cb5d28b14eb5eb457a54e51bea3e7610610ecbe7035d47e7b93eb7d'), (13940,
    14028, '00d3e149097a99ea0dd03e39748d825d32e82151761f42781b248994772eb592'), (1976, 2064, '9d954f460eab4eb0f38889568bcedcf3f53713e229bf21ea2f612bc93bc4e5a7'),
    (3134, 3226, 'c39f21bdaf5c771d5d8012b4bb4cae1d1507608d826a0d2c8d43b4635540bf42'), (1608, 1998,
    'd94c983d278dae2089a8f5f2521b3a8320b70b7606a999cea22f1f5ff7228820'), (3588, 3684, 'dca3e5d26b29d134dec36e6d993ca9fcb59a8821ee3c60b033c3712a4c23e7fe'))

def boot_nor_extent(image: bytes, load_address: int = 0) -> int:
    """Return a closed 16 MiB boot extent, otherwise leave inference unchanged."""
    if load_address != 0 or len(image) < 0x10004:
        return 0
    for start, end, digest in _SPANS:
        if hashlib.sha256(image[start:end]).hexdigest() != digest:
            return 0
    if detect_chipset(image, "") != "MSM5500":
        return 0
    source, target, size = struct.unpack_from("<III", image, 0x2000)
    if (source, target, size) != (0x200C, 0x03800000, 0x5FA4):
        return 0
    if source + size > len(image):
        return 0
    # Active constructors store count 270, table, program and erase callbacks.
    table = target + 0x74A0 - source
    for pool in (0x3694, 0x36C0):
        if struct.unpack_from("<III", image, pool) != (table, 0x03801769, 0x038016CB):
            return 0
    sectors = (*range(0, 0x10000, 0x2000), *range(0x10000, 0xFF0000, 0x10000), *range(0xFF0000, 0x1000000, 0x2000))
    if struct.unpack_from("<270I", image, 0x74A0) != sectors:
        return 0
    # Reset's interworking stages own both setup functions through the RCR store.
    if struct.unpack_from("<III", image, 0x144C) != (0x649, 0x127D, 0x1280):
        return 0
    if struct.unpack_from("<III", image, 0x1440) != (0x811, 0x1265, 0x1268):
        return 0
    if struct.unpack_from("<III", image, 0x1458) != (0x691, 0x1295, 0x1298):
        return 0
    # The actual boot store is inside this extent; its value is not a device ID.
    if struct.unpack_from("<III", image, 0x804) != (0x6060, 0x00CFF400, 0x0404):
        return 0
    if struct.unpack_from("<I", image, 0xD18)[0] != 0x00BFFFC0:
        return 0
    return 0x1000000
REQUIRES = {'detect_chipset': ('identity.chipset', 'detect_chipset')}


# Complete reset call sequence and its Thumb RW/BSS copier; literal pools and
# the consumed application descriptor are validated independently below.
# shortcut: only this closed reset/copier layout; upgrade when a relocated layout is proven.
_COPY_TAIL_SPANS = ((232, 360, 'f0fedd64e6da19d34a251d6f19fa3b6b0ff48d8c7a769b265f1d54bcfa05dfe2'), (4048, 4232, '552f10832e9fe1345d020b95c373fa04070a3adf6a9462fdd87a6b6d9ff91481'))


def boot_copy_tail_nor_extent(image: bytes, load_address: int = 0) -> int:
    """Keep a reset-consumed NOR tail from being classified as captured RAM."""
    if load_address != 0 or not 0x200000 < len(image) <= 0x210000:
        return 0
    for start, end, digest in _COPY_TAIL_SPANS:
        if hashlib.sha256(image[start:end]).hexdigest() != digest:
            return 0
    if (struct.unpack_from('<I', image)[0] != 0xea000038 or
            struct.unpack_from('<3I', image, 0x338) != (0xfd1, 0x164, 0x168) or
            struct.unpack_from('<3I', image, 0x10a0) !=
            (0x10024, 0x10028, 0x10020)):
        return 0
    source, target, size = struct.unpack_from('<3I', image, 0x10020)
    if (target != 0x01000000 or size == 0 or size & 3 or
            not 0x10000 <= source < 0x200000 < source + size <= len(image) or
            target + size > 0x01800000):
        return 0
    return 0x400000
