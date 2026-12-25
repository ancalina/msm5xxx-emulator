"""Restore download images that leave out the NOR range between two segments.

The firmware's own checksum routine names the flash ranges it covers. A file
that stores its last range directly behind the previous one is recognised only
when that routine's sum over the restored layout equals the stored word.
"""
from __future__ import annotations

import re
import struct

from .arm import arm_vector_score

_HEADER_LIMIT = 0x100
_SECTOR = 0x10000
_MAX_FLASH = 0x2000000

# One loop: service the watchdog every 64 KiB, add a halfword, advance.
_SERVICE = rb"\x23\x04\x01\xd1\x0a\x70\x0d\x70"
_ADD = rb"\x23\x88\x02\x34\xdb\x19\x1f\x04"
_LIMIT = rb"(?:\x3f\x0c(.)\x23([\x00-\xff][\x00-\x07])|(.)\x4b\x3f\x0c)"
_LOOP = _SERVICE + _ADD + _LIMIT + rb"\x9c\x42[\xf2\xf3]\xd3"
_START = rb"(.)\x24([\x00-\xff][\x00-\x07])"
# PUSH {r4,r5,r7,lr}; sum=0; first start; enter critical section; watchdog port.
_ROUTINE = re.compile(
    rb"\xb0\xb5\x00\x27" + _START + rb".[\xf0-\xf7].[\xf8-\xff].\x49\x01\x22\x00\x25"
    + _LOOP + _START + _LOOP + _START + _LOOP
    # Subtract the stored word itself from the sum.
    + rb"(.)\x49\x09\x88\x79\x1a\x0f\x04\x3f\x0c", re.DOTALL)


def _shifted(immediate: bytes, shift: bytes, register: int) -> int | None:
    op = struct.unpack("<H", shift)[0]
    if op >> 11 or op & 7 != register or op >> 3 & 7 != register:
        return None
    return immediate[0] << (op >> 6 & 31)


def _literal(image: bytes, at: int, immediate: bytes) -> int | None:
    position = ((at + 4) & ~3) + immediate[0] * 4
    return struct.unpack_from("<I", image, position)[0] if position + 4 <= len(image) else None


def _checksum_plan(image: bytes) -> tuple[tuple[tuple[int, int], ...], int] | None:
    """Return the covered flash ranges and the address of the stored sum."""
    plans = set()
    for match in _ROUTINE.finditer(image):
        if match.start() & 1:
            continue
        ranges = []
        for index in range(3):
            group = index * 5 + 1
            start = _shifted(match[group], match[group + 1], 4)
            if match[group + 2] is not None:
                end = _shifted(match[group + 2], match[group + 3], 3)
            else:
                end = _literal(image, match.start(group + 4), match[group + 4])
            ranges.append((start, end))
        stored = _literal(image, match.start(16), match[16])
        if any(value is None or value & 1 for pair in ranges for value in pair) or stored is None or stored & 1:
            continue
        flat = [value for pair in ranges for value in pair]
        if flat != sorted(set(flat)) or flat[-1] > _MAX_FLASH or not ranges[0][0] <= stored < ranges[0][1]:
            continue
        plans.add((tuple(ranges), stored))
    return plans.pop() if len(plans) == 1 else None


def _sum(data: bytes) -> int:
    return sum(struct.unpack(f"<{len(data) // 2}H", data))


def compact_segments(raw: bytes) -> tuple[tuple[int, bytes], ...] | None:
    """Return (flash address, bytes) segments of a proven compacted file."""
    sectors = None
    if raw.startswith(b"SKD File"):
        # The primary image precedes auxiliary loaders and sector lists.
        if len(raw) < 0xB0:
            return None
        offset, length = struct.unpack_from("<I12xI", raw, 0x20)
        table, count = struct.unpack_from("<II", raw, 0xA8)
        if not (0xB0 <= offset <= offset + length <= table
                and count >= 2 and table + 4 * count <= len(raw)):
            return None
        body = raw[offset:offset + length]
        if arm_vector_score(body) != 8:
            return None
        sectors = memoryview(raw)[table:table + 4 * count]
    else:
        header = next((offset for offset in range(0, _HEADER_LIMIT + 1, 4)
                       if arm_vector_score(raw, offset) == 8), None)
        if header is None:
            return None
        body = raw[header:]
    plan = _checksum_plan(body)
    if plan is None:
        return None
    ranges, stored = plan
    split, (base, end) = ranges[-2][1], ranges[-1]
    size = split + end - base
    if sectors is not None:
        # The erase list also covers unprogrammed sectors. Only map the
        # contiguous tail corroborated by the checksum loop.
        count = (end - base + _SECTOR - 1) // _SECTOR
        if len(body) != size or len(sectors) < (count + 1) * 4:
            return None
        tail = struct.unpack_from(f"<{count + 1}I", sectors, len(sectors) - (count + 1) * 4)
        if tail[-1] != 0xFFFF or tail[:-1] != tuple(range(base, end, _SECTOR)):
            return None
        base = tail[0]
    # A file that already reaches the last range is a plain flash image.
    if split == base or not size <= len(body) < end:
        return None
    total = sum(_sum(body[first:last]) for first, last in ranges[:-1]) + _sum(body[split:size])
    expected = struct.unpack_from("<H", body, stored)[0]
    if total - expected & 0xFFFF != expected:
        return None
    return (0, body[:split]), (base, body[split:size])


def flash_image(segments: tuple[tuple[int, bytes], ...]) -> bytes:
    """Lay the segments out on erased flash up to the last whole sector."""
    end = max(base + len(data) for base, data in segments)
    image = bytearray(b"\xff" * (end + _SECTOR - 1 & -_SECTOR))
    for base, data in segments:
        image[base:base + len(data)] = data
    return bytes(image)
