"""Chip-select windows of a companion chip whose protocol is not modelled.

The driver reaches the chip through one ARM read accessor and one ARM write
accessor (``ORR r0, r0, #base`` then ``LDRH``/``STRH``) and a Thumb gate store
(``MOVS; LSLS; STRH``) in the same chip select: all three bases share their
low 21 address bits and differ only in the decoded lanes above them. Without
the chip the bus floats high and stores are dropped; the firmware's own
timeout handling decides what happens next.
"""

from __future__ import annotations
import re
import struct

WINDOW = 0x40000
_BUS = (0x02800000, 0x03000000)
_READ = re.compile(rb"(?=[\x00-\xff][\x00-\x0f]\x80\xe3\xb0\x00\xd0\xe1\x1e\xff\x2f\xe1)")
_WRITE = re.compile(rb"(?=[\x00-\xff][\x00-\x0f]\x80\xe3\xb0\x10\xc0\xe1\x1e\xff\x2f\xe1)")
_GATE = re.compile(rb"(?=[\x00-\xff][\x20-\x27][\x00-\xff][\x00-\x07])")


def _arm_orr_base(image: bytes, at: int) -> int:
    word = struct.unpack_from("<I", image, at)[0]
    imm, rotate = word & 0xFF, (word >> 8 & 0xF) * 2
    return (imm >> rotate | imm << (32 - rotate)) & 0xFFFFFFFF


def _bases(image: bytes, pattern) -> set[int]:
    return {_arm_orr_base(image, m.start()) for m in pattern.finditer(image) if not m.start() & 3}


def _gates(image: bytes) -> set[int]:
    found = set()
    for match in _GATE.finditer(image):
        at = match.start()
        if at & 1 or at + 6 > len(image):
            continue
        movs, lsls, strh = struct.unpack_from("<3H", image, at)
        reg = movs >> 8 & 7
        # LSLS rd, rd, #imm5 with rd == the MOVS destination, then STRH rX, [rd].
        if lsls & 0xF83F != 0x0000 | reg | reg << 3 or strh & 0xFFF8 != 0x8000 | reg << 3:
            continue
        found.add((movs & 0xFF) << (lsls >> 6 & 0x1F))
    return found


def _in_bus(value: int) -> bool:
    return _BUS[0] <= value < _BUS[1] and not value % WINDOW


def find_companion_windows(image: bytes) -> tuple[tuple[int, int], ...] | None:
    """Return the chip's (base, size) windows, or None unless all three close."""
    if not isinstance(image, bytes):
        return None
    reads = {base for base in _bases(image, _READ) if _in_bus(base)}
    writes = {base for base in _bases(image, _WRITE) if _in_bus(base)}
    if len(reads) != 1 or len(writes) != 1 or reads == writes:
        return None
    read, write = reads.pop(), writes.pop()
    low = read & 0x1FFFFF
    if write & 0x1FFFFF != low:
        return None
    gates = {gate for gate in _gates(image) if _in_bus(gate) and gate & 0x1FFFFF == low and gate not in (read, write)}
    if len(gates) != 1:
        return None
    return tuple((base, WINDOW) for base in sorted((gates.pop(), read, write)))


def companion_property(image: bytes) -> str | None:
    windows = find_companion_windows(image)
    if windows is None:
        return None
    return "companion-open-bus=" + ";".join(f"{base:x}:{size:x}" for base, size in windows)
