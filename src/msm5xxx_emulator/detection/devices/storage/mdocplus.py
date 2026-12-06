"""DiskOnChip Millennium Plus window found from the firmware's TrueFFS probe.

The probe writes DOCControl (+0x1006) and its complement to CtrlConfirm
(+0x1076), reads ChipID (+0x1000) and accepts 0x40 or 0x41. Its only caller
chain ends at a call that passes the window base built as ``imm << shift``.
"""
from __future__ import annotations
import struct

_DOC_CONTROL = 0x1006
_WINDOW = 0x2000
_LOOKBACK = 0x100


def _half(image: bytes, address: int) -> int:
    return struct.unpack_from('<H', image, address)[0]


def _loads_control(image: bytes, address: int, register: int) -> bool:
    """``ldr rN,[pc,#imm]`` of the DOCControl offset at ``address``."""
    instruction = _half(image, address)
    if instruction & 0xff00 != 0x4800 | register << 8:
        return False
    literal = ((address + 4) & ~3) + (instruction & 0xff) * 4
    return literal + 4 <= len(image) and struct.unpack_from('<I', image, literal)[0] == _DOC_CONTROL


def _offset_from_control(image: bytes, start: int, end: int, instruction: int) -> bool:
    """``instruction`` on r1 within three halfwords after a DOCControl literal load into r1."""
    return any(_half(image, at) == instruction and
               any(_loads_control(image, at - gap, 1) for gap in (2, 4, 6) if at >= gap)
               for at in range(max(start, 0), end, 2))


def _function_start(image: bytes, address: int) -> int | None:
    for at in range(address - 2, max(address - _LOOKBACK * 4, 0) - 2, -2):
        if _half(image, at) & 0xff00 == 0xb500:
            return at
    return None


def _bl_sites(image: bytes, target: int) -> list[int]:
    sites = []
    for at in range(0, len(image) - 3, 2):
        first, second = struct.unpack_from('<HH', image, at)
        if first & 0xf800 != 0xf000 or second & 0xf800 != 0xf800:
            continue
        delta = (first & 0x7ff) << 12 | (second & 0x7ff) << 1
        if delta & 0x400000:
            delta -= 0x800000
        if at + 4 + delta == target:
            sites.append(at)
    return sites


def _probes(image: bytes) -> list[int]:
    probes = []
    for at in range(0, len(image) - 1, 2):
        if _half(image, at) != 0x2840:
            continue
        if not any(_half(image, near) == 0x2841 for near in range(at + 2, min(at + 14, len(image) - 1), 2)):
            continue
        # ChipID is DOCControl - 6; CtrlConfirm is DOCControl + 0x70.
        if not _offset_from_control(image, at - 0x40, at, 0x3906):
            continue
        if not _offset_from_control(image, at - _LOOKBACK, at, 0x3170):
            continue
        start = _function_start(image, at)
        if start is not None and start not in probes:
            probes.append(start)
    return probes


def _scan_base(image: bytes, probe: int) -> int | None:
    """Base passed down the direct call chain into ``probe``, if there is one."""
    sites = _bl_sites(image, probe)
    if len(sites) != 1:
        return None
    wrapper = _function_start(image, sites[0])
    if wrapper is None:
        return None
    sites = _bl_sites(image, wrapper)
    if len(sites) != 1 or sites[0] < 8:
        return None
    site = sites[0]
    move, shift, copy, push = (_half(image, site - offset) for offset in (8, 6, 4, 2))
    # movs r1,#imm; lsls r1,r1,#shift; adds r0,r1,#0; push {lr}
    if move & 0xff00 != 0x2100 or shift & 0xf83f != 0x0009 or copy != 0x1c08 or push != 0xb500:
        return None
    return (move & 0xff) << (shift >> 6 & 0x1f)


def mdocplus_profile(image: bytes) -> dict | None:
    """Return the probed window base, or None when the chain is absent or ambiguous."""
    if not isinstance(image, bytes):
        return None
    # The identify probe is reached through a driver table; only the scan has a direct chain.
    bases = {base for base in (_scan_base(image, probe) for probe in _probes(image)) if base is not None}
    if len(bases) != 1:
        return None
    base, = bases
    if base % _WINDOW or not 0x01000000 <= base <= 0x03000000 - _WINDOW:
        return None
    return {'base': base}
