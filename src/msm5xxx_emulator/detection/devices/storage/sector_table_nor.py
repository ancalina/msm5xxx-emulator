"""x16 NOR chips described by one sector table and erased by one linked routine.

The table lists every erase sector as (address, size, state). Eight 8 KiB
sectors open each chip. The eraser sends its unlock cycles to the chip that
holds the sector, and the store code erases fixed sectors through it.
"""
from __future__ import annotations

import re
import struct

from ...facts import CodeAddress, facts_for
from ...signatures import find_all
from .device_bank_nor import _ERASE, _driver

_SMALL, _SECTOR = 0x2000, 0x10000
# LSLS r7, r0, #1 turns a halfword address into the sector address; MOVS r3, #1; LSLS r3, #23; CMP r7, r3.
_ERASER = re.compile(rb"\x47\x00\x01\x23\xdb\x05\x9f\x42")
# MOVS r0, #n; LSLS r0, r0, #shift; BL
_FIXED_ERASE = re.compile(rb"[\x00-\xff]\x20[\x00\x40\x80\xc0][\x00-\x07](?=[\x00-\xff][\xf0-\xf7][\x00-\xff][\xf8-\xff])")


def _chips(image):
    """Return (base, size) of every chip; copies of the sector table must agree."""
    tables = set()
    head = b"".join(struct.pack("<3I", at, _SMALL, 0) for at in range(0, _SECTOR, _SMALL))
    for table in find_all(image, head):
        bases, address, at = [], 0, table
        while image[at:at + 96] == b"".join(
                struct.pack("<3I", address + step, _SMALL, 0) for step in range(0, _SECTOR, _SMALL)):
            bases.append(address)
            address, at = address + _SECTOR, at + 96
            while image[at:at + 12] == struct.pack("<3I", address, _SECTOR, 0):
                address, at = address + _SECTOR, at + 12
        size = address // len(bases)
        if not size & (size - 1) and bases == list(range(0, address, size)):
            tables.add(tuple((base, size) for base in bases))
    return tables.pop() if len(tables) == 1 else None


def _erasers(image, facts, second):
    """Return possible entries of routines that send the erase cycles to both chips."""
    found = []
    for match in _ERASER.finditer(image):
        for entry in range(match.start() - 2, max(-1, match.start() - 0x20), -2):
            if entry & 1 or image[entry + 1] != 0xB5 and image[entry + 3] != 0xB5:
                continue
            stored, _ = _driver(image, facts, entry)
            pool = {literal.value for literal in facts.function(CodeAddress(entry, "thumb"), budget=512).literals}
            if stored[:12] == _ERASE * 2 and {second + 0xAA0, second + 0x540} <= pool:
                found.append(entry)
    return found


def find_sector_table_nor(image):
    """Return the chip whose fixed sectors hold the stored data, or None.

    shortcut: only the second of two chips is modelled and its data starts at
    the lowest fixed sector; extend when firmware rewrites the program area.
    """
    chips = _chips(image)
    if chips is None or len(chips) != 2 or chips[1][0] + chips[1][1] != len(image):
        return None
    base, size = chips[1]
    facts = facts_for(image)
    entries = _erasers(image, facts, base)
    sectors = set()
    for match in _FIXED_ERASE.finditer(image):
        site = match.start()
        if not site & 1 and facts.thumb_call_target(site + 4) in entries:
            shift = struct.unpack_from("<H", image, site + 2)[0] >> 6 & 31
            sectors.add(image[site] << shift + 1)
    if not sectors or any(sector % _SECTOR or not base < sector < base + size for sector in sectors):
        return None
    return dict(base=base, size=size, data=min(sectors) - base, id0=0, id1=0),
