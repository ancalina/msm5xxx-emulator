"""Unlock-bypass x16 NOR file-system partition selected without an ID probe."""
from __future__ import annotations

import struct

from msm5xxx_emulator.detection.signatures import find_all

_MARKER = b"fsd_amd.c\0"
_SLOTS = 128
_RECORD = 8 + _SLOTS * 4
_SECTOR = 0x10000
# Bus cycles of each callback in program order, as Thumb immediates and stores.
_WRITER = (
    "aa273d015b195f81",          # AA at +AAA
    "1525ad017f19bb82",          # 55 at +554
    "55256d017f197b81",          # 20 at +AAA: unlock bypass
    "a02323802180",              # A0, data
    "9020208000202080",          # 90, 00 after a failed word
    "9020308000203080",          # 90, 00: leave bypass
)
_ERASER = (
    "aa23180108184381",          # AA at +AAA
    "55221527bf01c9198a82",      # 55 at +554
    "8027478143818a8230214181",  # 80, AA, 55, 30
)
_SUSPEND = ("b0203880",)
_RESUME = ("30200880",)


def _ordered(image: bytes, start: int, end: int, fragments: tuple[str, ...]) -> bool:
    for fragment in fragments:
        code = bytes.fromhex(fragment)
        found = image.find(code, start, end)
        while found >= 0 and found & 1:
            found = image.find(code, found + 1, end)
        if found < 0:
            return False
        start = found + len(code)
    return True


def _profile(image: bytes, entry: int, flash_size: int, ram_base: int, ram_size: int):
    if entry & 3 or entry < 0 or entry + _RECORD + 0x30 > flash_size:
        return None
    name, count = struct.unpack_from("<2I", image, entry)
    if not 0 < count <= _SLOTS or not 0 < name < flash_size:
        return None
    name_end = image.find(b"\0", name, name + 48)
    if name_end < name + 4 or any(not 0x20 <= byte <= 0x7E for byte in image[name:name_end]):
        return None
    sectors = struct.unpack_from(f"<{_SLOTS}I", image, entry + 8)
    if any(size != _SECTOR for size in sectors[:count]) or any(sectors[count:]):
        return None
    identity, reserved, banks, base_words, size_words, *callbacks = struct.unpack_from("<12I", image, entry + _RECORD)
    manufacturer, device = identity & 0xFFFF, identity >> 16
    base, size = base_words * 2, size_words * 2
    if (reserved or banks != 1 or manufacturer in (0, 0xFFFF) or device in (0, 0xFFFF) or size != count * _SECTOR or
            not 0 < base < base + size <= flash_size or base % _SECTOR):
        return None
    if any(not pointer & 1 or not 0 < pointer < flash_size - 0x180 for pointer in callbacks):
        return None
    _initialise, _reader, writer, eraser, status, suspend, resume = (pointer - 1 for pointer in callbacks)
    if not (_ordered(image, writer, writer + 0x138, _WRITER) and _ordered(image, eraser, eraser + 0x70, _ERASER)
            and _ordered(image, suspend, suspend + 0x80, _SUSPEND) and _ordered(image, resume, resume + 0x20, _RESUME)):
        return None
    # A constant getter next to the status callback names the RAM copy of this
    # record, so the driver never reads the chip's autoselect codes.
    if status < 8 or image[status - 8:status - 4] != bytes.fromhex("00487047"):
        return None
    copy = struct.unpack_from("<I", image, status - 4)[0]
    if copy & 3 or not ram_base <= copy <= ram_base + ram_size - _RECORD - 0x30:
        return None
    return base, size, _SECTOR, manufacturer, device


def find_bypass_fs_nor(image: bytes, flash_size: int, ram_base: int, ram_size: int) -> tuple[int, int, int, int, int] | None:
    """Return (base, size, sector, manufacturer, device) of the one partition."""
    if not isinstance(image, (bytes, bytearray)) or not 0 < flash_size <= len(image) or _MARKER not in image:
        return None
    profiles = set()
    for name in find_all(image, _MARKER):
        # The device name string follows the source file name in the same pool.
        string = name + len(_MARKER)
        while string < len(image) and image[string] == 0:
            string += 1
        for reference in find_all(image, struct.pack("<I", string)):
            profile = _profile(image, reference, flash_size, ram_base, ram_size)
            if profile is not None:
                profiles.add(profile)
    return profiles.pop() if len(profiles) == 1 else None
