"""Banked AMD x16 NOR map from the firmware's own mapper and sector eraser.

The mapper registers two writable ranges: everything after the code up to
board RAM, and a part of the filesystem chip on its own chip select. The
eraser compares the address with each bank base to place its unlock cycles.
"""
import struct
from ...facts import facts_for
from ...signatures import find_all
from .upper_nor import _UPPER_X16_ERASE_COMMAND, _UPPER_X16_MAPPER_PREFIX

RAM_BASE = 0x01800000
RAM_SIZE = 0x00800000
_FILESYSTEM = 0x02000000
_CHIP_SIZES = {0: 0x01000000, 0x01000000: 0x00800000, _FILESYSTEM: 0x00800000}
_BANKS = (0x02000000, 0x01200000, 0x01000000, 0x00E00000, 0x00800000, 0x00200000)
_MAPPER_TAIL = bytes.fromhex("80bc08bc01201847")
_FILES = ("banked-nor-0.raw", "banked-nor-1.raw", "banked-nor-2.raw")


def _mapped_ranges(image, at):
    """Evaluate the constants of both add-range calls: r0 base, r1 size."""
    ranges = []
    registers = {}
    while len(ranges) < 2 and at + 12 <= len(image):
        op = struct.unpack_from("<H", image, at)[0]
        register = (op >> 8) & 7
        if op >> 11 == 0b11110:
            base, size = registers.get(0), registers.get(1)
            if base is None or size is None:
                return None
            ranges.append((base, base + size))
            registers = {}
            at += 4
            continue
        if op >> 11 == 0b00100:
            registers[register] = op & 0xFF
        elif op >> 11 == 0b01001:
            registers[register] = facts_for(image).thumb_literal_value(at, register)
        elif op >> 11 == 0 and (op >> 3) & 7 == op & 7 and registers.get(op & 7) is not None:
            registers[op & 7] = registers[op & 7] << ((op >> 6) & 31) & 0xFFFFFFFF
        elif op != 0x687A:
            return None
        at += 2
    return ranges if len(ranges) == 2 and image[at:at + 8] == _MAPPER_TAIL else None


def _eraser_banks(image, command):
    """Read the descending bank bases compared right before the erase cycles."""
    banks = []
    # Each arm is movs/lsls/cmp/blo/adds/b, the last one falls through to zero.
    at = command - 12
    while at >= 0:
        load, shift, compare, tail = struct.unpack_from("<4H", image, at)
        if (load >> 8 != 0x23 or shift & 0xF83F != 0x001B or compare & 0xFFF8 != 0x4298
                or tail >> 8 not in (0xD3, 0x80)):
            break
        banks.append((load & 0xFF) << ((shift >> 6) & 31))
        at -= 12
    return tuple(reversed(banks))


def find_banked_nor(image):
    """Return the chip list, or None unless mapper and eraser agree."""
    mappers = [ranges for at in find_all(image, _UPPER_X16_MAPPER_PREFIX)
               if (ranges := _mapped_ranges(image, at + 0x0C)) is not None]
    erasers = [at for at in find_all(image, _UPPER_X16_ERASE_COMMAND) if at >= 14]
    if len(mappers) != 1 or len(erasers) != 1:
        return None
    if _eraser_banks(image, erasers[0]) != _BANKS:
        return None
    (data, end), (store, store_end) = mappers[0]
    if (end != RAM_BASE or not 0x1000 <= data < 0x01000000 or data & 0xFFFF
            or not _FILESYSTEM <= store < store_end <= _FILESYSTEM + _CHIP_SIZES[_FILESYSTEM]):
        return None
    identities = set()
    for at in find_all(image, struct.pack("<2I", 0, 1)):
        if at < 4 or at + 16 > len(image):
            continue
        identity, _, _, words, size = struct.unpack_from("<5I", image, at - 4)
        if (_FILESYSTEM <= words * 2 < _FILESYSTEM + _CHIP_SIZES[_FILESYSTEM]
                and words * 2 + size * 2 <= _FILESYSTEM + _CHIP_SIZES[_FILESYSTEM]
                and size and size & 0x7FFF == 0 and identity & 0xFF00FF00 == 0
                and identity & 0xFFFF and identity >> 16):
            identities.add(identity)
    if len(identities) != 1:
        return None
    identity = identities.pop()
    return tuple(dict(base=base, size=size, data=0 if base else data,
                      id0=identity & 0xFFFF if base == _FILESYSTEM else 0,
                      id1=identity >> 16 if base == _FILESYSTEM else 0)
                 for base, size in _CHIP_SIZES.items())


def prepare(config, original, loaded, state_dir, temporary, pflash_unit):
    """Back each chip with its own state; the supplied ROM is never written."""
    chips = find_banked_nor(original)
    if chips is None or find_banked_nor(loaded) != chips:
        return "", (), None
    if (config.load_address != 0 or pflash_unit or config.ram_base != RAM_BASE
            or config.secondary_flash_address is not None or config.upper_flash_address is not None
            or config.nand_image is not None):
        config.detection_notes.append("banked AMD x16 NOR rejected: memory map or another storage owner")
        return "", (), None
    arguments = []
    for unit, (chip, name) in enumerate(zip(chips, _FILES)):
        state = (state_dir if state_dir is not None else temporary) / name
        if state.exists():
            if state.stat().st_size != chip["size"]:
                raise ValueError("persistent banked NOR size mismatch")
        else:
            # Only user data the dump holds is seeded; the rest starts erased.
            start = chip["base"] + chip["data"]
            seed = bytes(loaded[start:min(config.flash_size, chip["base"] + chip["size"])])
            state.write_bytes((b"\xff" * chip["data"] + seed).ljust(chip["size"], b"\xff"))
        arguments += ["-drive", f"file={state},if=pflash,format=raw,unit={unit}"]
    config.detection_notes.append("banked AMD x16 NOR map selected from linked mapper and bank eraser")
    fields = ("base", "size", "data", "id0", "id1")
    value = "+".join(":".join(f"{chip[key]:x}" for key in fields) for chip in chips)
    return ",banked-nor=" + value, arguments, chips[0]["data"]
