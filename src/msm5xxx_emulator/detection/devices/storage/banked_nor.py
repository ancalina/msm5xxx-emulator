"""Banked AMD x16 NOR map from the firmware's own mapper and sector eraser.

The mapper registers two writable ranges: everything after the code up to
board RAM, and a part of the filesystem chip on its own chip select. The
eraser compares the address with each bank base to place its unlock cycles.

A second driver pair gives the same chips: the filesystem driver checks both
mapped ranges itself, and the NV driver owns the range below them. The NV
eraser takes its unlock base from the chip that holds the address.

A third driver has one chip only: code and filesystem share it, and the
filesystem range comes from the device record in initialized RAM data.
"""
import re
import struct
from ...facts import facts_for
from ...signatures import find_all
from .device_bank_nor import find_device_bank_nor
from ...layout_queries import find_linker_layout
from .upper_nor import _UPPER_X16_ERASE_COMMAND, _UPPER_X16_MAPPER_PREFIX

RAM_BASE = 0x01800000
RAM_SIZE = 0x00800000
_FILESYSTEM = 0x02000000
_CHIP_SIZES = {0: 0x01000000, 0x01000000: 0x00800000, _FILESYSTEM: 0x00800000}
_BANKS = (0x02000000, 0x01200000, 0x01000000, 0x00E00000, 0x00800000, 0x00200000)
_MAPPER_TAIL = bytes.fromhex("80bc08bc01201847")
# Accept 0x1200000 to board RAM and the filesystem chip.
_RANGE_CHECK = bytes.fromhex("0849411803235b05994200d204e0054940188b10d84201d2012070470020704700000000e0fe000000fe")
# Accept 0xe00000 to 0x1200000, then use 0xe00000 or 0x1000000 as the unlock base.
_NV_RANGE = bytes.fromhex("07235b059c4203d309235b059c420ad3")
_NV_ERASE = bytes.fromhex("01231b069c4200d31f1c5520400115218901ce19c519aa2169815522b282802068816981b28230212180")
_NV_BASE, _NV_SIZE = 0x00E00000, 0x00400000
# AA to base + AAA, 55 to base + 554, 80, AA, 55, then 30 to the sector
_SHARED_ERASE = bytes.fromhex("aa2419682701c9194c81552515261968b60189198d821a688021d21951811968c9194c8119688919"
                              "8d82302101808021")
# state = {0, 0}; *active = record
_SHARED_RECORD = re.compile(rb".\x4a\x00\x21(.)\x48.\x4b\x11\x60\x18\x60\x11\x71\x70\x47", re.S)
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


def _identity(image, base, limit):
    """Return the only JEDEC identity whose descriptor lies inside the range."""
    identities = set()
    for at in find_all(image, struct.pack("<2I", 0, 1)):
        if at < 4 or at + 16 > len(image):
            continue
        identity, _, _, words, size = struct.unpack_from("<5I", image, at - 4)
        if (base <= words * 2 < limit and words * 2 + size * 2 <= limit
                and size and size & 0x7FFF == 0 and identity & 0xFF00FF00 == 0
                and identity & 0xFFFF and identity >> 16):
            identities.add(identity)
    return identities.pop() if len(identities) == 1 else None


def _chips(data, identified, identity):
    return tuple(dict(base=base, size=size, data=0 if base else data,
                      id0=identity & 0xFFFF if base == identified else 0,
                      id1=identity >> 16 if base == identified else 0)
                 for base, size in _CHIP_SIZES.items())


def _split_driver_nor(image):
    """The filesystem range check and the NV driver together cover the writable flash."""
    checks = find_all(image, _RANGE_CHECK)
    nv = [at for at in find_all(image, _NV_RANGE)
          if image[at + 0x26:at + 0x26 + len(_NV_ERASE)] == _NV_ERASE]
    # Its literals are only in place at this alignment.
    if len(checks) != 1 or checks[0] & 3 != 2 or len(nv) != 1 or nv[0] & 1:
        return None
    identity = _identity(image, _NV_BASE, _NV_BASE + _NV_SIZE)
    return None if identity is None else _chips(_NV_BASE, 0, identity)


def _shared_chip_nor(image):
    """One chip whose tail is the filesystem range of the driver's device record."""
    if len(find_all(image, _SHARED_ERASE)) != 1:
        return None
    records, chips = {facts_for(image).thumb_literal_value(match.start(1), 0)
                      for match in _SHARED_RECORD.finditer(image) if not match.start() & 1}, []
    for record in records - {None}:
        # name, sector count, sector sizes up to +E8, then the identity block
        layout = find_linker_layout(image, required_span=(record, 0xFC))
        at = layout.data_source + record - layout.data_target if layout else -1
        if not 0 <= at <= len(image) - 0xFC:
            continue
        count, first = struct.unpack_from("<2I", image, at + 4)
        identity, reserved, banks, words, length = struct.unpack_from("<5I", image, at + 0xE8)
        data, end = words * 2, (words + length) * 2
        if (first == 0x10000 and count * first == length * 2 and 0 < data and not data & 0xFFFF and not end & end - 1
                and end <= 0x01000000 and (reserved, banks) == (0, 1) and identity & 0xFF00FF00 == 0
                and identity & 0xFFFF and identity >> 16):
            chips.append(dict(base=0, size=end, data=data, id0=identity & 0xFFFF, id1=identity >> 16))
    return tuple(chips) if len(chips) == 1 else None


def find_banked_nor(image):
    """Return the chip list, or None unless mapper and eraser agree."""
    split = _split_driver_nor(image) or _shared_chip_nor(image)
    if split is not None:
        return split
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
    identity = _identity(image, _FILESYSTEM, _FILESYSTEM + _CHIP_SIZES[_FILESYSTEM])
    return None if identity is None else _chips(data, _FILESYSTEM, identity)


def _device_chips(image):
    """The same chip list for drivers that take each chip address from a RAM table."""
    return tuple(dict(zip(("base", "size", "data", "id0", "id1"), chip))
                 for chip in find_device_bank_nor(image) or ()) or None


def standalone_upper(profile, banked_data):
    """An admitted bank map already backs its filesystem chip with pflash2."""
    if profile is None or banked_data is None:
        return profile
    if profile[:2] != (_FILESYSTEM, _CHIP_SIZES[_FILESYSTEM]):
        raise ValueError("conflicting banked and upper NOR geometry")
    return None


def prepare(config, original, loaded, state_dir, temporary, pflash_unit):
    """Back each chip with its own state; the supplied ROM is never written."""
    chips = find_banked_nor(original) or _device_chips(original)
    if chips is None or (loaded is not original and (find_banked_nor(loaded) or _device_chips(loaded)) != chips):
        return "", (), None
    if (config.load_address != 0 or pflash_unit
            or any(chip["base"] < config.ram_base + config.ram_size and config.ram_base < chip["base"] + chip["size"]
                   for chip in chips)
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
    config.detection_notes.append("banked AMD x16 NOR map selected from linked bank drivers")
    fields = ("base", "size", "data", "id0", "id1")
    value = "+".join(":".join(f"{chip[key]:x}" for key in fields) for chip in chips)
    return ",banked-nor=" + value, arguments, chips[0]["base"] + chips[0]["data"]
