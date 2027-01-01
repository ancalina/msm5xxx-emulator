from __future__ import annotations
import re
from msm5xxx_emulator.detection.arm import thumb_bl_target, thumb_literal_value

_PER_WORD_WRITER_PREFIX = bytes.fromhex(
    "f8b5041c8818171c3c4a1268ff32c13293695b00984205d8"
)
_PER_WORD_WRITER_CALLS = (0x4A, 0x64, 0x6C, 0xA2, 0xBE, 0xC6, 0xD4, 0xE8, 0xF2)

def find_embedded_fujitsu_x16_nor(image: bytes, flash_size: int,) -> tuple[int, int, int, int] | None:
    """Return a uniquely linked Fujitsu command-bus region in the dump."""
    from . import FUJITSU_MB84VD2219X_IDS, find_all, find_fujitsu_x16_bulk_write, struct
    device_size = 0x200000
    device_id = FUJITSU_MB84VD2219X_IDS[0] | (FUJITSU_MB84VD2219X_IDS[1] << 16)
    if flash_size <= 0 or flash_size > len(image):
        return None
    has_source_marker = b"fs_fujitsu.c\0" in image
    profiles: list[tuple[int, int, int, int]] = []
    for descriptor in find_all(image, struct.pack("<I", device_id)):
        if not has_source_marker:
            break
        if descriptor & 3 or descriptor + 0x2C > flash_size:
            continue
        identity, reserved, banks, usable_base, usable_size = (struct.unpack_from("<5I", image, descriptor))
        command_base = usable_base - 0x10000
        if (identity != device_id or reserved != 0 or banks != 1 or command_base <= 0 or command_base % device_size or command_base + device_size > flash_size
            or usable_base != command_base + 0x10000 or usable_size <= 0 or usable_size % 0x10000 or usable_base + usable_size > command_base + device_size):
            continue
        functions = struct.unpack_from("<6I", image, descriptor + 0x14)
        writer = find_fujitsu_x16_bulk_write(image, command_base)
        if (writer is None or any(not pointer & 1 or pointer & ~1 >= flash_size for pointer in functions) or (functions[3] & ~1) + 0x60 != writer):
            continue
        sectors = usable_size // 0x10000
        geometry = (struct.pack("<I", sectors)
                    + struct.pack(f"<{sectors}I", *(0x10000,) * sectors))
        geometry_records: list[int] = []
        for position in find_all(image, geometry):
            record = position - 4
            if record < 0:
                continue
            name = struct.unpack_from("<I", image, record)[0]
            end = image.find(b"\0", name, min(flash_size, name + 64))
            if (0 <= name < flash_size and end >= name + 4 and all(0x20 <= byte <= 0x7E for byte in image[name: end])):
                geometry_records.append(record)
        if len(geometry_records) != 1:
            continue
        profiles.append((command_base, device_size, *FUJITSU_MB84VD2219X_IDS))
    # Later inline layout places 112 sector entries before seven callbacks.
    name_positions = (find_all(image, b"Fujitsu MB84VD2219X\0")
                      if has_source_marker else ())
    if len(name_positions) == 1:
        for descriptor in find_all(image, struct.pack("<I", name_positions[0])):
            if descriptor & 3 or descriptor + 8 > flash_size:
                continue
            sector_count = struct.unpack_from("<I", image, descriptor + 4)[0]
            info_end = descriptor + 8 + sector_count * 4
            if (sector_count != 112 or info_end + 0x30 > flash_size or struct.unpack_from("<4H", image, info_end) != (0x98, 0x9C, 0, 0) or struct.unpack_from("<H",
                image, info_end + 8)[0] != 1):
                continue
            sectors = struct.unpack_from(
                f"<{sector_count}I", image, descriptor + 8
            )
            usable_base, usable_size = struct.unpack_from("<2I", image, info_end + 0xC)
            functions = struct.unpack_from("<7I", image, info_end + 0x14)
            command_base = usable_base - 0x10000
            physical_size = flash_size - command_base
            if (command_base <= 0 or physical_size != 0x800000 or command_base % physical_size):
                continue
            writer = find_fujitsu_x16_bulk_write(image, command_base)
            boundaries = (list(range(command_base, command_base + 0x10000, 0x2000)) + list(range(command_base + 0x10000, command_base + physical_size - 0x10000,
                0x10000)) + list(range(command_base + physical_size - 0x10000, command_base + physical_size, 0x2000)) +[command_base + physical_size])
            boundary_table = struct.pack(
                f"<{len(boundaries)}I", *boundaries
            )
            if (usable_base != command_base + 0x10000 or usable_size != sum(sectors) or any(size != 0x10000 for size in sectors) or usable_base + usable_size >
                flash_size or writer is None or (functions[2] & ~1) != writer or len(find_all(image, boundary_table)) != 1 or any(not pointer & 1 or pointer & ~
                1 >= flash_size for pointer in functions)):
                continue
            profiles.append((command_base, physical_size, *FUJITSU_MB84VD2219X_IDS))
    if not profiles:
        profiles = _second_chip_partitions(image, flash_size)
    return profiles[0] if len(profiles) == 1 else None

def _second_chip_partitions(image: bytes, flash_size: int) -> list[tuple[int, int, int, int]]:
    """Partitions inside the uniform sectors of an 8 MiB dual-boot chip that ends the NOR space."""
    # shortcut: only uniform-sector 8 MiB geometry is admitted; extend when another code-linked layout is proven.
    from . import FUJITSU_MB84VD2219X_IDS, find_all, struct
    size, sector = 0x800000, 0x10000
    profiles = []
    # Autoselect IDs, reserved word, one bank, then base, size, read and program callbacks.
    for info in find_all(image, struct.pack("<2H2I", 0x98, 0x9C, 0, 1)):
        if info & 3 or info + 0x2C > flash_size:
            continue
        base, length, *functions = struct.unpack_from("<8I", image, info + 0xC)
        writer = functions[1] & ~1
        command_base = _per_word_unlock_writer_base_at(image, writer)
        if command_base is None or command_base <= 0 or command_base % size:
            continue
        boundaries = (list(range(command_base, command_base + sector, 0x2000))
                      + list(range(command_base + sector,
                                   command_base + size - sector, sector))
                      + list(range(command_base + size - sector,
                                   command_base + size, 0x2000)))
        count = length // sector
        record = info - 8 - 4 * count
        if (len(find_all(image, struct.pack(f"<{len(boundaries)}I", *boundaries))) != 1
            or length <= 0 or length % sector or base % sector or base < command_base + sector or base + length > command_base + size - sector or record < 0
            or image[record + 4:info] != struct.pack("<I", count) + struct.pack("<I", sector) * count
            or any(not pointer & 1 or pointer >= flash_size for pointer in functions)
            ):
            continue
        profiles.append((command_base, size, *FUJITSU_MB84VD2219X_IDS))
    return profiles

# shortcut: only this linked two-cycle Thumb writer is admitted; extend after another programmer sequence is proven.
def _per_word_unlock_writer_base_at(image: bytes, entry: int) -> int | None:
    """Return the address bus base proved by a linked two-cycle x16 programmer."""
    if (type(entry) is not int or entry < 0 or entry & 1 or
            entry + 0x108 > len(image) or
            image[entry:entry + len(_PER_WORD_WRITER_PREFIX)] != _PER_WORD_WRITER_PREFIX):
        return None
    if (image[entry + 0x50:entry + 0x54] != bytes.fromhex("aa215181") or
            image[entry + 0x56:entry + 0x5E] != bytes.fromhex("55219982a0215181") or
            image[entry + 0xA8:entry + 0xAC] != bytes.fromhex("aa215181") or
            image[entry + 0xAE:entry + 0xB6] != bytes.fromhex("55219982a0215181")):
        return None
    unlock_a = thumb_literal_value(image, entry + 0x4E, 2)
    unlock_b = thumb_literal_value(image, entry + 0x54, 3)
    if unlock_a is None or unlock_b is None or unlock_a - 0xAAA0 != unlock_b - 0x5540:
        return None
    command_base = unlock_a - 0xAAA0
    if command_base <= 0:
        return None
    call_offsets = tuple(offset for offset in range(0, 0xFC, 2)
                         if thumb_bl_target(image, entry + offset) is not None)
    if call_offsets != _PER_WORD_WRITER_CALLS:
        return None
    if not all((target := thumb_bl_target(image, entry + offset)) is not None
               and 0 <= target < len(image) for offset in _PER_WORD_WRITER_CALLS):
        return None
    return command_base

def find_compound_fujitsu_layout(image: bytes, load_address: int = 0) -> tuple[int, int] | None:
    """Return primary/secondary sizes for a complete Fujitsu or AMD NOR pair dump."""
    from . import arm_vector_score, find_fujitsu_x16_bulk_write
    found: list[tuple[int, int]] = []
    for primary_size, secondary_size in ((0x200000, 0x200000), (0x400000, 0x200000), (0x800000, 0x200000), (0x800000, 0x800000)):
        if len(image) != primary_size + secondary_size:
            continue
        primary = image[:primary_size]
        secondary = image[primary_size:]
        marker = secondary.find(b"\x0b$USER_DIRS\0")
        storage = (not secondary.strip(b"\xff") or (marker >= 0 and marker & 0xFF == 0x1C and b"nvm/" in secondary))
        if secondary_size == 0x800000:
            # Commands sent to the second half set a chip pair apart from one 16 MiB part.
            driver = (b"fsd_amd.c\0" in primary and b"\x0b$USER_DIRS\0" in primary
                      and _unlocks_chip_at(primary, load_address + primary_size))
        else:
            driver = b"fs_fujitsu.c\0" in primary and find_fujitsu_x16_bulk_write(primary, load_address + primary_size) is not None
        if arm_vector_score(primary) >= 2 and driver and arm_vector_score(secondary) < 2 and storage:
            found.append((primary_size, secondary_size))
    return found[0] if len(found) == 1 else None

def fujitsu_x16_flash_ids(image: bytes, writer_address: int | None, load_address: int, secondary_base: int) -> tuple[int, int] | None:
    from . import FUJITSU_MB84VD2219X_IDS, fujitsu_x16_bulk_write_at
    position = -1 if writer_address is None else writer_address - load_address
    if (position >= 0 and fujitsu_x16_bulk_write_at(image, position, secondary_base)):
        return FUJITSU_MB84VD2219X_IDS
    inline = find_inline_x16_nor(image)
    if inline is not None and load_address + inline[0] == secondary_base:
        return inline[2:4]
    return None

def _unlock_bases(image: bytes, entry: int, lows: tuple[int, int] = (0xAAA0, 0x5540)) -> set[int]:
    """Return every x16 command base whose unlock pair a Thumb routine stores."""
    from . import struct
    found: dict[int, set[int]] = {low: set() for low in lows}
    end = min(len(image) - 1, entry + 0x100)
    for at in range(entry, end, 2):
        op = struct.unpack_from("<H", image, at)[0]
        pool = ((at + 4) & ~3) + (op & 0xFF) * 4
        if op & 0xF800 != 0x4800 or pool + 4 > len(image):
            continue
        value = struct.unpack_from("<I", image, pool)[0]
        # Word commands 0x5555/0x2aaa reach the bus as base+0xaaaa/0x5554.
        for low, displacement in zip(lows, (0xA, 0x14)):
            store = 0x8000 | (displacement >> 1) << 6 | (op >> 8 & 7) << 3
            if value & 0xFFFF == low and any(
                    struct.unpack_from("<H", image, site)[0] & 0xFFF8 == store
                    for site in range(at + 2, min(end, at + 18), 2)):
                found[low].add(value - low)
    return found[lows[0]] & found[lows[1]]

def _unlocks_chip_at(image: bytes, base: int) -> bool:
    """Whether a Thumb routine stores the 0x555/0x2aa unlock pair in a chip at base."""
    from . import find_all, struct
    return any(base in _unlock_bases(image, max(0, pool - 0x100), (0xAA0, 0x540))
               for pool in find_all(image, struct.pack("<I", base + 0xAA0)) if not pool & 3)

def _boot_sector_map_layout(image: bytes, base: int, extent: int | None = None) -> tuple[int, str] | None:
    """Return the physical size and boot-sector layout described by a table."""
    from . import find_all, struct
    if not 0 < base <= 0xFFFFFFFF - 0x800000:
        return None
    head = struct.pack("<10I", *range(base, base + 0x10000, 0x2000), base + 0x10000, base + 0x20000)
    layouts = set()
    for position in find_all(image, head):
        last, at = base + 0x20000, position + len(head)
        # A mapped aperture can end before the physical table does. Its
        # exclusive end is a boundary, never another sector in the window.
        while (at + 4 <= len(image) and (extent is None or last + 0x10000 < base + extent)
               and struct.unpack_from("<I", image, at)[0] == last + 0x10000):
            last, at = last + 0x10000, at + 4
        physical = last + 0x10000 - base
        top = struct.pack("<7I", *(last + step * 0x2000 for step in range(1, 8)))
        layout = "dual" if image[at:at + len(top)] == top else "bottom"
        if extent is not None:
            end = at + (len(top) if layout == "dual" else 0)
            if physical != extent or end + 4 > len(image):
                return None
            following = struct.unpack_from("<I", image, end)[0]
            if last < following < base + extent:
                return None
        layouts.add((physical, layout))
    return layouts.pop() if len(layouts) == 1 else None

def _bottom_boot_driver(image: bytes, base: int, aperture: int) -> bool:
    """Check a padded sector vector and its erase callback on a wider bus."""
    from . import find_all, parse_x16_descriptor, struct
    from ..nor_protocol import has_cmdset_0002_erase

    if not 0 < base <= 0xFFFFFFFF - 0x800000:
        return False
    mapped = _boot_sector_map_layout(image, base)
    # A conflicting or incomplete address map cannot be replaced by a partition.
    if mapped is None and struct.pack("<3I", base, base + 0x2000, base + 0x4000) in image:
        return False
    if mapped is not None and (mapped[1] != "bottom" or
                               _boot_sector_map_layout(image, base, mapped[0]) != mapped):
        return False
    matches = []
    for fields in find_all(image, struct.pack("<2I", 0, 1)):
        info = fields - 4
        if info < 0 or info & 3:
            continue
        driver = parse_x16_descriptor(image, info, callback_count=6)
        if driver is None or any(not p & 1 or p >= len(image) for p in driver.callbacks):
            continue
        # This driver uses byte offsets. The first sectors may be reserved.
        start = driver.base_words - base
        end = start + driver.usable_words
        if not (0 <= start <= 0x10000 and start % 0x2000 == 0 and
                0x10000 < end <= aperture and end % 0x10000 == 0):
            continue
        small = (0x10000 - start) // 0x2000
        if not small and mapped is None:
            continue
        extent = mapped[0] if mapped else end
        if extent not in (0x200000, 0x400000, 0x800000) or not end <= extent < aperture or base % extent:
            continue
        # The array has a slot for every physical sector. Unused slots after
        # the file-system partition are zero, including the reserved sectors.
        slots = 8 + (extent - 0x10000) // 0x10000
        record = info - 8 - 4 * slots
        regular = (end - 0x10000) // 0x10000
        sectors = (0x2000,) * small + (0x10000,) * regular
        if (record < 0 or not 0 < struct.unpack_from("<I", image, record)[0] < len(image) or
                image[record + 4:info] != struct.pack(f"<{len(sectors) + 1}I", len(sectors), *sectors)
                + bytes(4 * (slots - len(sectors)))):
            continue
        if has_cmdset_0002_erase(image, driver.callbacks[2] - 1, base, extent):
            matches.append(record)
    return len(matches) == 1

_BOOT_BLOCK_STEP = re.compile(rb'.\x48\x28\x18\x01\x23\x1b\x04\x98\x42.\xd2\xad\x19', re.S)

def find_inline_x16_nor(image: bytes) -> tuple[int, int, int, int, str] | None:
    """Return an x16 NOR described by a driver record and sector-map code.

    The structurally validated record lists its 64 KiB sectors, identifiers,
    usable range and callbacks. The program callback supplies the command base
    and the address map supplies physical size and boot-sector layout.
    """
    from . import find_all, struct
    steps = [m.start() for m in _BOOT_BLOCK_STEP.finditer(image) if not m.start() & 1]
    second = None
    if len(steps) == 1:
        pool = ((steps[0] + 4) & ~3) + image[steps[0]] * 4
        if pool + 4 <= len(image):
            second = -struct.unpack_from("<i", image, pool)[0]
    profiles = set()
    for count in range(1, 129):
        sectors = struct.pack(f"<{count + 1}I", count, *(0x10000,) * count)
        for position in find_all(image, sectors):
            record = position - 4
            if record < 0 or record & 3:
                continue
            info = position + len(sectors)
            if info > len(image):
                continue
            while info + 4 <= len(image) and image[info:info + 4] == bytes(4):
                info += 4
            if info + 0x30 > len(image):
                continue
            id0, id1, reserved, banks, usable, size, *functions = struct.unpack_from("<2H11I", image, info)
            # The erase loop subtracts the second chip base before stepping
            # through its low boot sectors. This record uses halfword units.
            if (second in (0x400000, 0x800000) and not reserved and banks == 1
                    and size * 2 == count * 0x10000 and usable * 2 > second
                    and usable + size == second and id0 not in (0, 0xffff) and id1 not in (0, 0xffff)
                    and all(pointer & 1 and pointer < len(image) for pointer in functions)):
                profiles.add((second, second, id0, id1, "bottom"))
                continue
            if (reserved != 0 or banks != 1 or not size or size % 0x10000 or size > count * 0x10000
                    or any(not pointer & 1 or pointer >= len(image) for pointer in functions)):
                continue
            bases = _unlock_bases(image, functions[2] - 1)
            if len(bases) != 1:
                continue
            base = bases.pop()
            mapped = _boot_sector_map_layout(image, base) if base else None
            if mapped is None:
                continue
            physical, layout = mapped
            if (physical in (0x200000, 0x400000, 0x800000) and base % physical == 0
                    and base + 0x10000 <= usable and usable + size <= base + physical):
                profiles.add((base, physical, id0, id1, layout))
    return profiles.pop() if len(profiles) == 1 else None
