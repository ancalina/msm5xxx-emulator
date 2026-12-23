from __future__ import annotations

def find_embedded_fujitsu_x16_nor(image: bytes, flash_size: int,) -> tuple[int, int, int, int] | None:
    """Return a uniquely linked Fujitsu command-bus region in the dump."""
    from . import FUJITSU_MB84VD2219X_IDS, find_all, find_fujitsu_x16_bulk_write, struct
    device_size = 0x200000
    device_id = FUJITSU_MB84VD2219X_IDS[0] | (FUJITSU_MB84VD2219X_IDS[1] << 16)
    if (b"fs_fujitsu.c\0" not in image or flash_size <= 0 or flash_size > len(image)):
        return None
    profiles: list[tuple[int, int, int, int]] = []
    for descriptor in find_all(image, struct.pack("<I", device_id)):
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
    name_positions = find_all(image, b"Fujitsu MB84VD2219X\0")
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
    return profiles[0] if len(profiles) == 1 else None

def find_compound_fujitsu_layout(image: bytes, load_address: int = 0) -> tuple[int, int] | None:
    """Return primary/secondary sizes for a complete Fujitsu 4+2 MiB dump."""
    from . import arm_vector_score, find_fujitsu_x16_bulk_write
    secondary_size = 0x200000
    found: list[tuple[int, int]] = []
    for primary_size in (0x200000, 0x400000, 0x800000):
        if len(image) != primary_size + secondary_size:
            continue
        primary = image[:primary_size]
        secondary = image[primary_size:]
        marker = secondary.find(b"\x0b$USER_DIRS\0")
        storage = (not secondary.strip(b"\xff") or (marker >= 0 and marker & 0xFF == 0x1C and b"nvm/" in secondary))
        if (arm_vector_score(primary) >= 2 and b"fs_fujitsu.c\0" in primary and find_fujitsu_x16_bulk_write(primary, load_address + primary_size) is not None
            and arm_vector_score(secondary) < 2 and storage):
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

def _unlock_bases(image: bytes, entry: int) -> set[int]:
    """Return every x16 command base whose unlock pair a Thumb routine stores."""
    from . import struct
    found: dict[int, set[int]] = {0xAAA0: set(), 0x5540: set()}
    end = min(len(image) - 1, entry + 0x100)
    for at in range(entry, end, 2):
        op = struct.unpack_from("<H", image, at)[0]
        pool = ((at + 4) & ~3) + (op & 0xFF) * 4
        if op & 0xF800 != 0x4800 or pool + 4 > len(image):
            continue
        value = struct.unpack_from("<I", image, pool)[0]
        # Word commands 0x5555/0x2aaa reach the bus as base+0xaaaa/0x5554.
        for low, displacement in ((0xAAA0, 0xA), (0x5540, 0x14)):
            store = 0x8000 | (displacement >> 1) << 6 | (op >> 8 & 7) << 3
            if value & 0xFFFF == low and any(
                    struct.unpack_from("<H", image, site)[0] & 0xFFF8 == store
                    for site in range(at + 2, min(end, at + 18), 2)):
                found[low].add(value - low)
    return found[0xAAA0] & found[0x5540]

def _boot_sector_map_layout(image: bytes, base: int) -> tuple[int, str] | None:
    """Return the physical size and boot-sector layout described by a table."""
    from . import find_all, struct
    if not 0 < base <= 0xFFFFFFFF - 0x800000:
        return None
    head = struct.pack("<10I", *range(base, base + 0x10000, 0x2000), base + 0x10000, base + 0x20000)
    layouts = set()
    for position in find_all(image, head):
        last, at = base + 0x20000, position + len(head)
        while at + 4 <= len(image) and struct.unpack_from("<I", image, at)[0] == last + 0x10000:
            last, at = last + 0x10000, at + 4
        physical = last + 0x10000 - base
        top = struct.pack("<7I", *(last + step * 0x2000 for step in range(1, 8)))
        layout = "dual" if image[at:at + len(top)] == top else "bottom"
        layouts.add((physical, layout))
    return layouts.pop() if len(layouts) == 1 else None

def find_inline_x16_nor(image: bytes) -> tuple[int, int, int, int, str] | None:
    """Return an x16 NOR described by a driver record and sector-map code.

    The structurally validated record lists its 64 KiB sectors, identifiers,
    usable range and callbacks. The program callback supplies the command base
    and the address map supplies physical size and boot-sector layout.
    """
    from . import find_all, struct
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
