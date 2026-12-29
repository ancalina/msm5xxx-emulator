"""Boot page raster with an indirect pair of halfword ports."""
from __future__ import annotations

import struct

from msm5xxx_emulator.detection.arm import arm_b_target, thumb_bl_target


def _ports(image, selector):
    """Decode the primary MOV/LSL, base store, ADD and data-port store."""
    if not 0 <= selector <= len(image) - 0x24:
        return None
    compare, branch, mode, write, shift, store, step, join = struct.unpack_from('<8H', image, selector + 4)
    if (compare != 0x2800 or branch != 0xd105 or mode != 0x2002 or write != 0x7010
            or shift & 0xf83f or store != 0x6008 or step != 0x3002 or join != 0xe005
            or struct.unpack_from('<2H', image, selector + 0x20) != (0x6048, 0x4770)):
        return None
    base = (mode & 255) << ((shift >> 6) & 31)
    if base == 0x02000000:
        return base, base + (step & 255)
    return None


def find_indirect_boot_page_profile(image: bytes):
    reset = arm_b_target(image, 0) if isinstance(image, bytes) else None
    if reset is None or not 0 <= reset <= len(image) - 0xec:
        return None, 'indirect-boot-page-reset-unverified'
    code = {(0, 4), (reset, reset + 0xec)}
    pools = set()
    ram = set()

    def require(ok):
        if not ok:
            raise ValueError

    def literal(at, reg, condition=None):
        if condition is None:
            op = struct.unpack_from('<H', image, at)[0]
            require(op >> 8 == (0x48 | reg))
            pool = ((at + 4) & ~3) + (op & 255) * 4
        else:
            op = struct.unpack_from('<I', image, at)[0]
            require(op >> 12 == (condition << 16 | 0x59f0 | reg))
            pool = at + 8 + (op & 4095)
        require(pool % 4 == 0)
        pools.add((pool, pool + 4))
        return struct.unpack_from('<I', image, pool)[0]

    def memory(address, size=1):
        require(0x01000000 <= address <= 0x02000000 - size)
        ram.add((address, address + size))
        return address

    def words(start, expected):
        require(struct.unpack_from(f'<{len(expected)}H', image, start) == expected)

    def entry(address, length):
        require(address is not None and 0 <= address <= len(image) - length)
        code.add((address, address + length))
        return address

    def call(start, offset, length):
        return entry(thumb_bl_target(image, start + offset), length)

    def links(start, offsets, target):
        require(all(thumb_bl_target(image, start + off) == target for off in offsets))

    try:
        # Each interworking call loads its own return addresses for both
        # instruction sets. Follow the early GPIO setup and late LCD owner.
        targets = []
        for offset in (0, 0x18, 0x30, 0x48, 0x80, 0x98, 0xd0):
            at = reset + offset
            target = literal(at, 4, 14)
            require(struct.unpack_from('<I', image, at + 4)[0] == 0xe3140001
                    and literal(at + 8, 14, 1) == at + 0x15
                    and literal(at + 12, 14, 0) == at + 0x18
                    and struct.unpack_from('<I', image, at + 16)[0] == 0xe12fff14)
            if offset in (0x98, 0xd0):
                require(target & 1)
            targets.append(entry(target & ~1, 8))
        for off in (0x6c, 0x74, 0x7c, 0xc0, 0xcc):
            memory(literal(reset + off, 13, 14))
        early = entry(targets[-2], 0x40)
        owner = entry(targets[-1], 0x52)
        require(literal(early + 2, 1) == 0x03000720 and literal(owner, 1) == 0x03000740)
        words(early + 8, (0x8188, 0x8008))
        for off in (0xc, 0x12, 0x16):
            require(literal(early + off, 0) <= 0xffff)
        words(early + 0x20, (0x2000,))
        words(owner + 2, (0xb500, 0x2000, 0x8008))
        selector = call(owner, 8, 0x24)
        init = call(owner, 12, 0x1fc)
        enable = call(owner, 0x12, 0x12)
        for off, target in ((0x22, selector), (0x26, init), (0x2c, enable)):
            links(early, (off,), target)
        words(early + 0x2a, (0x2001,))
        words(owner + 0x10, (0x2001,))
        ports = _ports(image, selector)
        require(ports is not None)
        descriptor = memory(literal(selector, 1), 16)
        mode = memory(literal(selector + 2, 2))
        require(not descriptor & 3 and not descriptor <= mode < descriptor + 16
                and literal(init + 2, 0) == mode and literal(init + 0x10, 5) == descriptor
                and literal(enable, 1) == descriptor)
        words(enable + 2, (0x2800, 0xd001, 0x20af, 0xe000, 0x20ae, 0x6809, 0x8008, 0x4770))
        raster = call(owner, 0x1a, 0x102)
        links(owner, (0x22, 0x2a, 0x32), raster)
        memory(literal(owner + 0x36, 0))
        links(owner, (0x42,), targets[1])
        for off in (0x3e, 0x46, 0x4a, 0x4e):
            call(owner, off, 8)
        command = call(raster, 0x16, 8)
        data = call(raster, 0x30, 8)
        for writer, slot in ((command, 0), (data, 1)):
            require(literal(writer, 1) == descriptor)
            words(writer + 2, (0x6809 | slot << 6, 0x8008, 0x4770))
        # Both the display initializer and the first text draw clear a
        # 16-page by 128-column screen with two plane bytes per column.
        flag = memory(literal(raster + 4, 1))
        require(mode != flag and not descriptor <= flag < descriptor + 16)
        words(raster + 8, (0x7808, 0xb085, 0x2800, 0xd11d, 0x2600, 0x1df0, 0x30a9))
        words(raster + 0x48, (0x2001, 0x7008))
        require(literal(raster + 0x46, 1) == flag and literal(raster + 0x4c, 1) == 0x03000700)
        literal(raster + 0x96, 1)
        links(raster, (0x22, 0x2a, 0x78, 0x86, 0x90, 0xba, 0xc0, 0xc6), command)
        links(raster, (0x36, 0xa4, 0xac, 0xd4, 0xdc), data)
        words(raster + 0x3a, (0x3701, 0x2f80, 0xdbed, 0x3601, 0x2e10, 0xdbe5))
        words(init + 8, (0x7800, 0x2700, 0x2410, 0x2801))
        words(init + 0x12, (0xd001, 0x2800, 0xd14e))
        primary = init + 0xb6
        words(primary, (0x2802, 0xd1fa, 0x20ae))
        links(primary, (*range(6, 0x78, 6), 0x7e, 0x8c, *range(0x9a, 0x10a, 6),
                        0x112, 0x11c, 0x124), command)
        delay = call(primary, 0x78, 8)
        links(primary, (0x86, 0x94), delay)
        links(primary, (0x12a, 0x130), data)
        words(primary + 0x10a, (0x60ef, 0x1c2f, 0x68f8, 0x30b0))
        words(primary + 0x116, (0x2200,))
        for at in (primary + 0x128, primary + 0x12e, raster + 0x2e, raster + 0x34):
            words(at, (0x2000,))
        words(primary + 0x134, (0x3201, 0x2a80, 0xdbee))
        words(primary + 0x13a, (0x68f8, 0x3001, 0x60f8, 0x2810, 0xdbe4))
    except (ValueError, struct.error):
        return None, 'indirect-boot-page-body-unverified'
    return dict(signature='source-halfword-boot-page128-v1', admission='temporary-evidence-gated',
                width=128, height=128, clear_pages=16, planes=2, command_port=ports[0],
                data_port=ports[1], access_width=2, code_intervals=tuple(sorted(code)),
                literal_intervals=tuple(sorted(pools)), data_intervals=(), ram_intervals=tuple(sorted(ram)),
                source_pcs={'selector': selector, 'owner': owner, 'reset': reset},
                port_descriptor=descriptor, alternate_port_owned=False, optical_properties=None), 'source-indirect-boot-page-candidate'
