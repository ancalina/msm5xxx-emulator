from __future__ import annotations

PAGE = 0x1000
_HIGH_RAM_TEST_PREFIX = bytes.fromhex("54019fe5000090e50110a0e30020a0e3")
_HIGH_RAM_TEST_SHA256 = ("6b3b59b43cc612c0e58a369709895a11607f138d5229d75121df6852ae4c89e8")

def _high_ram_readback_layout(image: bytes, position: int) -> tuple[int, int] | None:
    from . import struct
    layouts = []
    if position >= 28 and struct.unpack_from('<I', image, position-28)[0] == 0x14000000:
        layouts.append((position-28, position))
    if (position >= 60 and not position & 3 and image[position-20:position] == bytes.fromhex('5c019fe558019fe554019fe554019fe554019fe5') and struct.unpack_from('<I',
        image, position-60)[0] == 0x14000000):
        table, entry = position-60, position-20
        valid = True
        for offset, field in ((0, 28), (4, 28), (8, 28), (12, 32), (16, 36)):
            instruction = struct.unpack_from('<I', image, entry+offset)[0]
            literal = entry+offset+8+(instruction & 0xFFF)
            if (literal > len(image)-4 or struct.unpack_from('<I', image, literal)[0] != table+field):
                valid = False
                break
        if valid:
            layouts.append((table, entry))
    return layouts[0] if len(layouts) == 1 else None

def find_high_ram_readback_tests(image: bytes) -> list[int]:
    """Find the complete readback body with one closed descriptor layout."""
    from . import _HIGH_RAM_TEST_PREFIX, _HIGH_RAM_TEST_SHA256, _high_ram_readback_layout, find_all, hashlib
    return [position for position in find_all(image[:0x10000], _HIGH_RAM_TEST_PREFIX) if _high_ram_readback_layout(image, position) is not None and hashlib.sha256(image[position:position
        + 0x150]).hexdigest() == _HIGH_RAM_TEST_SHA256]

def _reset_copy_covers_upper_half(image: bytes, called: set[int], base: int, size: int) -> bool:
    """Match a closed literal-descriptor copy, including its loop operands."""
    from . import struct, thumb_literal_value
    shapes = ((0x4800, 0x6804, 0x4800, 0x6800, 0x1826, 0x4800, 0x6805, 0xE001, 0xCD01, 0xC401, 0x42B4, 0xD3FB), (0x4A00, 0x6814, 0x4A00, 0x6812, 0x18A6, 0x4A00,
        0x6815, 0xE001, 0xCD04, 0xC404, 0x42B4, 0xD3FB),)
    for target in called:
        if not target & 1:
            continue
        start = target & ~1
        for pc in range(start, min(start + 0x400, len(image) - 23), 2):
            words = struct.unpack_from('<12H', image, pc)
            normalized = tuple(word & 0xFF00 if i in (0, 2, 5) else word for i, word in enumerate(words))
            if normalized not in shapes:
                continue
            register = (words[0] >> 8) & 7
            pointers = [thumb_literal_value(image, pc + offset, register) for offset in (0, 4, 10)]
            if any(p is None or p & 3 or p > len(image) - 4 for p in pointers):
                continue
            destination_ptr, length_ptr, source_ptr = pointers
            if (length_ptr != destination_ptr + 4 or source_ptr != destination_ptr - 4):
                continue
            destination, length, source = (struct.unpack_from('<I', image, p)[0] for p in pointers)
            if (not (destination | length | source) & 3 and length > 0 and source + length <= len(image) and base + size // 2 <= destination < destination +
                length <= base + size):
                return True
    return False

def _supplied_table7_high_ram(image, called, call_sites):
    """Close the 32 MiB NOR reader, RAM test, and reset stack continuation."""
    from . import struct, thumb_literal_value, hashlib, _HIGH_RAM_TEST_SHA256
    from msm5xxx_emulator.detection.facts import facts_for
    from .ram import detect_external_ram, _arm_immediate
    if len(image) != 0x02000000 or not facts_for(image).view.covers(0, len(image)):
        return None
    profile, _ = detect_external_ram(image)
    test = None if profile is None else profile['ram_test']
    if (test is None or test.get('access_end') != 0x14800000 or
            test['entry'] != test['body'] or test['entry'] not in called):
        return None
    if hashlib.sha256(image[test['body']:test['body'] + 0x150]).hexdigest() != _HIGH_RAM_TEST_SHA256:
        return None
    stack_calls = []
    for target, pc in call_sites:
        if target != test['entry'] or pc + 48 > len(image):
            continue
        words = struct.unpack_from('<6I', image, pc + 24)
        if (words[0] != 0xE3500000 or words[1] & 0xFF000000 != 0x1A000000 or
                words[2] != 0xE321F0DF or words[3] & 0xFFFFF000 != 0xE3A0D000 or
                _arm_immediate(words[3]) != 0x14400000 or words[4] != 0xE321F0D3 or
                words[5] & 0xFFFFF000 != 0xE59FD000):
            continue
        pool = pc + 52 + (words[5] & 0xFFF)
        if pool <= len(image) - 4 and struct.unpack_from('<I', image, pool)[0] == 0x143FFE00:
            stack_calls.append(pc)
    if len(stack_calls) != 1:
        return None
    # shortcut: only this seven-word reader is closed; extend for another
    # supplied NOR layout after proving its reset path and access bounds.
    shape = (
        0xB538, 0x2001, 0x4900, 0x7008, 0x2000, 0x7008, 0x251F, 0x052D,
        0x9000, 0x9800, 0x2807, 0xD210, 0xE004, 0x3504, 0x9800, 0x3001,
        0x9000, 0xE7F6, 0x6828, 0x9900, 0x0089, 0x4A00, 0x5050, 0x2001,
        0x4900, 0x7008, 0x2000, 0x7008, 0xE7EF, 0x4800, 0x6800, 0x1C43,
        0xD003, 0x4800, 0x6940, 0x1C43, 0xD003, 0x2000, 0xBC38, 0xBC08, 0x4718)
    literals = {2: 0x030006D0, 21: 0x14000000, 24: 0x030006D0,
                29: 0x14000000, 33: 0x14000000}
    readers = set()
    for target, pc in call_sites:
        start = target & ~1
        if not target & 1 or pc <= stack_calls[0] + 44 or start + 82 > len(image):
            continue
        words = struct.unpack_from('<41H', image, start)
        if tuple(word & 0xFF00 if i in literals else word for i, word in enumerate(words)) != shape:
            continue
        if all(thumb_literal_value(image, start + i * 2, (words[i] >> 8) & 7) == value
               for i, value in literals.items()):
            readers.add(start)
    return (0x14000000, 0x00800000) if len(readers) == 1 else None


def high_ram_bootstrap_profile(image: bytes) -> tuple[int, int] | None:
    """Require a closed extent table and a reset-linked RAM consumer."""
    from . import PAGE, _high_ram_readback_layout, _reset_copy_covers_upper_half, find_high_ram_readback_tests, struct
    if len(image) < 4:
        return None
    vector = struct.unpack_from("<I", image)[0]
    if vector & 0xFF000000 != 0xEA000000:
        return None
    displacement = (vector & 0xFFFFFF) << 2
    if displacement & 0x02000000:
        displacement -= 0x04000000
    reset = 8 + displacement
    if not 0 <= reset < min(len(image) - 24, 0x10000):
        return None
    called: set[int] = set()
    call_sites = []
    for pc in range(reset, min(reset + 0x400, len(image) - 24), 4):
        words = struct.unpack_from("<5I", image, pc)
        if (words[0] & 0xFFFFF000 == 0xE59F4000 and words[1] == 0xE3140001 and words[2] & 0xFFFFF000 == 0x159FE000 and words[3] & 0xFFFFF000 == 0x059FE000 and
            words[4] == 0xE12FFF14):
            literal = pc + 8 + (words[0] & 0xFFF)
            return_literal = pc + 20 + (words[3] & 0xFFF)
            if (literal <= len(image) - 4 and return_literal <= len(image) - 4 and struct.unpack_from("<I", image, return_literal)[0] == pc + 24):
                target = struct.unpack_from("<I", image, literal)[0]
                if target & 1:
                    thumb_return = pc + 16 + (words[2] & 0xFFF)
                    if (thumb_return > len(image) - 4
                            or struct.unpack_from('<I', image, thumb_return)[0]
                            != (pc + 20) | 1
                            or struct.unpack_from('<H', image, pc + 20)[0]
                            != 0x4778):  # Thumb BX PC returns to aligned ARM.
                        continue
                called.add(target)
                call_sites.append((target, pc))
    found: set[tuple[int, int]] = set()
    for position in find_high_ram_readback_tests(image):
        if position < 28 or position + 0x178 > len(image):
            continue
        layout = _high_ram_readback_layout(image, position)
        if layout is None:
            continue
        table, entry = layout
        base, extent, stride, word, half, byte, watchdog = struct.unpack_from("<7I", image, table)
        if (base != 0x14000000 or extent not in (0x3FFDFF, 0x3FFFFF, 0x7FFDFF, 0x7FFFFF) or (stride, word, half, byte, watchdog) != (0x10, 0x55AA0F, 0xAA0F,
            0x55, 0x030006D0)):
            continue
        valid = True
        for offset, field in ((0, 0), (0x10, 8), (0x40, 24), (0x6C, 4), (0x80, 4), (0xF4, 12), (0x108, 16), (0x11C, 20)):
            instruction = struct.unpack_from("<I", image, position + offset)[0]
            literal = position + offset + 8 + (instruction & 0xFFF)
            if (literal > len(image) - 4 or struct.unpack_from("<I", image, literal)[0] != table + field):
                valid = False
                break
        size = (extent + PAGE) & ~(PAGE - 1)
        linked = (entry in called or (entry == position and _reset_copy_covers_upper_half(image, called, base, size)))
        if valid and linked:
            found.add((base, size))
    if not found:
        return _supplied_table7_high_ram(image, called, call_sites)
    return next(iter(found)) if len(found) == 1 else None

_BOOT_REGISTER_TABLE_LOOP = bytes.fromhex("c100004a5158002900d0c10089188988c200004b9a581180" "411c0904090c081c00e7")
_BOOT_REGISTER_TABLE_WILDCARDS = frozenset((2, 8, 18, 32))
_BOOT_REGISTER_DESTINATIONS = (0x048000A0, 0x03000738, 0x0300073C)
ARM_MEMORY_COPY_SIGNATURE = bytes.fromhex("030052e33e00009a03c010e20800000a0130d1e402005ce3" "0c2082e001c0d1940130c0e40130d134")
ARM_MEMORY_COPY_TAIL = bytes.fromhex("043080241040bde81eff2f01822fb0e10120d1440130d124" "01c0d1240120c0440130c02401c0c0241eff2fe1")
ARM_MEMORY_COPY_TAIL_OFFSET = 0xF8
_BOOTSTRAP_PROGRESS_CLEAR = bytes.fromhex("b4420dd202e0201d041cf9e700202060a003f8d1")
_DUAL_SDRAM_BOOTSTRAP = bytes.fromhex("8c009fe50000d0e5020000e2020050e30300000a7c009fe5" "0010d0e5011081e30010c0e570209fe512ff2fe1")
_DUAL_SDRAM_STATUS_LITERAL_OFFSET = 0x94
_DUAL_SDRAM_FLAG_LITERAL_OFFSET = 0x98
_DUAL_SDRAM_DISPATCH_LITERAL_OFFSET = 0x9C
_DUAL_SDRAM_LOW_BASE = 0x01000000
_DUAL_SDRAM_HIGH_BASE = 0x01800000
_DUAL_SDRAM_END = 0x02000000
_HIGH_BANK_READER_BOOTSTRAP = bytes.fromhex("0321c905081c00b5")
_HIGH_BANK_READER_BOOTSTRAP_TAIL = bytes.fromhex("002008bc1847")
_HIGH_BANK_READER_ENTRY = bytes.fromhex("f3b5184e0d1c30780128")
_HIGH_BANK_READER = bytes.fromhex("ffb5061c1c1c86b00025")
_HIGH_BANK_READER_ASSIGN = bytes.fromhex("b8631c2000ab1870381c")
_HIGH_BANK_READER_CONSUMER = bytes.fromhex("b8b5041c002000ab1870084d0027a06ba26f291c")

def _bootstrap_ram_base(image: bytes) -> int | None:
    """Recover the SDRAM bank from the reset clear loop's own descriptor."""
    from . import _BOOTSTRAP_PROGRESS_CLEAR, find_all, struct, thumb_literal_value
    found: set[int] = set()
    for position in find_all(image, _BOOTSTRAP_PROGRESS_CLEAR):
        if position < 18:
            continue
        words = struct.unpack_from("<9H", image, position - 18)
        if not (words[0] & 0xFF00 == 0x4800 and words[1] == 0x6800 and words[2] & 0xFF00 == 0x4900 and words[3: 6] == (0x6809, 0x1840, 0x1C06) and words[6] &
            0xFF00 == 0x4800 and words[7:] == (0x6800, 0x1C04)):
            continue
        start_pointer = thumb_literal_value(image, position - 18, 0)
        size_pointer = thumb_literal_value(image, position - 14, 1)
        if (start_pointer is None or start_pointer != thumb_literal_value(image, position - 6, 0) or not 0 <= start_pointer <= len(image) - 4 or not 0 <=
            size_pointer <= len(image) - 4):
            continue
        start = struct.unpack_from("<I", image, start_pointer)[0]
        size = struct.unpack_from("<I", image, size_pointer)[0]
        for base in (0x01000000, 0x01800000):
            if base <= start < start + size <= base + 0x00800000:
                found.add(base)
    return next(iter(found)) if len(found) == 1 else None

def _boot_register_table_pointer(image: bytes) -> int | None:
    """Return the common reset loop's table pointer when uniquely observed."""
    from . import _BOOT_REGISTER_TABLE_LOOP, _BOOT_REGISTER_TABLE_WILDCARDS, struct
    limit = min(len(image), 0x4000)
    size = len(_BOOT_REGISTER_TABLE_LOOP)
    found: set[int] = set()
    for position in range(0, limit - size + 1, 2):
        candidate = image[position:position + size]
        if any(index not in _BOOT_REGISTER_TABLE_WILDCARDS and candidate[index] != expected for index, expected in enumerate(_BOOT_REGISTER_TABLE_LOOP)):
            continue
        pointers: list[int] = []
        for instruction_position in (position + 2, position + 18):
            instruction = struct.unpack_from("<H", image, instruction_position)[0]
            literal = ((instruction_position + 4) & ~3) + (instruction & 0xFF) * 4
            if literal + 4 > len(image):
                break
            pointers.append(struct.unpack_from("<I", image, literal)[0])
        if len(pointers) != 2 or pointers[0] != pointers[1]:
            continue
        found.add(pointers[0])
    return next(iter(found)) if len(found) == 1 else None

def _is_boot_register_table(image: bytes, offset: int) -> bool:
    from . import _BOOT_REGISTER_DESTINATIONS, struct
    if not 0 <= offset <= len(image) - 32:
        return False
    entries = struct.unpack_from("<8I", image, offset)
    return (entries[0::2] == (*_BOOT_REGISTER_DESTINATIONS, 0) and entries[1::2][-1] == 0)

def _forwarded_vector_gap(image: bytes, table: int) -> tuple[int, int] | None:
    """An intact first loader forwards each exception to a second ARM vector."""
    import struct
    from ..arm import arm_b_target, arm_literal_value, arm_vector_score

    second = arm_b_target(image, 4)
    if second is None:
        return None
    base = second - 4
    if (not table + 32 < base <= len(image) - 32 or base % PAGE
            or any(arm_b_target(image, i) != base + i for i in range(8, 32, 4))
            or arm_vector_score(image, base) >= 6):
        return None
    # The reset path branches to the second loader as well. Require its
    # stack setup and first interworking call to agree on the displacement.
    if not any(arm_b_target(image, pc) == base for pc in range(32, table, 4)):
        return None
    candidates = []
    for gap in range(4, min(PAGE, base - table - 32) + 1, 4):
        start = base - gap
        if image[start - 4:start] != b'\xff' * 4 or arm_vector_score(image, start) < 6:
            continue
        reset = arm_b_target(image, start)
        if reset is None or not start + 32 <= reset <= len(image) - 44:
            continue
        code = struct.unpack_from('<11I', image, reset)
        stacks = [arm_literal_value(image, reset + i, 13) for i in (4, 12, 20)]
        if (code[:6:2] != (0xE321F0D7, 0xE321F0DB, 0xE321F0D3)
                or any(not sp or sp & 3 for sp in stacks)
                or code[7] != 0xE3140001 or code[10] != 0xE12FFF14):
            continue
        entry = arm_literal_value(image, reset + 24, 4)
        if (entry is not None and entry & 1 and base <= entry - 1 < len(image) - 1
                and image[entry - gap] == 0xB5 and image[entry] != 0xB5):
            candidates.append((start, gap))
    return candidates[0] if len(candidates) == 1 else None


def _shifted_iram_gap(image: bytes, table: int) -> tuple[int, int] | None:
    """Cross-check a displaced scatter row with code reached through its veneers."""
    import struct
    from ..arm import arm_b_target, arm_literal_value, thumb_bl_target, thumb_literal_value, thumb_veneer_pointer
    from ..startup_word_copy import thumb_word_copy_tables

    reset = arm_b_target(image, 0)
    if reset is None or not 32 <= reset < table:
        return None
    # Reset dispatches the Thumb startup routine through LDR/TST/BX.
    prefix = image[:table]
    calls = {arm_literal_value(prefix, pc, 4) for pc in range(reset, table - 19, 4)
             if struct.unpack_from('<I', prefix, pc + 4)[0] == 0xE3140001
             and struct.unpack_from('<I', prefix, pc + 16)[0] == 0xE12FFF14}
    rows = {row for pc, row in thumb_word_copy_tables(prefix)
            if any(entry and entry & 1 and 0 <= pc - (entry & ~1) <= 32 for entry in calls)}
    if not rows:
        return None
    # A stack-local copy and the IRAM scatter load have independent source
    # addresses. Both must agree with the relocated Thumb-to-ARM entry.
    results = set()
    for row in rows:
        if not table + 32 < row <= len(image) - 12 or image[row:row + 12] != b'\xff' * 12:
            continue
        for gap in range(4, min(PAGE, row - table - 32) + 1, 4):
            source, target, size = struct.unpack_from('<3I', image, row - gap)
            if (not 0x03800000 <= target < target + size <= 0x03A00000 or (source | size | target) & 3
                    or not row + 12 <= source or source - gap + size > len(image)):
                continue
            for at in range(6, table - 5, 2):
                stack, length, dest = struct.unpack_from('<3H', prefix, at - 6)
                if (dest != 0x4668 or stack & 0xFF80 != 0xB080 or length >> 8 != 0x22
                        or not (length & 255) or (stack & 127) * 4 != (length & 255)):
                    continue
                block = thumb_literal_value(prefix, at, 1)
                veneer = thumb_bl_target(prefix, at + 2)
                if (block is None or veneer is None or block & 3 or block + (length & 255) > row
                        or not table + 32 < block - gap < block < row):
                    continue
                address = thumb_veneer_pointer(prefix, veneer)
                if address is None or not address & 1 or not target <= address - 1 <= target + size - 8:
                    continue
                entry = source + address - 1 - target
                if image[entry - gap:entry - gap + 2] != b'\x78\x47' or image[entry:entry + 2] == b'\x78\x47':
                    continue
                # shortcut: place the missing span just before the first
                # displaced constant block until earlier references locate it.
                results.add((block - gap, gap))
    return results.pop() if len(results) == 1 else None


def restore_sparse_nor_gap(image: bytes) -> tuple[bytes, tuple[int, int] | None]:
    """Restore one cross-validated hole in a sparse NOR dump."""
    from . import _boot_register_table_pointer, _is_boot_register_table, arm_vector_score, struct
    gap_offset, gap_size = 0x1000, 0x20
    if len(image) < 0x4040 or arm_vector_score(image) < 7:
        return image, None
    table = _boot_register_table_pointer(image)
    if table is not None and _is_boot_register_table(image, table):
        if table > 0x10000:
            return image, None
        gap = _forwarded_vector_gap(image, table) or _shifted_iram_gap(image, table)
        if gap is None:
            return image, None
        offset, size = gap
        return image[:offset] + b"\xff" * size + image[offset:], gap
    if (table is None or table <= gap_offset + gap_size or not _is_boot_register_table(image, table - gap_size)):
        return image, None
    targets: list[int] = []
    for index, word in enumerate(struct.unpack_from("<8I", image), 0):
        if index == 0:
            continue
        if word & 0x0E000000 != 0x0A000000:
            return image, None
        displacement = (word & 0x00FFFFFF) << 2
        if displacement & 0x02000000:
            displacement -= 0x04000000
        targets.append((index * 4 + 8 + displacement) & 0xFFFFFFFF)
    vector_block = min(targets) - 4
    shifted = vector_block - gap_size
    if (vector_block <= gap_offset or arm_vector_score(image, vector_block) >= 4 or arm_vector_score(image, shifted) < 7):
        return image, None
    return (image[:gap_offset] + b"\xff" * gap_size + image[gap_offset:], (gap_offset, gap_size))

def find_arm_vector_offset(image: bytes) -> tuple[int, int]:
    """Return the best small dump-header offset and validated vector score."""
    from . import arm_vector_score
    candidates = [(0, arm_vector_score(image, 0))]
    for offset in range(4, min(0x100, len(image) - 32) + 1, 4):
        candidates.append((offset, arm_vector_score(image, offset)))
    best_score = max(score for _offset, score in candidates)
    return next(item for item in candidates if item[1] == best_score)

def infer_ram_base(layout: LinkerLayout | None, chipset: str, image: bytes = b"") -> int:
    """Select the 8 MiB SDRAM bank that contains linker data and BSS."""
    from . import _bootstrap_ram_base, struct
    if layout is not None:
        first = layout.data_target
        last = layout.bss_target + layout.bss_size
        for base in (0x01000000, 0x01800000):
            if base <= first and last <= base + 0x00800000:
                return base
    if image:
        if (bootstrap_base := _bootstrap_ram_base(image)) is not None:
            return bootstrap_base
        # Linker tables are absent in several partial builds.  Literal pools
        # in the reset/driver region still reveal which external SDRAM bank
        # the image was linked against.  Requiring a 3:1 margin avoids random
        # resource words deciding the result.
        counts: list[int] = []
        sample = image[:min(len(image), 0x20000)]
        sample = sample[:len(sample) & ~3]
        words = tuple(value[0] for value in struct.iter_unpack("<I", sample))
        for base in (0x01000000, 0x01800000):
            counts.append(sum(base <= value < base + 0x00800000 for value in words))
        if max(counts, default=0) >= 32:
            if counts[0] >= counts[1] * 3:
                return 0x01000000
            if counts[1] >= counts[0] * 3:
                return 0x01800000
    return 0x01000000 if chipset in ("MSM5000", "MSM5500") else 0x01800000

def has_dual_sdram_bootstrap(image: bytes, layout: LinkerLayout | None) -> bool:
    """Require one closed reset path before widening high-bank SDRAM."""
    from . import _DUAL_SDRAM_BOOTSTRAP, _DUAL_SDRAM_DISPATCH_LITERAL_OFFSET, _DUAL_SDRAM_END, _DUAL_SDRAM_FLAG_LITERAL_OFFSET, _DUAL_SDRAM_HIGH_BASE, _DUAL_SDRAM_LOW_BASE, _DUAL_SDRAM_STATUS_LITERAL_OFFSET, find_all, struct
    if layout is None:
        return False
    high_end = layout.bss_target + layout.bss_size
    if not (_DUAL_SDRAM_HIGH_BASE <= layout.data_target and layout.data_target + layout.data_size <= high_end and high_end <= _DUAL_SDRAM_END):
        return False
    matches: list[int] = []
    for position in find_all(image, _DUAL_SDRAM_BOOTSTRAP):
        dispatch_offset = position + _DUAL_SDRAM_DISPATCH_LITERAL_OFFSET
        if dispatch_offset + 4 > len(image):
            continue
        status = struct.unpack_from("<I", image, position + _DUAL_SDRAM_STATUS_LITERAL_OFFSET)[0]
        flag = struct.unpack_from("<I", image, position + _DUAL_SDRAM_FLAG_LITERAL_OFFSET)[0]
        dispatch = struct.unpack_from("<I", image, dispatch_offset)[0]
        if (status != 0x0300072C or flag != _DUAL_SDRAM_LOW_BASE + 0x110 or (dispatch & 1) == 0 or not 0x1000 <= (dispatch & ~1) < len(image)):
            continue
        matches.append(position)
    return len(matches) == 1

def has_high_bank_reader_bootstrap(image: bytes) -> bool:
    """Accept one complete Thumb bootstrap that consumes high-bank SDRAM."""
    from . import _HIGH_BANK_READER, _HIGH_BANK_READER_ASSIGN, _HIGH_BANK_READER_BOOTSTRAP, _HIGH_BANK_READER_BOOTSTRAP_TAIL, _HIGH_BANK_READER_CONSUMER, _HIGH_BANK_READER_ENTRY, find_all, thumb_bl_target
    matches: list[int] = []
    for position in find_all(image, _HIGH_BANK_READER_BOOTSTRAP):
        if image[position + 20:position + 26] != _HIGH_BANK_READER_BOOTSTRAP_TAIL:
            continue
        reader_entry = thumb_bl_target(image, position + 8)
        if (reader_entry is None or image[reader_entry:reader_entry + len(_HIGH_BANK_READER_ENTRY)] != _HIGH_BANK_READER_ENTRY):
            continue
        reader = thumb_bl_target(image, reader_entry + 0x3C)
        if (reader is None or image[reader:reader + len(_HIGH_BANK_READER)] != _HIGH_BANK_READER or image[reader + 0x5C:reader + 0x5C + len(_HIGH_BANK_READER_ASSIGN)]
            != _HIGH_BANK_READER_ASSIGN):
            continue
        consumer = thumb_bl_target(image, reader + 0x66)
        if (consumer is None or image[consumer:consumer + len(_HIGH_BANK_READER_CONSUMER)] != _HIGH_BANK_READER_CONSUMER or thumb_bl_target(image, position + 12)
            is None or thumb_bl_target(image, position + 16) is None):
            continue
        matches.append(position)
    return len(matches) == 1

def plausible_ram_seed_size(image_size: int, flash_size: int, ram_size: int = 0x00800000) -> int:
    """Reject tiny capture trailers while preserving real RAM snapshots."""
    tail = max(0, image_size - flash_size)
    return min(tail, ram_size) if tail >= 0x10000 else 0

def aligned(value: int) -> int:
    from . import PAGE
    return (value + PAGE - 1) & -PAGE

def interval_gaps(start: int, end: int, excluded: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Subtract half-open intervals and return remaining half-open gaps."""
    if start >= end:
        return []
    gaps: list[tuple[int, int]] = []
    cursor = start
    for left, right in sorted(excluded):
        left, right = max(start, left), min(end, right)
        if left >= right or right <= cursor:
            continue
        if cursor < left:
            gaps.append((cursor, left))
        cursor = max(cursor, right)
    if cursor < end:
        gaps.append((cursor, end))
    return gaps

def normalised_flash_size(size: int, address_limit: int, *, allow_trailer: bool = True) -> int:
    """Recover physical NOR capacity from partial dumps and small trailers."""
    capacities = (0x200000, 0x400000, 0x800000, 0x1000000, 0x1800000, 0x2000000)
    for capacity in capacities:
        if capacity <= address_limit and size <= capacity:
            return capacity
        # A short trailer beyond an exact NOR capacity is normally a captured
        # RAM prefix, not a non-standard flash chip size.
        if allow_trailer and capacity < address_limit and capacity < size <= capacity + 0x10000:
            return capacity
    return min(size, address_limit)

def referenced_flash_extent(image: bytes, load_address: int = 0) -> int:
    """Infer NOR capacity from closed references into an absent dump tail."""
    from . import _referenced_flash_extent, layout_facts_for
    facts = layout_facts_for(image)
    return facts.query("referenced-flash-extent", (load_address,), lambda: _referenced_flash_extent(image, load_address, facts),)
