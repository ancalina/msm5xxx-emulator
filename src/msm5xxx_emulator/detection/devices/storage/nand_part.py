"""Code-evidence selector for standard-part small-page NAND controllers."""
from __future__ import annotations

import struct

from ...fact_cache import facts_for
from ...values import CodeAddress

_EBI2_START = 0x00800000
_EBI2_END = 0x03000000
_GPIO_START = 0x03000660
_GPIO_END = 0x03000780
_PAGE_COMMANDS = (0x00, 0x01, 0x50, 0x80, 0x10)
_BLOCK_BOUND_LITERALS = (0x1FF, 0x200, 0x203, 0x3FF, 0x400, 0x5DD, 0x7FF, 0x800)


def _ranges_overlap(start_a: int, size_a: int, start_b: int, size_b: int) -> bool:
    if size_a <= 0 or size_b <= 0:
        return False
    return start_a < start_b + size_b and start_b < start_a + size_a


def _port_conflicts_with_config(ports: tuple[int, int, int], config: object) -> bool:
    spans = []
    for base_attr, size_attr in (
        ("load_address", "flash_size"),
        ("secondary_flash_address", "secondary_flash_size"),
        ("ram_base", "ram_size"),
    ):
        base = getattr(config, base_attr, None)
        size = getattr(config, size_attr, None)
        if isinstance(base, int) and isinstance(size, int) and size > 0:
            spans.append((base, size))
    reserved = getattr(config, "ram_bootstrap_profile", None)
    if isinstance(reserved, dict):
        rbase = reserved.get("reserved_base")
        rsize = reserved.get("reserved_size")
        if isinstance(rbase, int) and isinstance(rsize, int) and rsize > 0:
            spans = [(b, s) for b, s in spans if not _ranges_overlap(b, s, rbase, rsize)]
    for port in ports:
        if port % 4 != 0 or not _EBI2_START <= port < _EBI2_END:
            return True
        if any(_ranges_overlap(port, 4, base, size) for base, size in spans):
            return True
    return False


def _attr_or_key(obj: object, name: str):
    return obj.get(name) if isinstance(obj, dict) else getattr(obj, name, None)


def _ready_conflicts_with_config(ready_addr: int, ready_mask: int, config: object) -> bool:
    bank = ready_addr & ~3
    bank_mask = ready_mask << ((ready_addr - bank) * 8)
    bsi = getattr(config, "board_status_input", None)
    if bsi is not None:
        baddr = _attr_or_key(bsi, "address")
        bmask = _attr_or_key(bsi, "mask") or 0
        if isinstance(baddr, int) and (baddr & ~3) == bank:
            if (bmask << ((baddr - bank) * 8)) & bank_mask:
                return True
    for attr in ("matrix_input_profile", "direct_input_profile", "ready_poll_profile"):
        val = getattr(config, attr, None)
        if val is not None:
            vaddr = _attr_or_key(val, "address") or _attr_or_key(val, "sense_address")
            if isinstance(vaddr, int) and (vaddr & ~3) == bank:
                return True
    return False


def _find_erase_candidates(image: bytes) -> list[int]:
    """Locate Thumb functions writing erase command bytes 0x60 and 0xd0 via STRB."""
    entries: set[int] = set()
    limit = len(image)
    d0_set = {bytes((0xD0, 0x20 + r)) for r in range(8)}
    for reg in range(8):
        needle = bytes((0x60, 0x20 + reg))
        pos = 0
        while True:
            off = image.find(needle, pos)
            if off < 0:
                break
            pos = off + 1
            if off & 1:
                continue
            end = min(limit, off + 0x48)
            strb0 = 0
            has_d0 = False
            for cur in range(off, end - 1, 2):
                half = struct.unpack_from("<H", image, cur)[0]
                if (half & 0xFFC0) == 0x7000:
                    strb0 += 1
                if image[cur:cur + 2] in d0_set:
                    has_d0 = True
            if strb0 < 3 or not has_d0:
                continue
            for back in range(off, max(-1, off - 0x80), -2):
                if (struct.unpack_from("<H", image, back)[0] & 0xFE00) == 0xB400:
                    entries.add(back)
                    break
    return sorted(entries)


def _resolve_slot_gpio(image: bytes, scatter, slots: list[int]) -> int | None:
    for slot in slots:
        for seg in scatter:
            if seg.source is not None and seg.target <= slot < seg.target + seg.size:
                src_off = seg.source + (slot - seg.target)
                if 0 <= src_off <= len(image) - 4:
                    val = struct.unpack_from("<I", image, src_off)[0]
                    if _GPIO_START <= val < _GPIO_END:
                        return val
        if 0 <= slot <= len(image) - 4:
            val = struct.unpack_from("<I", image, slot)[0]
            if _GPIO_START <= val < _GPIO_END:
                return val
    return None


def _parse_ready_loop(image: bytes, scatter, insns, accesses, cle: int):
    slots = [
        a.address for a in accesses
        if a.operation == "read" and a.width == 4 and a.address >= _EBI2_START and a.address != cle
    ]
    direct = [
        a.address for a in accesses
        if a.operation == "read" and _GPIO_START <= a.address < _GPIO_END
    ]
    bit = None
    active_high = None
    for idx in range(len(insns) - 1):
        cur, nxt = insns[idx], insns[idx + 1]
        if cur.mnemonic not in ("lsrs", "lsls") or len(cur.operands) != 3 or cur.operands[2].type != 2:
            continue
        if not nxt.mnemonic.startswith("b") or nxt.mnemonic == "b" or not nxt.operands:
            continue
        amt = cur.operands[2].imm
        cand_bit = (amt - 1) if cur.mnemonic == "lsrs" else (31 - amt)
        if not 0 <= cand_bit < 16:
            continue
        is_exit = nxt.operands[0].imm > nxt.address
        if cur.mnemonic == "lsrs" and nxt.mnemonic in ("bhs", "bcs"):
            when_set = True
        elif cur.mnemonic == "lsrs" and nxt.mnemonic in ("blo", "bcc"):
            when_set = False
        elif cur.mnemonic == "lsls" and amt == 31 and nxt.mnemonic == "beq":
            when_set = False
        elif cur.mnemonic == "lsls" and amt == 31 and nxt.mnemonic == "bne":
            when_set = True
        elif cur.mnemonic == "lsls" and nxt.mnemonic == "bmi":
            when_set = True
        elif cur.mnemonic == "lsls" and nxt.mnemonic == "bpl":
            when_set = False
        else:
            continue
        bit = cand_bit
        active_high = when_set if is_exit else (not when_set)
        break
    if bit is None:
        return None
    gpio = direct[0] if direct else _resolve_slot_gpio(image, scatter, slots)
    if gpio is None or (gpio & 1):
        return None
    return gpio, 1 << bit, bool(active_high)


def _infer_width_and_geometry(image: bytes, facts, erase_entry: int, data: int, ale: int, cle: int):
    rw_widths: set[int] = set()
    block_bounds: set[int] = set()
    page_shift_32 = False
    lo = max(0, erase_entry - 0x400)
    hi = min(len(image) - 4, erase_entry + 0x1600)
    for off in range(lo, hi, 2):
        half = struct.unpack_from("<H", image, off)[0]
        if (half & 0xFE00) != 0xB400:
            continue
        sfn = facts.function(CodeAddress(off, "thumb"))
        uses_nand = (
            any(a.address in (data, ale, cle) for a in sfn.accesses)
            or any(tgt.address == erase_entry for _, tgt in sfn.calls)
        )
        if not uses_nand:
            continue
        if any(a.operation == "write" and a.address == cle and a.value in _PAGE_COMMANDS for a in sfn.accesses):
            for a in sfn.accesses:
                if a.address == data and a.width in (1, 2):
                    rw_widths.add(a.width)
        for lit in sfn.literals:
            if lit.value in _BLOCK_BOUND_LITERALS:
                block_bounds.add(lit.value)
        insns = [d for d in (facts.decode(pc) for pc in sfn.instructions) if d is not None]
        for idx, cur in enumerate(insns):
            if cur.mnemonic == "lsrs" and len(cur.operands) == 3 and cur.operands[2].type == 2:
                if cur.operands[2].imm == 5:
                    page_shift_32 = True
            if (
                cur.mnemonic == "movs"
                and len(cur.operands) == 2
                and cur.operands[1].type == 2
                and idx + 1 < len(insns)
            ):
                nxt = insns[idx + 1]
                if (
                    nxt.mnemonic == "lsls"
                    and len(nxt.operands) == 3
                    and nxt.operands[0].reg == cur.operands[0].reg
                    and nxt.operands[1].reg == cur.operands[0].reg
                    and nxt.operands[2].type == 2
                ):
                    shifted = cur.operands[1].imm << nxt.operands[2].imm
                    if shifted in (0x200, 0x400, 0x800):
                        block_bounds.add(shifted)
    if 2 in rw_widths:
        bus_width = 2
    elif 1 in rw_widths:
        bus_width = 1
    else:
        return None
    blocks = 0x800 if (0x800 in block_bounds or 0x7FF in block_bounds) else 0x400
    pages_per_block = 32 if page_shift_32 or bus_width == 2 else 32
    return {
        "bus_width": bus_width,
        "blocks": blocks,
        "page_size": 512,
        "spare_size": 16,
        "pages_per_block": pages_per_block,
    }


def _analyze_image(image: bytes, facts) -> dict | None:
    scatter = facts.scatter_candidates()
    for entry in _find_erase_candidates(image):
        fn = facts.function(CodeAddress(entry, "thumb"))
        ebi2_writes = [
            a for a in fn.accesses
            if a.operation == "write" and a.width == 1 and _EBI2_START <= a.address < _EBI2_END
        ]
        cles = {a.address for a in ebi2_writes if a.value == 0x60} & {
            a.address for a in ebi2_writes if a.value == 0xD0
        }
        if not cles:
            continue
        cle = min(cles)
        ales = [a.address for a in ebi2_writes if a.address != cle]
        if len(ales) < 2:
            continue
        ale = ales[0]
        data = None
        ready = None
        for _, tgt in fn.calls:
            cfn = facts.function(tgt)
            if any(
                a.operation == "write" and a.width == 1 and a.address == cle and a.value == 0x70
                for a in cfn.accesses
            ):
                reads = [
                    a for a in cfn.accesses
                    if a.operation == "read" and _EBI2_START <= a.address < _EBI2_END
                    and a.address not in (cle, ale)
                ]
                if reads:
                    data = reads[0].address
            if (
                ready is None
                and 4 <= len(cfn.instructions) <= 22
                and not any(a.address == cle for a in cfn.accesses)
                and any(edge[1].address <= edge[0].address for edge in cfn.control_edges)
            ):
                insns = [d for d in (facts.decode(pc) for pc in cfn.instructions) if d is not None]
                ready = _parse_ready_loop(image, scatter, insns, cfn.accesses, cle)
        if ready is None and any(edge[1].address <= edge[0].address for edge in fn.control_edges):
            insns = [d for d in (facts.decode(pc) for pc in fn.instructions) if d is not None]
            ready = _parse_ready_loop(image, scatter, insns, fn.accesses, cle)
        if data is None or ready is None:
            continue
        geom = _infer_width_and_geometry(image, facts, entry, data, ale, cle)
        if geom is None:
            continue
        ready_addr, ready_mask, active_high = ready
        return {
            "entry": entry,
            "data_address": data,
            "ale_address": ale,
            "cle_address": cle,
            "ready_address": ready_addr,
            "ready_mask": ready_mask,
            "ready_active_high": active_high,
            "row_cycles": len(ales),
            **geom,
        }
    return None


def find_nand_part_profile(image: bytes, config: object | None = None, *, facts=None) -> dict | None:
    """Return a code-evidenced generic NAND part board description, or None."""
    facts = facts if facts is not None else facts_for(image)
    profile = facts.memo("storage-nand-part-profile", (), lambda: _analyze_image(image, facts))
    if profile is None:
        return None
    if config is not None:
        if (
            getattr(config, "upper_flash_address", None) is not None
            or getattr(config, "eeprom_profile", None) is not None
            or getattr(config, "boot_nand_profile", None) is not None
            or getattr(config, "native_nand_profile", None) is not None
        ):
            return None
        if _port_conflicts_with_config(
            (profile["data_address"], profile["ale_address"], profile["cle_address"]), config
        ):
            return None
        if _ready_conflicts_with_config(
            profile["ready_address"], profile["ready_mask"], config
        ):
            return None
    return profile
