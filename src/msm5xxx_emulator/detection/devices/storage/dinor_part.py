"""Code-evidence selector for generic DINOR-style flash controllers."""
from __future__ import annotations

import struct

from capstone import arm as a

from ...fact_cache import facts_for
from ...values import CodeAddress, SymbolicValue
from .secondary_protected_protocol import identify_base_probe

_ADDRESS_FLOOR = 0x01000000
_MIN_SHIFT = 8
_MAX_SHIFT = 23
_DESCRIPTOR_SIZE = 0xD0
_DESCRIPTOR_ID_OFFSET = 0xA4
_DESCRIPTOR_BEGIN_OFFSET = 0xB0
_DESCRIPTOR_BOUND_OFFSET = 0xB4


def _normalize_mirrored_image(image: bytes) -> bytes:
    view = memoryview(image)
    while len(view) >= 0x200000 and len(view) % 2 == 0:
        half = len(view) // 2
        if view[:half] != view[half:]:
            break
        view = view[:half]
    return bytes(view) if len(view) != len(image) else image


def _ranges_overlap(start_a: int, size_a: int, start_b: int, size_b: int) -> bool:
    if size_a <= 0 or size_b <= 0:
        return False
    return start_a < start_b + size_b and start_b < start_a + size_a


def _const_int(value) -> int | None:
    return value.value if isinstance(value, SymbolicValue) and value.kind == "const" else None


def _is_thumb_ret(ins) -> bool:
    if ins is None:
        return False
    if ins.id == a.ARM_INS_BX and ins.op_str.strip() == "lr":
        return True
    if ins.id == a.ARM_INS_MOV and ins.op_str.replace(" ", "") == "pc,lr":
        return True
    if ins.id == a.ARM_INS_POP and "pc" in ins.op_str:
        return True
    return False


def _find_f3_probes(image: bytes, facts) -> list[tuple[int, int]]:
    """Return (entry, bank_base) pairs proving 0xf3 reads from 0 then bank_base."""
    known = identify_base_probe(facts)
    if known is not None:
        return [(known[0], known[2])]

    probes: dict[int, int] = {}
    call_targets = {target for _, target in facts.call_candidates(isa="thumb")}
    for reg in range(8):
        needle = bytes((0xF3, 0x20 + reg))
        pos = 0
        while True:
            off = image.find(needle, pos)
            if off < 0:
                break
            pos = off + 1
            if off & 1:
                continue
            candidates: list[int] = []
            for back in range(0, 0x24, 2):
                cand = off - back
                if cand < 0:
                    break
                if cand == 0 or cand in call_targets:
                    candidates.append(cand)
                    continue
                prev = facts.decode(CodeAddress(cand - 2, "thumb"))
                cur = facts.decode(CodeAddress(cand, "thumb"))
                prev_raw = image[cand - 2:cand]
                if (
                    (cur is not None and cur.mnemonic == "push")
                    or _is_thumb_ret(prev)
                    or prev_raw in (b"\xff\xff", b"\x00\x00")
                ):
                    candidates.append(cand)
            for entry in candidates:
                if entry in probes:
                    continue
                body = facts.function(CodeAddress(entry, "thumb"), budget=64, symbolic_registers={})
                if not body.complete or body.unresolved or body.truncated or body.calls:
                    continue
                if not any(pc.address == off for pc in body.instructions):
                    continue
                stores = [
                    acc for acc in body.symbolic_accesses
                    if acc.operation == "write" and acc.width == 2
                    and _const_int(acc.value) == 0xF3
                    and _const_int(acc.address) is not None
                ]
                if len(stores) != 2:
                    continue
                first_addr = _const_int(stores[0].address)
                second_addr = _const_int(stores[1].address)
                if (
                    first_addr == 0
                    and second_addr is not None
                    and second_addr >= _ADDRESS_FLOOR
                    and (second_addr & 0xFFF) == 0
                    and stores[0].instruction.address < stores[1].instruction.address
                    and body.linear_path(stores[0].instruction, stores[1].instruction) is not None
                ):
                    probes[entry] = second_addr
                    break
    return sorted(probes.items())


def _find_unlock_entries(image: bytes, facts) -> list[int]:
    """Locate Thumb leaf entries containing 0x60/0xac/0x7b unlock literals."""
    call_targets = {target for _, target in facts.call_candidates(isa="thumb")}
    entries: set[int] = set()
    limit = len(image)
    for reg in range(8):
        needle = bytes((0xAC, 0x20 + reg))
        pos = 0
        while True:
            off = image.find(needle, pos)
            if off < 0:
                break
            pos = off + 1
            if off & 1:
                continue
            win = image[max(0, off - 0x44):min(limit, off + 0x44)]
            has_60 = any(bytes((0x60, 0x20 + q)) in win for q in range(8))
            has_7b = any(bytes((0x7B, 0x20 + q)) in win for q in range(8))
            if not (has_60 and has_7b):
                continue
            matched_target = False
            for back in range(2, 0x4A, 2):
                cand = off - back
                if cand >= 0 and cand in call_targets:
                    entries.add(cand)
                    matched_target = True
            if matched_target:
                continue
            for back in range(2, 0x4A, 2):
                cand = off - back
                if cand < 0:
                    break
                cur = facts.decode(CodeAddress(cand, "thumb"))
                if cur is not None and cur.mnemonic == "push":
                    entries.add(cand)
                    break
                if (
                    cand == 0
                    or _is_thumb_ret(facts.decode(CodeAddress(cand - 2, "thumb")))
                    or image[cand - 2:cand] in (b"\xff\xff", b"\x00\x00")
                ):
                    entries.add(cand)
                    break
    return sorted(entries)


def _trace_thumb_leaf_writes(
    image: bytes, facts, entry: int, arg0: int, max_steps: int = 40
) -> list[tuple[int, int]] | None:
    """Execute a short acyclic Thumb leaf concretely from entry with r0=arg0."""
    regs: dict[int, int] = {a.ARM_REG_R0: arg0 & 0xFFFFFFFF}
    flag_n = flag_z = flag_c = flag_v = False
    writes: list[tuple[int, int]] = []
    pc = entry
    for _ in range(max_steps):
        ins = facts.decode(CodeAddress(pc, "thumb"))
        if ins is None:
            return None
        if _is_thumb_ret(ins):
            return writes
        ops = ins.operands
        next_pc = pc + ins.size
        if ins.id == a.ARM_INS_B:
            cond = ins.cc
            take = {
                a.ARM_CC_AL: True,
                a.ARM_CC_INVALID: True,
                a.ARM_CC_EQ: flag_z,
                a.ARM_CC_NE: not flag_z,
                a.ARM_CC_HS: flag_c,
                a.ARM_CC_LO: not flag_c,
                a.ARM_CC_MI: flag_n,
                a.ARM_CC_PL: not flag_n,
                a.ARM_CC_HI: flag_c and not flag_z,
                a.ARM_CC_LS: (not flag_c) or flag_z,
            }.get(cond)
            if take is None or len(ops) != 1 or ops[0].type != a.ARM_OP_IMM:
                return None
            pc = ops[0].imm if take else next_pc
            continue
        if ins.id == a.ARM_INS_STRH and len(ops) == 2 and ops[0].type == a.ARM_OP_REG and ops[1].type == a.ARM_OP_MEM:
            val = regs.get(ops[0].reg)
            base = regs.get(ops[1].mem.base)
            if val is None or base is None:
                return None
            addr = (base + ops[1].mem.disp) & 0xFFFFFFFF
            writes.append((addr, val & 0xFFFF))
        elif ins.id == a.ARM_INS_LDR and len(ops) == 2 and ops[0].type == a.ARM_OP_REG and ops[1].type == a.ARM_OP_MEM:
            if ops[1].mem.base != a.ARM_REG_PC:
                return None
            pool = ((pc + 4) & ~3) + ops[1].mem.disp
            if not 0 <= pool <= len(image) - 4:
                return None
            regs[ops[0].reg] = struct.unpack_from("<I", image, pool)[0]
        elif ins.id == a.ARM_INS_MOV and len(ops) == 2 and ops[0].type == a.ARM_OP_REG:
            src = ops[1].imm if ops[1].type == a.ARM_OP_IMM else regs.get(ops[1].reg)
            if src is None:
                return None
            regs[ops[0].reg] = src & 0xFFFFFFFF
            flag_n = bool(regs[ops[0].reg] & 0x80000000)
            flag_z = regs[ops[0].reg] == 0
        elif ins.id == a.ARM_INS_CMP and len(ops) == 2 and ops[0].type == a.ARM_OP_REG:
            lhs = regs.get(ops[0].reg)
            rhs = ops[1].imm if ops[1].type == a.ARM_OP_IMM else regs.get(ops[1].reg)
            if lhs is None or rhs is None:
                return None
            res = (lhs - rhs) & 0xFFFFFFFF
            flag_n = bool(res & 0x80000000)
            flag_z = res == 0
            flag_c = lhs >= rhs
            flag_v = bool(((lhs ^ rhs) & (lhs ^ res)) & 0x80000000)
        elif ins.id in (a.ARM_INS_LSL, a.ARM_INS_LSR, a.ARM_INS_ADD, a.ARM_INS_SUB, a.ARM_INS_AND, a.ARM_INS_BIC, a.ARM_INS_EOR, a.ARM_INS_ORR):
            dst = ops[0].reg
            if len(ops) == 3:
                lhs = regs.get(ops[1].reg)
                rhs = ops[2].imm if ops[2].type == a.ARM_OP_IMM else regs.get(ops[2].reg)
            elif len(ops) == 2:
                lhs = regs.get(ops[0].reg)
                rhs = ops[1].imm if ops[1].type == a.ARM_OP_IMM else regs.get(ops[1].reg)
            else:
                return None
            if lhs is None or rhs is None:
                return None
            if ins.id == a.ARM_INS_LSL:
                val = (lhs << (rhs & 0xFF)) & 0xFFFFFFFF
            elif ins.id == a.ARM_INS_LSR:
                val = (lhs & 0xFFFFFFFF) >> (rhs & 0xFF)
            elif ins.id == a.ARM_INS_ADD:
                val = (lhs + rhs) & 0xFFFFFFFF
            elif ins.id == a.ARM_INS_SUB:
                val = (lhs - rhs) & 0xFFFFFFFF
            elif ins.id == a.ARM_INS_AND:
                val = lhs & rhs
            elif ins.id == a.ARM_INS_BIC:
                val = lhs & (~rhs & 0xFFFFFFFF)
            elif ins.id == a.ARM_INS_EOR:
                val = lhs ^ rhs
            else:
                val = lhs | rhs
            regs[dst] = val
            flag_n = bool(val & 0x80000000)
            flag_z = val == 0
        elif ins.id == a.ARM_INS_MVN and len(ops) == 2 and ops[0].type == a.ARM_OP_REG and ops[1].type == a.ARM_OP_REG:
            src = regs.get(ops[1].reg)
            if src is None:
                return None
            val = (~src) & 0xFFFFFFFF
            regs[ops[0].reg] = val
            flag_n = bool(val & 0x80000000)
            flag_z = val == 0
        else:
            return None
        pc = next_pc
    return None


def _verify_unlock_geometry(
    image: bytes, facts, entry: int, bank_base: int
) -> tuple[int, int, int] | None:
    """Verify 0x60/index/0xac/~index/0x7b and return (shift, sector_size, bank_size)."""
    body = facts.function(
        CodeAddress(entry, "thumb"),
        budget=64,
        symbolic_registers={a.ARM_REG_R0: SymbolicValue.arg(0)},
    )
    if not body.complete or body.unresolved or body.truncated or body.calls:
        return None
    sym_writes = [
        acc for acc in body.symbolic_accesses
        if acc.operation == "write" and acc.width == 2
        and isinstance(acc.address, SymbolicValue)
        and acc.address.kind == "arg" and acc.address.value == 0
    ]
    if (
        len(sym_writes) != 5
        or _const_int(sym_writes[0].value) != 0x60
        or _const_int(sym_writes[2].value) != 0xAC
        or _const_int(sym_writes[4].value) != 0x7B
    ):
        return None

    shifts = set()
    for pc in body.instructions:
        ins = facts.decode(pc)
        if (
            ins is not None
            and ins.id == a.ARM_INS_LSR
            and len(ins.operands) == 3
            and ins.operands[2].type == a.ARM_OP_IMM
            and _MIN_SHIFT <= ins.operands[2].imm <= _MAX_SHIFT
        ):
            val = facts.register_value(body, pc, ins.operands[1].reg)
            if isinstance(val, SymbolicValue) and val.kind == "arg" and val.value == 0:
                shifts.add(ins.operands[2].imm)

    for shift in sorted(shifts):
        sector_size = 1 << shift
        if bank_base & (sector_size - 1):
            continue
        addr0 = bank_base
        addr1 = bank_base + sector_size
        w0 = _trace_thumb_leaf_writes(image, facts, entry, addr0)
        w1 = _trace_thumb_leaf_writes(image, facts, entry, addr1)
        if w0 is None or w1 is None or len(w0) != 5 or len(w1) != 5:
            continue
        if any(a0 != addr0 for a0, _ in w0) or any(a1 != addr1 for a1, _ in w1):
            continue
        v0 = [val for _, val in w0]
        v1 = [val for _, val in w1]
        if v0[0] != 0x60 or v1[0] != 0x60 or v0[2] != 0xAC or v1[2] != 0xAC:
            continue
        if v0[4] != 0x7B or v1[4] != 0x7B:
            continue
        mask0 = v0[1] ^ v0[3]
        mask1 = v1[1] ^ v1[3]
        if (
            mask0 == 0
            or mask0 != mask1
            or (mask0 & (mask0 + 1)) != 0
            or (v0[1] & v0[3]) != 0
            or (v1[1] & v1[3]) != 0
            or v0[1] == v1[1]
            or v0[1] != ((addr0 >> shift) & mask0)
            or v1[1] != ((addr1 >> shift) & mask0)
        ):
            continue
        bank_size = (mask0 + 1) << shift
        if bank_base + bank_size <= 0x100000000:
            return shift, sector_size, bank_size
    return None


def _caller_entry_for_site(facts, site: int, known_entries: set[int]) -> int | None:
    for delta in range(0, 0x100, 2):
        cand = site - delta
        if cand < 0:
            break
        ins = facts.decode(CodeAddress(cand, "thumb"))
        is_push = ins is not None and ins.mnemonic == "push" and "lr" in ins.op_str
        is_known = cand in known_entries
        if not (is_push or is_known or cand == 0):
            continue
        body = facts.function(CodeAddress(cand, "thumb"), budget=512, symbolic_registers={})
        if any(pc.address == site for pc in body.instructions):
            return cand
    return None


def _unlock_caller_commands(facts, entry: int, call_candidates) -> set[int]:
    """Collect halfword constants written by Thumb callers of the unlock helper."""
    sites = [site for site, target in call_candidates if target == entry]
    if not sites:
        return set()
    known_entries = {target for _, target in call_candidates}
    caller_entries: set[int] = set()
    for site in sites:
        caller = _caller_entry_for_site(facts, site, known_entries)
        if caller is not None:
            caller_entries.add(caller)
    commands: set[int] = set()
    for caller in caller_entries:
        body = facts.function(CodeAddress(caller, "thumb"), budget=512, symbolic_registers={})
        for acc in body.symbolic_accesses:
            if acc.operation == "write" and acc.width == 2:
                val = _const_int(acc.value)
                if val is not None:
                    commands.add(val)
    return commands


def _infer_packed_identity(
    image: bytes, bank_base: int, bank_size: int, sector_size: int
) -> int:
    """Extract a uniform packed manufacturer/device ID from linked sector tables if present."""
    if bank_size % sector_size != 0:
        return 0
    count = bank_size // sector_size
    probe_pat = struct.pack("<4I", sector_size, sector_size, sector_size, sector_size)
    identities: set[int] = set()
    pos = 0
    while True:
        off = image.find(probe_pat, pos)
        if off < 0:
            break
        pos = off + 4
        obj = off - 8
        if obj < 0 or obj % 4 != 0 or obj + _DESCRIPTOR_SIZE > len(image):
            continue
        _, desc_count = struct.unpack_from("<II", image, obj)
        if not 1 <= desc_count <= 64 or desc_count > count or 8 + desc_count * 4 > _DESCRIPTOR_ID_OFFSET:
            continue
        if any(
            struct.unpack_from("<I", image, obj + 8 + 4 * i)[0] != sector_size
            for i in range(desc_count)
        ):
            continue
        packed_id = struct.unpack_from("<I", image, obj + _DESCRIPTOR_ID_OFFSET)[0]
        begin = struct.unpack_from("<I", image, obj + _DESCRIPTOR_BEGIN_OFFSET)[0] * 2
        bound = struct.unpack_from("<I", image, obj + _DESCRIPTOR_BOUND_OFFSET)[0] * 2
        if bank_base <= begin < bank_base + bank_size and bound >= desc_count * sector_size and packed_id:
            identities.add(packed_id)
    return next(iter(identities)) if len(identities) == 1 else 0


def _analyze_image(image: bytes, facts) -> dict | None:
    probes = _find_f3_probes(image, facts)
    if not probes:
        return None
    distinct_bases = {base for _, base in probes}
    if len(distinct_bases) != 1:
        return None
    bank_base = next(iter(distinct_bases))

    unlock_entries = _find_unlock_entries(image, facts)
    if not unlock_entries:
        return None
    call_candidates = tuple(facts.call_candidates(isa="thumb"))

    verified = []
    for entry in unlock_entries:
        geom = _verify_unlock_geometry(image, facts, entry, bank_base)
        if geom is None:
            continue
        cmds = _unlock_caller_commands(facts, entry, call_candidates)
        if not ({0x20, 0xD0, 0x70, 0xFF} <= cmds and ({0x40, 0x41} & cmds)):
            continue
        verified.append((entry, geom, cmds))

    if not verified:
        return None
    geometries = {geom for _, geom, _ in verified}
    if len(geometries) != 1:
        return None
    shift, sector_size, bank_size = next(iter(geometries))
    packed_id = _infer_packed_identity(image, bank_base, bank_size, sector_size)
    return {
        "bank_base": bank_base,
        "bank_size": bank_size,
        "sector_size": sector_size,
        "sector_shift": shift,
        "packed_id": packed_id,
        "unlock_entry": verified[0][0],
        "probe_entry": probes[0][0],
    }


def _config_conflicts(config: object, bank_base: int, bank_size: int) -> bool:
    for name in (
        "ram_bootstrap_profile",
        "native_nand_profile",
        "boot_nand_profile",
        "eeprom_profile",
        "protected_nor_source_profile",
        "guarded_nand",
        "nand_image",
        "nand_read_address",
        "nand_write_address",
        "nand_bad_block_address",
        "secondary_flash_image",
        "secondary_flash_image_offset",
        "secondary_flash_address",
        "secondary_flash_read_address",
        "secondary_flash_write_address",
        "upper_flash_image",
        "upper_flash_address",
        "primary_flash_probe_address",
    ):
        value = getattr(config, name, None)
        if value not in (None, False, 0, "", [], ()):
            return True
    if bool(getattr(config, "nand_enabled", False)):
        return True
    flash_size = getattr(config, "flash_size", None)
    if isinstance(flash_size, int) and flash_size > 0 and bank_base < flash_size:
        return True
    for base_attr, size_attr in (
        ("load_address", "flash_size"),
        ("ram_base", "ram_size"),
        ("external_ram_base", "external_ram_size"),
    ):
        base = getattr(config, base_attr, None)
        size = getattr(config, size_attr, None)
        if isinstance(base, int) and isinstance(size, int) and size > 0:
            if _ranges_overlap(bank_base, bank_size, base, size):
                return True
    return False


def find_dinor_part_profile(
    image: bytes, config: object | None = None, *, facts=None
) -> dict | None:
    """Return a code-evidenced generic DINOR flash bank board description, or None."""
    normalized = _normalize_mirrored_image(image)
    target_facts = (
        facts_for(normalized)
        if (facts is None or len(normalized) != len(image))
        else facts
    )
    profile = target_facts.memo(
        "storage-dinor-part-profile", (), lambda: _analyze_image(normalized, target_facts)
    )
    if profile is None:
        return None
    if config is not None and _config_conflicts(
        config, profile["bank_base"], profile["bank_size"]
    ):
        return None
    return profile
