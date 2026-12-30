from __future__ import annotations

def _thumb_readback_verifiers(image: bytes) -> list[tuple[int, int]]:
    """Find a three-range register verifier and its common read helper.

    This recognizes the compiler's loop structure by decoded Thumb fields and
    checks all three calls target one helper. It does not match firmware data.
    """
    from . import _thumb_condition, _thumb_short_branch_target, facts_for, struct
    found = []
    mov4_90 = 0x2000 | 4 << 8 | 0x90
    mov7_0 = 0x2000 | 7 << 8
    mov1_2 = 0x2000 | 1 << 8 | 2
    add_r0_r4_r7 = 0x1800 | 7 << 6 | 4 << 3
    lsl_r0_24 = 0x0600 | 24 << 6
    lsr_r0_24 = 0x0800 | 24 << 6
    def halfword(offset: int) -> int:
        return struct.unpack_from("<H", image, offset)[0]
    def eq(offset: int, value: int) -> bool:
        return offset + 2 <= len(image) and halfword(offset) == value
    anchor = struct.pack("<HH", mov4_90, mov7_0)
    start = image.find(anchor)
    while start >= 0:
        if start & 1:
            start = image.find(anchor, start + 1)
            continue
        if not (eq(start, mov4_90) and eq(start + 2, mov7_0) and eq(start + 4, 0x43FD) and eq(start + 6, add_r0_r4_r7) and eq(start + 8, mov1_2) and eq(start +
            14, lsl_r0_24) and eq(start + 16, lsr_r0_24) and eq(start + 18, 0x2800 | 0x60) and eq(start + 22, 0x3000 | 7 << 8 | 1) and eq(start + 24, 0x2800 | 7
            << 8 | 0x10) and _thumb_condition(image, start + 20) == 1 and _thumb_short_branch_target(image, start + 20) == start + 76 and _thumb_condition(image,
            start + 26) == 3 and _thumb_short_branch_target(image, start + 26) == start + 6 and eq(start + 28, 0x2000 | 4 << 8 | 0xA0) and eq(start + 30, mov7_0)
            and eq(start + 32, add_r0_r4_r7) and eq(start + 34, mov1_2) and eq(start + 40, lsl_r0_24) and eq(start + 42, lsr_r0_24) and eq(start + 44, 0x2800 |
            0x3C) and eq(start + 48, 0x3000 | 7 << 8 | 1) and eq(start + 50, 0x2800 | 7 << 8 | 0x10) and _thumb_condition(image, start + 46) == 1 and
            _thumb_short_branch_target(image, start + 46) == start + 76 and _thumb_condition(image, start + 52) == 3 and _thumb_short_branch_target(image, start
            + 52) == start + 32 and eq(start + 54, 0x2000 | 4 << 8 | 0xFF) and eq(start + 56, 0x3000 | 4 << 8 | 0x4B) and eq(start + 58, mov7_0) and eq(start +
            60, add_r0_r4_r7) and eq(start + 62, mov1_2) and eq(start + 68, lsl_r0_24) and eq(start + 70, lsr_r0_24) and eq(start + 72, 0x2800 | 0x40) and
            _thumb_condition(image, start + 74) == 0 and _thumb_short_branch_target(image, start + 74) == start + 84 and eq(start + 84, 0x3000 | 7 << 8 | 1) and
            eq(start + 86, 0x2800 | 7 << 8 | 8) and _thumb_condition(image, start + 88) == 3 and _thumb_short_branch_target(image, start + 88) == start + 60):
            start = image.find(anchor, start + 1)
            continue
        calls = [facts_for(image).thumb_call_target(start + offset) for offset in (10, 36, 64)]
        if calls[0] is not None and calls[0] == calls[1] == calls[2]:
            found.append((start, calls[0]))
        start = image.find(anchor, start + 1)
    return found

def _thumb_ma3_014_wrappers(image: bytes) -> tuple[dict[str, int], int] | None:
    """Find the four indexed byte wrappers built from 5 << 22."""
    from . import _thumb_writes_register, facts_for, struct
    wrappers: dict[str, int] = {}
    helper_targets: set[int] = set()
    setup_offsets: list[tuple[int, int]] = []
    for register in range(8):
        anchor = struct.pack("<HH", 0x2005 | register << 8, (22 << 6) | register << 3 | register,)
        offset = image.find(anchor)
        while offset >= 0:
            if not offset & 1:
                setup_offsets.append((offset, register))
            offset = image.find(anchor, offset + 1)
    setup_offsets.sort()
    for offset, register in setup_offsets:
        # These wrappers preserve LR before their direct byte access.
        if offset + 8 > len(image):
            continue
        push = struct.unpack_from("<H", image, offset + 4)[0]
        access = struct.unpack_from("<H", image, offset + 6)[0]
        if push & 0xFE00 != 0xB400 or not push & 0x100:
            continue
        if (access & 0xF800 not in (0x7000, 0x7800) or (access >> 3 & 7) != register):
            continue
        port = access >> 6 & 0x1F
        if port not in (0, 2):
            continue
        kind = "write" if access & 0xF800 == 0x7000 else "read"
        # Require a nearby call to the common bus transaction helper.
        calls = [facts_for(image).thumb_call_target(call) for call in range(offset + 8, min(len(image) - 3, offset + 0x18), 2)]
        calls = [target for target in calls if target is not None]
        if len(calls) != 1:
            continue
        key = f"{kind}_{port}"
        if key in wrappers:
            return None
        wrappers[key] = offset + 6
        helper_targets.add(calls[0])
    required = {"write_0", "read_0", "write_2", "read_2"}
    if set(wrappers) != required or len(helper_targets) != 1:
        return None
    owned_accesses: set[tuple[str, int, int]] = set()
    for offset, register in setup_offsets:
        for access_offset in range(offset + 4, min(len(image) - 1, offset + 0x30), 2):
            instruction = struct.unpack_from("<H", image, access_offset)[0]
            opcode = instruction & 0xF800
            if (opcode in (0x7000, 0x7800) and instruction >> 3 & 7 == register):
                owned_accesses.add(("write" if opcode == 0x7000 else "read", instruction >> 6 & 0x1F, access_offset,))
            if (facts_for(image).thumb_call_target(access_offset) is not None or _thumb_writes_register(instruction, register)):
                break
    expected_accesses = { (name.split("_")[0], int(name.split("_")[1]), site) for name, site in wrappers.items() }
    if owned_accesses != expected_accesses:
        return None
    return wrappers, next(iter(helper_targets))

def _thumb_ma3_014_fifo_writer(image: bytes, wrappers: dict[str, int], poller: int,) -> list[int] | None:
    """Find a linked FIFO writer with an explicit 64-byte transfer loop."""
    from . import _THUMB_BL, _thumb_short_branch_target, bisect_right, facts_for, re, struct
    starts = [match.start() for match in re.finditer(rb".\xb5", image) if not match.start() & 1]
    data_writer = wrappers["write_2"] - 6
    index_writer = wrappers["write_0"] - 6
    calls_to_data = []
    calls_to_index = []
    calls_to_poller = []
    for match in _THUMB_BL.finditer(image):
        call = match.start()
        if call & 1:
            continue
        target = facts_for(image).thumb_call_target(call)
        if target == data_writer:
            calls_to_data.append(call)
        elif target == index_writer:
            calls_to_index.append(call)
        elif target == poller:
            calls_to_poller.append(call)
    matches = []
    for call in calls_to_data:
        loop_start = None
        for position in range(max(0, call - 0x40), call, 2):
            mov = struct.unpack_from("<H", image, position)[0]
            if mov & 0xF800 == 0x2000 and mov & 0xFF == 0x40:
                loop_start = position
        if loop_start is None:
            continue
        if not any(call < branch < min(len(image) - 1, call + 0x10) and (target := _thumb_short_branch_target(image, branch)) is not None and loop_start <
            target <= call for branch in range(call + 4, min(len(image) - 1, call + 0x10), 2)):
            continue
        start_index = bisect_right(starts, loop_start) - 1
        if start_index < 0 or loop_start - starts[start_index] > 0x800:
            continue
        start = starts[start_index]
        end = starts[start_index + 1] if start_index + 1 < len(starts) else len(image)
        has_return = any((word := struct.unpack_from("<H", image, position)[0]) == 0x4770 or word & 0xFF00 == 0xBD00 or (word & 0xFF87 == 0x4700 and position >=
            start + 2 and (previous := struct.unpack_from("<H", image, position - 2)[0]) & 0xFE00 == 0xBC00 and previous & (1 << (word >> 3 & 7))) for position
            in range(start, max(start, end - 1), 2))
        if not has_return:
            continue
        relevant_calls = [c for c in calls_to_data + calls_to_index + calls_to_poller if start <= c < end]
        if (not any(c in calls_to_index and c >= start + 2 and struct.unpack_from("<H", image, c - 2)[0] & 0xF800 == 0x2000 and struct.unpack_from("<H", image,
            c - 2)[0] & 0xFF == 2 for c in relevant_calls) or not any(c in calls_to_poller for c in relevant_calls) or sum(c in calls_to_data for c in
            relevant_calls) < 2):
            continue
        matches.append(start)
    unique_matches = sorted(set(matches))
    return unique_matches or None

def find_ma3_indexed_candidate(image: bytes) -> dict[str, object]:
    """Require indexed readback, packet, FIFO, poller and MMIO linkage."""
    from . import _thumb_bl_targets, _thumb_ma3_014_fifo_writer, _thumb_ma3_014_wrappers, _thumb_readback_verifiers
    rejected = {"family": "ma3", "grammar": "ma3-indexed-v1", "static_status": "rejected", "reject_reason": "verifier-none"}
    wrapper_result = _thumb_ma3_014_wrappers(image)
    if wrapper_result is None:
        rejected["reject_reason"] = "indexed-wrappers-unmatched"
        return rejected
    wrappers, wrapper_helper = wrapper_result
    verifiers = _thumb_readback_verifiers(image)
    linked: list[tuple[int, int, int, int]] = []
    for verifier, reader in verifiers:
        reader_calls = set(_thumb_bl_targets(image, reader, 0xC8))
        if not {wrappers["write_0"] - 6, wrappers["write_2"] - 6, wrappers["read_2"] - 6} <= reader_calls:
            continue
        pollers = [target for target in reader_calls if wrappers["read_0"] - 6 in _thumb_bl_targets(image, target, 0x1C)]
        for poller in pollers:
            fifo_writer = _thumb_ma3_014_fifo_writer(image, wrappers, poller)
            if fifo_writer is not None:
                linked.extend((verifier, reader, poller, writer) for writer in fifo_writer)
    if not linked:
        rejected["reject_reason"] = ("verifier-reader-fifo-linkage-mismatch")
        return rejected
    if len({entry[:3] for entry in linked}) != 1:
        rejected["reject_reason"] = "verifier-ambiguous"
        return rejected
    verifier, reader, poller = linked[0][:3]
    fifo_writers = sorted({entry[3] for entry in linked})
    return { "family": "ma3", "grammar": "ma3-indexed-v1", "static_status": "accepted", "reject_reason": None, "base": 0x01400000, "data_offset": 2,
        "verifier_entry": verifier, "register_reader": reader, "fifo_writers": fifo_writers, "status_poller": poller, "wrapper_helper": wrapper_helper, "sites":
        {name:[site] for name, site in wrappers.items()}, "block_write_offsets":[], "register_readback":[[0x90, 0xA0, 0x60],[0xA0, 0xB0, 0x3C],[0x14A, 0x152,
        0x40]], }

def _find_ma3_readback_candidate(image: bytes) -> dict[str, object]:
    """Require a linked reset verifier, transaction reader, and MMIO wrappers."""
    from . import _synthesized_base_accesses, _thumb_bl_targets, _thumb_readback_verifiers, defaultdict, find_ma3_indexed_candidate, find_ma3_fifo_candidate
    indexed = find_ma3_indexed_candidate(image)
    if indexed["static_status"] == "accepted":
        return indexed
    fifo = find_ma3_fifo_candidate(image)
    if fifo["static_status"] == "accepted":
        return fifo
    rejected = {"family": "ma3", "grammar": "ma3-readback-v1", "static_status": "rejected", "reject_reason": "verifier-none"}
    # The one independently confirmed window. Other bus encodings need their
    # own verifier/helper linkage before this profile can admit them.
    base, stride = 0x02840000, 2
    accesses = [a for a in _synthesized_base_accesses(image) if a["base"] == base]
    by_port: defaultdict[int, dict[str, list[int]]] = defaultdict(lambda: {"read":[], "write":[]})
    for access in accesses:
        by_port[int(access["port_offset"])][str(access["kind"])].append(int(access["offset"]))
    if (set(by_port) != {0, stride} or any(len(by_port[p][kind]) != 1 for p in (0, stride) for kind in ("read", "write"))):
        rejected["reject_reason"] = "wrapper-sites-unmatched"
        return rejected
    sites = {f"{kind}_{port}": by_port[port][kind][0]
             for port in (0, stride) for kind in ("read", "write")}
    def owner(name, targets):  # a port function may lock interrupts before its access
        return max((target for target in targets if sites[name] - 12 <= target < sites[name]), default=None)
    verifiers = _thumb_readback_verifiers(image)
    linked = []
    for verifier, reader in verifiers:
        reader_calls = set(_thumb_bl_targets(image, reader, 0xC8))
        required = {owner(name, reader_calls) for name in ("write_0", "write_2", "read_2")}
        if None in required or len(required) != 3:
            continue
        if any(owner("read_0", _thumb_bl_targets(image, poller, 0x50)) is not None for poller in reader_calls - required):
            linked.append((verifier, reader))
    if len(linked) != 1:
        rejected["reject_reason"] = ("verifier-ambiguous" if linked else "verifier-reader-linkage-mismatch")
        return rejected
    verifier, reader = linked[0]
    return { "family": "ma3", "grammar": "ma3-readback-v1", "static_status": "accepted", "reject_reason": None, "base": base, "data_offset": stride,
        "verifier_entry": verifier, "register_reader": reader, "sites": {name: [site] for name, site in sites.items()}, "block_write_offsets":[],
        "register_readback":[[0x90, 0xA0, 0x60],[0xA0, 0xB0, 0x3C],[0x14A, 0x152, 0x40]], }

def find_ma3_readback_candidate(image: bytes) -> dict[str, object]:
    from .linked_readback import find_linked_ma3_readback
    original = _find_ma3_readback_candidate(image)
    if original["static_status"] == "accepted":
        return original
    return find_linked_ma3_readback(image) or original
