"""MA3 register verification linked to leaf byte-port accessors."""
from __future__ import annotations

import re
import struct
from capstone import arm as a

from msm5xxx_emulator.detection.facts import CodeAddress, SymbolicValue, facts_for


SOURCE_CLASS = "linked-byte-port-readback-v1"
# adds r0, r4, r7; narrow r0 to 16 bits; movs r1, #2; bl reader; narrow r0 to 8 bits
_NARROW_READ = rb"\xe0\x19\x00\x04\x00\x0c\x02\x21.[\xf0-\xf7].[\xf8-\xff]\x00\x06\x00\x0e"
_NARROW_VERIFIER = re.compile(
    rb"\x90\x24\x00\x27\xfd\x43" + _NARROW_READ + rb"\x60\x28.\xd1\x01\x37\x10\x2f.\xd3"
    rb"\xa0\x24\x00\x27" + _NARROW_READ + rb"\x3c\x28.\xd1\x01\x37\x10\x2f.\xd3"
    rb"\xff\x24\x4b\x34\x00\x27" + _NARROW_READ + rb"\x40\x28.\xd0.{8}\x01\x37\x08\x2f.\xd3", re.S)


def _narrow_verifiers(image):
    """Find the three-range verifier of compilers that narrow the register number before each read."""
    from . import _thumb_short_branch_target
    from ..tone import find_tone_generator
    facts = facts_for(image)
    for match in _NARROW_VERIFIER.finditer(image):
        start = match.start()
        branches = {0x18: 0x58, 0x1e: 0x06, 0x36: 0x58, 0x3c: 0x24, 0x56: 0x60, 0x64: 0x44}
        readers = {facts.thumb_call_target(start + offset) for offset in (0x0e, 0x2c, 0x4c)}
        if (not start & 1 and len(readers) == 1 and None not in readers
                and all(_thumb_short_branch_target(image, start + at) == start + target
                        for at, target in branches.items())):
            # shortcut: a phone whose tones already sound keeps them, admit both once the engine mixes the two sources.
            if find_tone_generator(image)["static_status"] == "accepted":
                return
            yield start, readers.pop(), len(match[0])


def _leaf(image, entry, delay=None):
    """Describe one byte-port accessor; `delay` is a wait helper it may call after the access."""
    if entry is None or entry & 1 or not 0 <= entry <= len(image) - 2:
        return None
    facts = facts_for(image)
    argument = SymbolicValue.arg(0)
    region = facts.function(CodeAddress(entry), budget=64, stop_at_initial_return=True,
        symbolic_registers={a.ARM_REG_R0: argument})
    if not region.complete or region.back_edges or not region.instructions:
        return None
    calls = {source.address: target for source, target in region.calls}
    call_dependencies = set()
    for pc in region.instructions:
        ins = facts.decode(pc)
        if (ins is None or ins.writeback
                or ins.cc not in (a.ARM_CC_AL, a.ARM_CC_INVALID)):
            return None
        if ins.id in (a.ARM_INS_BL, a.ARM_INS_BLX):
            target = calls.get(pc.address)
            callee = facts.decode(target) if target is not None else None
            if target is not None and target.isa == 'thumb' and target.address == delay and ins.size == 4:
                call_dependencies.add((delay, 2))
                continue
            if (ins.size != 4 or callee is None or target.isa != 'thumb'
                    or callee.size != 2 or callee.id != a.ARM_INS_BX
                    or len(callee.operands) != 1
                    or callee.operands[0].type != a.ARM_OP_REG
                    or callee.operands[0].reg != a.ARM_REG_LR):
                return None
            call_dependencies.add((target.address, 2))
        elif ins.size != 2:
            return None
    ports = [access for access in region.accesses if 0x02000000 <= access.address < 0x03000000]
    if len(ports) != 1 or ports[0].width != 1:
        return None
    port = ports[0]
    symbolic = [access for access in region.symbolic_accesses if access.instruction == port.instruction]
    if len(symbolic) != 1:
        return None
    if port.operation == "write":
        if symbolic[0].value != argument:
            return None
    else:
        value = facts.register_value(region, region.instructions[-1], a.ARM_REG_R0)
        if (value is None or value.kind != "load" or value.site != port.instruction
                or value.width != 1 or value.signed):
            return None
    dependencies = {(pc.address, facts.decode(pc).size) for pc in region.instructions}
    dependencies.update(call_dependencies)
    dependencies.update((literal.pool, 4) for literal in region.literals)
    pools = {literal.pool for literal in region.literals}
    ram = set()
    for access in region.accesses:
        if access is port or access.address in pools:
            continue
        if not 0x01000000 <= access.address <= 0x02000000 - access.width or access.width != 1:
            return None
        ram.add((access.address, access.width))
    return {"entry": entry, "address": port.address, "kind": port.operation,
        "site": port.instruction.address, "nor": dependencies, "ram": ram}


def _shared_delay(image, entries):
    """Return the one helper that all accessors call when it touches no byte port itself."""
    facts = facts_for(image)
    helpers = set()
    for entry in entries:
        if entry is None or not 0 <= entry <= len(image) - 2:
            return None
        region = facts.function(CodeAddress(entry), budget=64, stop_at_initial_return=True)
        helpers.add(tuple(target.address for _, target in region.calls))
    if len(helpers) != 1 or len(calls := helpers.pop()) != 1:
        return None
    region = facts.function(CodeAddress(calls[0]), budget=64)
    touched = any(0x02000000 <= access.address < 0x03000000 for access in region.accesses)
    return None if not region.complete or touched else calls[0]


def _inline_reader(image, reader):
    """Return the port accesses of a register reader that drives the chip without accessors."""
    facts = facts_for(image)
    if not 0 <= reader <= len(image) - 2:
        return None
    region = facts.function(CodeAddress(reader), budget=256)
    pollers = sorted({target.address for _, target in region.calls})
    bodies = [region, *(facts.function(CodeAddress(entry), budget=64) for entry in pollers)]
    if len(pollers) != 2 or not all(body.complete for body in bodies):
        return None
    ports = [[(access.address, access.operation, access.width, access.instruction.address) for access in body.accesses
              if 0x02000000 <= access.address < 0x03000000] for body in bodies]
    base = min((port[0] for body in ports for port in body), default=0)
    stride = max((port[0] for port in ports[0]), default=0) - base
    # The reader selects the register, writes its number and reads one byte back; the pollers only read the status.
    if (stride not in (2, 4, 0x80) or not 0x02001000 <= base <= 0x02ffff00
            or any(port[2] != 1 for body in ports for port in body)
            or {port[:2] for port in ports[0]} != {(base, 'write'), (base + stride, 'write'), (base + stride, 'read')}
            or sum(port[1] == 'read' for port in ports[0]) != 1
            or any({port[:2] for port in body} != {(base, 'read')} for body in ports[1:])):
        return None
    sites = {}
    for address, operation, _, site in (port for body in ports for port in body):
        sites.setdefault(f'{operation}_{address - base}', []).append(site)
    nor = {(pc.address, facts.decode(pc).size) for body in bodies for pc in body.instructions}
    nor.update((literal.pool, 4) for body in bodies for literal in body.literals)
    return {'base': base, 'data_offset': stride, 'status_pollers': pollers, 'sites': sites, 'nor_dependencies': nor}


def find_linked_ma3_readback(image):
    from .ma3 import _thumb_readback_verifiers
    from .ma5 import _thumb_bl_targets
    facts = facts_for(image)
    found = []
    verifiers = [(verifier, reader, 90) for verifier, reader in _thumb_readback_verifiers(image)]
    for verifier, reader, verifier_size in (*verifiers, *_narrow_verifiers(image)):
        if not 0 <= reader <= len(image) - 0xdc:
            continue
        word = lambda off: struct.unpack_from("<H", image, reader + off)[0]
        if tuple(word(off) for off in (0, 2, 4, 6, 0xc, 0x14, 0x16, 0x18)) != (
                0xb5f8, 0x1c07, 0x1c0d, 0x2003, 0x2f80, 0x2301, 0x039b, 0x429f):
            inline = _inline_reader(image, reader)
            if inline is not None:
                found.append({"family": "ma3", "grammar": "ma3-readback-v1",
                    "static_status": "accepted", "reject_reason": None,
                    "source_class": SOURCE_CLASS, "verifier_entry": verifier, "register_reader": reader,
                    "block_write_offsets": [], "ram_dependencies": [], **inline,
                    "nor_dependencies": sorted(inline["nor_dependencies"] | {(verifier, verifier_size)}),
                    "register_readback": [[0x90, 0xa0, 0x60], [0xa0, 0xb0, 0x3c], [0x14a, 0x152, 0x40]]})
            continue
        entries = {"write_0": facts.thumb_call_target(reader + 8),
                   "write_2": facts.thumb_call_target(reader + 0x84),
                   "read_2": facts.thumb_call_target(reader + 0xc4)}
        # A build that reports a failed wait has one more call, 0x14 bytes, before the read.
        reports = word(0xb8) & 0xf800 == 0xf000 and entries["read_2"] is None
        size = 0xdc if reports else 0xc8
        if reports:
            entries["read_2"] = facts.thumb_call_target(reader + 0xd8)
        delay = _shared_delay(image, entries.values())
        leaves = {name: _leaf(image, entry, delay) for name, entry in entries.items()}
        if any(leaf is None for leaf in leaves.values()):
            continue
        base = leaves["write_0"]["address"]
        stride = leaves["write_2"]["address"] - base
        if (not 0x02001000 <= base <= 0x02ffff00
                or leaves["write_0"]["kind"] != "write"
                or leaves["write_2"]["kind"] != "write"
                or leaves["read_2"]["kind"] != "read"
                or stride not in (2, 4, 0x80)
                or leaves["read_2"]["address"] != base + stride):
            continue
        calls = set(_thumb_bl_targets(image, reader, size))
        if not set(entries.values()) <= calls:
            continue
        pollers = calls - set(entries.values())
        if reports:
            pollers.discard(facts.thumb_call_target(reader + 0xb8))
        if len(pollers) != 2 or any(target is None or not 0 <= target <= len(image) - 0x90 for target in pollers):
            continue
        statuses = []
        for poller in sorted(pollers):
            candidates = [_leaf(image, target, delay) for target in set(_thumb_bl_targets(image, poller, 0x50))]
            candidates = [leaf for leaf in candidates if leaf is not None and leaf["kind"] == "read" and leaf["address"] == base]
            if len(candidates) != 1:
                break
            statuses.append(candidates[0])
        if len(statuses) != 2 or statuses[0]["entry"] != statuses[1]["entry"]:
            continue
        leaves["read_0"] = statuses[0]
        if len({leaf["entry"] for leaf in leaves.values()}) != 4:
            continue
        nor = {(verifier, verifier_size), (reader, size), *((poller, 0x90) for poller in pollers)}
        ram = set()
        for leaf in leaves.values():
            nor.update(leaf["nor"]); ram.update(leaf["ram"])
        found.append({"family": "ma3", "grammar": "ma3-readback-v1",
            "static_status": "accepted", "reject_reason": None,
            "source_class": SOURCE_CLASS, "base": base, "data_offset": stride,
            "verifier_entry": verifier, "register_reader": reader,
            "status_pollers": sorted(pollers),
            "sites": {name.replace('_2', f'_{stride}'): [leaf["site"]] for name, leaf in leaves.items()},
            "block_write_offsets": [], "nor_dependencies": sorted(nor), "ram_dependencies": sorted(ram),
            "register_readback": [[0x90, 0xa0, 0x60], [0xa0, 0xb0, 0x3c], [0x14a, 0x152, 0x40]]})
    return found[0] if len(found) == 1 else None
