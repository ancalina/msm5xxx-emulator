"""Source-derived five-column halfword keypad scanners."""
from __future__ import annotations
from msm5xxx_emulator.core.board_inputs import BoardStatusInput, board_properties

import struct

from capstone import arm as a

from msm5xxx_emulator.detection.arm import _thumb_function_start
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for
from .descriptor import _descriptor_mmio_provenance
from .mapped_seven_rows_flow import _event_handoff
from .row_execution import _Bits, _region_values, _row_outputs, _word
from .source_flow import closed_input_region
from .startup_copy import reset_linked_input_copy
from .descriptor_contacts import end_contact, line_end_contact, navigation_events, released_inputs
from .transport_projection.contacts import qemu_halfword_wire_property
from .five_column_loops import (_descending_footer, _footer, _no_intervening_write,
    _path_exists, _writes)
from .five_column_flow import (event_map, no_thumb_it, preserves_register,
    saved_frame_calls, _row_wires, _ROW_PORTS)

GRAMMAR = "halfword-five-column-rows-v1"
_COLUMN_SENSE = (0x1e, 0x1d, 0x1b, 0x17, 0x0f)
_KEYS = b"123456789*0#"


def _values(image, entry, use, function=None):
    """Collect constants only from a closed, source-reachable entry prefix."""
    values = _region_values(image, entry, use)
    if values is not None:
        return values
    stops = {use}
    for pc in range(entry, use, 2):
        op = _word(image, pc)
        if op & 0xf800 == 0xe000 or op & 0xf000 == 0xd000:
            from msm5xxx_emulator.detection.arm import _thumb_successors
            stops.update(target for target in _thumb_successors(image, pc, len(image))
                         if not entry <= target < use)
    region = closed_input_region(image, entry, tuple(sorted(stops)))
    if region is None and function is not None and function.complete and not function.unresolved and not function.truncated:
        region = function
    if region is None:
        return None
    facts = facts_for(image)
    result = {}
    for index in range(8):
        register = a.ARM_REG_R0 + index
        value = facts.register_value(region, CodeAddress(use), register)
        if value is not None and value.kind == "const":
            result[register] = _Bits.constant(value.value)
    return result


def _sample(image, pc):
    """Return the halfword destination for a low-five-bit sense read."""
    facts = facts_for(image)
    load = facts.decode(CodeAddress(pc))
    if (load is None or load.id != a.ARM_INS_LDRH or len(load.operands) != 2
            or load.operands[0].type != a.ARM_OP_REG
            or load.operands[1].type != a.ARM_OP_MEM
            or load.operands[1].mem.index):
        return None
    register = load.operands[0].reg
    expected = (0x0000 | 27 << 6 | (register - a.ARM_REG_R0) << 3 | (register - a.ARM_REG_R0),
                0x0800 | 27 << 6 | (register - a.ARM_REG_R0) << 3 | (register - a.ARM_REG_R0),
                0x281f | (register - a.ARM_REG_R0) << 8)
    if tuple(_word(image, pc + offset) for offset in (2, 4, 6)) != expected:
        return None
    # LSLS/LSRS #27 keeps exactly the low five sense bits.
    if (_word(image, pc + 2) != 27 << 6 | (register - a.ARM_REG_R0) << 3 | (register - a.ARM_REG_R0)
            or _word(image, pc + 4) != 0x0800 | 27 << 6 | (register - a.ARM_REG_R0) << 3 | (register - a.ARM_REG_R0)):
        return None
    return register


def _scheduled_sample(image, pc):
    """Accept the same low-five test with unrelated instructions in between."""
    facts = facts_for(image)
    load = facts.decode(CodeAddress(pc))
    if (load is None or load.id != a.ARM_INS_LDRH or not load.operands
            or not a.ARM_REG_R0 <= load.operands[0].reg <= a.ARM_REG_R7):
        return False
    register = load.operands[0].reg
    number = register - a.ARM_REG_R0
    expected = [27 << 6 | number * 9, 0x0800 | 27 << 6 | number * 9, 0x281f | number << 8]
    for at in range(pc + 2, min(pc + 14, len(image) - 1), 2):
        if _word(image, at) == expected[0]:
            expected.pop(0)
            if not expected:
                return True
            continue
        ins = facts.decode(CodeAddress(at))
        if (ins is None or ins.size != 2 or ins.id in (a.ARM_INS_B, a.ARM_INS_BX)
                or _writes(facts, CodeAddress(at), register)
                or _writes(facts, CodeAddress(at), a.ARM_REG_PC)):
            return False
    return False


def _sample_sites(image):
    """Search binary signatures first, decoding only plausible low-five reads."""
    found = set()
    for number in range(8):
        signature = struct.pack("<3H",
            27 << 6 | number << 3 | number,
            0x0800 | 27 << 6 | number << 3 | number,
            0x281f | number << 8)
        at = image.find(signature)
        while at >= 0:
            sample_pc = at - 2
            if sample_pc >= 0 and sample_pc & 1 == 0 and _sample(image, sample_pc) is not None:
                found.add(sample_pc)
            at = image.find(signature, at + 2)
    return sorted(found)


def _descriptor_reads(image, function_start, function_end, config, function):
    """Find D+0x34 pointer loads and their halfword reads by register flow."""
    facts = facts_for(image)
    reads = []
    descriptors = set()
    for pc in range(function_start, function_end - 2, 2):
        ins = facts.decode(CodeAddress(pc))
        if (ins is None or ins.id != a.ARM_INS_LDR or len(ins.operands) != 2
                or ins.operands[0].type != a.ARM_OP_REG
                or ins.operands[1].type != a.ARM_OP_MEM
                or ins.operands[1].mem.disp != 0x34
                or ins.operands[1].mem.index):
            continue
        if _thumb_function_start(image, pc) != function_start:
            continue
        descriptor_reg = ins.operands[1].mem.base
        values = _values(image, function_start, pc, function)
        descriptor = values.get(descriptor_reg, _Bits()).value() if values is not None else None
        if (descriptor is None or descriptor & 3
                or not config.ram_base <= descriptor <= config.ram_base + config.ram_size - 0x38):
            continue
        pointer_reg = ins.operands[0].reg
        # A short gap is accepted only when CFG dominance and register flow
        # preserve the descriptor pointer through the intervening instructions.
        for read_pc in (pc + 2, pc + 4, pc + 6):
            read = facts.decode(CodeAddress(read_pc))
            if (read is not None and read.id == a.ARM_INS_LDRH and len(read.operands) == 2
                    and read.operands[1].type == a.ARM_OP_MEM
                    and read.operands[1].mem.base == pointer_reg
                    and not read.operands[1].mem.index and not read.operands[1].mem.disp):
                if (not function.dominates(CodeAddress(pc), CodeAddress(read_pc))
                        or not _no_intervening_write(image, function, facts,
                            pointer_reg, pc + ins.size, read_pc)):
                    continue
                reads.append((read_pc, descriptor, read.operands[0].reg, pc))
                descriptors.add(descriptor)
                break
    if len(descriptors) != 1:
        return (), None
    descriptor = next(iter(descriptors))
    return tuple(sorted({item[0] for item in reads if item[1] == descriptor})), descriptor


def _descriptor_copy(image, config, descriptor):
    """Return the descriptor's ROM address, copy evidence and reset linkage."""
    flash_end = min(len(image), config.flash_size)
    copy = reset_linked_input_copy(image, ((descriptor, 0x38),),
        ram_base=config.ram_base, ram_size=config.ram_size,
        flash_size=config.flash_size)
    if copy is not None:
        source, evidence = copy.source_address(descriptor, 0x38), tuple(copy.evidence)
    else:
        # A copy/BSS row that also supplies every expected GPIO role.
        row = _descriptor_mmio_provenance(image[:flash_end], descriptor)
        if row is None or row["kind"] != "validated-scatter":
            return None
        source, evidence = row["source"], ((row["scatter"], 20),)
    if source is None or not 0 <= source <= flash_end - 0x38:
        return None
    return source, evidence, copy is not None


def _scan(image, config, *, wiring_only=False):
    image = bytes(image)
    facts = facts_for(image)
    found = []
    for sample_pc in _sample_sites(image):
        sample_register = _sample(image, sample_pc)
        if sample_register is None:
            continue
        function_start = _thumb_function_start(image, sample_pc)
        function = facts.function(CodeAddress(function_start), budget=4096)
        if (not function.complete or function.unresolved or function.truncated
                or not no_thumb_it(facts, function)):
            continue
        # A normal call to a different function bounds the scanner. Stop at a
        # modest source span; it also prevents unrelated later D+0x34 reads.
        function_end = min(len(image), sample_pc + 0x500)
        reads, descriptor = _descriptor_reads(image, function_start, function_end,
                                               config, function)
        if descriptor is None:
            continue
        copy = _descriptor_copy(image, config, descriptor)
        if copy is None:
            continue
        descriptor_source, copy_evidence, reset_linked = copy
        words = {offset: struct.unpack_from("<I", image, descriptor_source + offset)[0]
                 for offset in (0x00, 0x10, 0x20, 0x34)}
        if (words[0x00] not in _ROW_PORTS or words[0x34] != 0x0300072c
                or words[0x10] not in _ROW_PORTS or words[0x20] not in _ROW_PORTS):
            continue
        no_key = facts.decode(CodeAddress(sample_pc + 8))
        if (no_key is None or no_key.id != a.ARM_INS_B or no_key.cc != a.ARM_CC_EQ
                or not no_key.operands or no_key.operands[0].type != a.ARM_OP_IMM):
            continue
        no_key_target = no_key.operands[0].imm
        # A footer's backward transfer identifies the loop entry. It must be
        # paired with an increment and an exact 5/6 row bound.
        candidates = set()
        for pc in range(sample_pc + 10, min(sample_pc + 0x100, len(image) - 2), 2):
            ins = facts.decode(CodeAddress(pc))
            if (ins is not None and ins.id == a.ARM_INS_B
                    and ins.operands and ins.operands[0].type == a.ARM_OP_IMM
                    and sample_pc - 0x400 <= ins.operands[0].imm < sample_pc):
                candidates.add(ins.operands[0].imm)
        for entry in sorted(candidates):
            footer, first_row = _footer(image, function, sample_pc, entry), 0
            if footer is not None and not reset_linked:
                continue
            if footer is None:
                footer, first_row = _descending_footer(image, function, sample_pc, entry), 5
            if footer is None:
                continue
            (row_register, row_count, increment, compare, loop_branch,
             backedge_site, initializer) = footer
            loop_branch_ins = facts.decode(CodeAddress(loop_branch))
            if (loop_branch_ins is None or loop_branch_ins.id != a.ARM_INS_B
                    or not loop_branch_ins.operands
                    or loop_branch_ins.operands[0].type != a.ARM_OP_IMM):
                continue
            if loop_branch_ins.cc in (a.ARM_CC_GE, a.ARM_CC_HS, a.ARM_CC_EQ):
                loop_exit = loop_branch_ins.operands[0].imm
            elif loop_branch_ins.cc in (a.ARM_CC_LT, a.ARM_CC_LO):
                loop_exit = loop_branch + loop_branch_ins.size
            else:
                continue
            if not _path_exists(function, no_key_target, increment,
                                blocked=(sample_pc + 10,)):
                continue
            if row_count not in (5, 6):
                continue
            entry_values = _values(image, function_start, entry, function)
            if entry_values is None or entry_values.get(row_register, _Bits()).value() not in (None, first_row):
                continue
            # The footer proves the unique initializer and every backedge.
            # Whole-function flow merges later row values at this loop header.
            entry_values[row_register] = _Bits.constant(first_row)
            descriptor_registers = [register for register, value in entry_values.items()
                                    if value.value() == descriptor]
            if not descriptor_registers:
                continue
            outputs, code_dependencies = [], set()
            for row in range(row_count):
                # Seed only source-proved D aliases and the tested row value;
                # filter/status state remains unknown to the executor.
                registers = dict(entry_values)
                registers.update({register: _Bits.constant(descriptor)
                                  for register in descriptor_registers})
                registers[row_register] = _Bits.constant(row)
                result = _row_outputs(image, entry, sample_pc, registers,
                    descriptor, descriptor_source,
                    preserved_registers={row_register: row})
                if result is None:
                    break
                outputs.append(result[0])
                code_dependencies.update(result[1])
            if len(outputs) != row_count:
                continue
            wiring = _row_wires(outputs)
            if wiring is None:
                continue
            row_ports, row_masks, row_order = wiring
            if any(port not in (words[0x00], words[0x10], words[0x20]) for port in row_ports):
                continue
            # A prior low-five read through the same descriptor is the
            # presence site; other D+0x34 reads remain explicit evidence.
            prior = [site for site in reads if site < entry and (_sample(image, site) is not None
                         or first_row and _scheduled_sample(image, site))]
            if not prior:
                continue
            presence_site = max(prior)
            if wiring_only:
                all_reads = tuple(reads)
                if len(all_reads) > 8:
                    continue
                dependencies = set(code_dependencies) | set(copy_evidence) | {(descriptor_source, 0x38)}
                dependencies.update((site.address, facts.decode(site).size) for site in function.instructions)
                dependencies.update((literal.pool, 4) for literal in function.literals)
                found.append({"grammar": GRAMMAR, "function": function_start,
                    "rows": row_count, "columns": 5, "descriptor": descriptor,
                    "descriptor_source": descriptor_source, "presence_site": presence_site,
                    "sense_site": sample_pc, "read_sites": list(all_reads),
                    "row_counter_register": row_register - a.ARM_REG_R0,
                    "row_loop": entry, "row_ports": row_ports, "row_masks": row_masks,
                    "row_wire_order": row_order, "sense_address": words[0x34],
                    "no_key": 31, "single_key_column_sense": list(_COLUMN_SENSE),
                    "event_codes": [], "admission": "electrical-wiring-only",
                    "dependencies": sorted(dependencies)})
                continue
            sample_values = _values(image, function_start, sample_pc + 2, function)
            if sample_values is None:
                continue
            sample_descriptors = tuple(register for register, value in sample_values.items()
                                       if value.value() == descriptor)
            event_candidates = []
            for load_pc in range(sample_pc + 10, min(no_key_target, sample_pc + 0x100), 2):
                ins = facts.decode(CodeAddress(load_pc))
                if (ins is None or ins.id != a.ARM_INS_LDRB or len(ins.operands) != 2
                        or ins.operands[0].type != a.ARM_OP_REG
                        or ins.operands[1].type != a.ARM_OP_MEM
                        or not ins.operands[1].mem.index):
                    continue
                mapping = event_map(image, sample_pc, load_pc, row_register,
                    row_count, sample_register, loop_exit, descriptor,
                    descriptor_source, _COLUMN_SENSE, _KEYS,
                    descriptor_registers=sample_descriptors,
                    extra_sense_reads=tuple((site, words[0x34]) for site in reads
                                           if sample_pc < site < load_pc))
                if mapping is None:
                    continue
                table, events, dependencies = mapping
                event_register = ins.operands[0].reg
                proof_sites = set()
                proven_calls = saved_frame_calls(image, function, load_pc,
                    min(len(image), load_pc + 0x180), event_register,
                    events, descriptor, descriptor_source)
                if first_row:
                    # The row release helper saves other registers only.
                    proven_calls.update({target.address: ()
                        for site, target in function.calls
                        if load_pc < site.address < load_pc + 0x180
                        and preserves_register(image, target.address, event_register)})
                sink = _event_handoff(image, load_pc, event_register, 0x180,
                    proven_calls=proven_calls, proof_sites=proof_sites)
                if sink is None:
                    continue
                if not _no_intervening_write(image, function, facts,
                        row_register, load_pc, increment, require_path=False,
                        callee_prover=preserves_register):
                    continue
                # A key path may leave the scanner without incrementing, but
                # cannot reenter its row body or bypass the row bound.
                if any(_path_exists(function, load_pc, target, blocked=(increment,))
                       for target in (entry, sample_pc, backedge_site)):
                    continue
                event_candidates.append((load_pc, event_register, sink, table,
                                         events, dependencies, proof_sites))
            if len(event_candidates) != 1:
                continue
            (event_load, event_register, sink, table, events,
             lookup_dependencies, sink_dependencies) = event_candidates[0]
            if not all(_thumb_function_start(image, site) == function_start
                       for site in (presence_site, entry, event_load, sink)):
                continue
            # Keep every descriptor-owned halfword read, including prechecks.
            all_reads = tuple(site for site in reads if function_start <= site < sink)
            if len(all_reads) > 8:
                continue
            dependencies = set(code_dependencies) | set(lookup_dependencies) | set(sink_dependencies)
            dependencies.update(copy_evidence)
            dependencies.update(((descriptor_source, 0x38), (table, 5 * row_count),
                                 (function_start, sink + 2 - function_start),
                                 (presence_site, 10), (sample_pc, 8),
                                 (sample_pc + 8, 2), (increment, 2),
                                 (compare, 2), (loop_branch, 2),
                                 (backedge_site, 2), (initializer, 2)))
            dependencies.update((max(function_start, site - 4), 6) for site in all_reads)
            contacts = {}
            if facts.thumb_call_target(sink + 2) is not None:
                # shortcut: the fold stays open, make it switchable once its GPIO0 edge route is modeled.
                contacts["released_inputs"] = released_inputs(image, function_start, descriptor,
                    descriptor_source, facts.thumb_call_target(sink + 2))
                ends = {cell for site in all_reads if sample_pc < site < event_load
                        and (cell := end_contact(image, site, row_register, event_register))}
                contacts["end_contact"] = next(iter(ends), None)
                if contacts["end_contact"] is not None:
                    contacts["navigation_events"] = navigation_events(events)
            elif all_reads and (cell := line_end_contact(image, all_reads[0], descriptor,
                                                         row_ports, row_order, events)):
                contacts["end_contact"] = cell
                contacts["navigation_events"] = navigation_events(events)
            found.append({"grammar": GRAMMAR, "rows": row_count, "columns": 5, **contacts,
                "descriptor": descriptor, "descriptor_source": descriptor_source,
                "presence_site": presence_site, "sense_site": sample_pc,
                "read_sites": list(all_reads), "row_counter_register": row_register - a.ARM_REG_R0,
                "row_loop": entry, "event_load_site": event_load,
                "event_register": event_register - a.ARM_REG_R0,
                "event_sink_site": sink, "event_table": table, "event_codes": events,
                "row_ports": row_ports, "row_masks": row_masks,
                "row_wire_order": row_order, "sense_address": words[0x34],
                "no_key": 31, "single_key_column_sense": list(_COLUMN_SENSE),
                "dependencies": sorted(dependencies)})
    unique = {(profile["descriptor"], profile["presence_site"],
               profile["sense_site"], profile.get("event_load_site")): profile
              for profile in found}
    return list(unique.values())


def five_column_row_property(image, config, *, status_descriptor_claimed=False):
    """Return a source-bounded five-column row property and physical profile."""
    if status_descriptor_claimed or getattr(config, "load_address", None) != 0:
        return None, None
    profiles = _scan(image, config)
    return _property(image, config, profiles)


def find_five_column_wiring(image, config):
    """Recover electrical rows and senses independently of event translation."""
    return _scan(image, config, wiring_only=True)


def five_column_wiring_property(image, config):
    if getattr(config, "load_address", None) != 0:
        return None, None
    return _property(image, config, find_five_column_wiring(image, config))


def _property(image, config, profiles):
    if len(profiles) != 1:
        return None, None
    profile = profiles[0]
    if any(not 0 <= start <= min(len(image), config.flash_size) - size
           for start, size in profile["dependencies"]):
        return None, None
    copy = _descriptor_copy(image, config, profile["descriptor"])
    if copy is None or copy[0] != profile["descriptor_source"]:
        return None, None
    status = getattr(config, "board_status_input", None)
    if status is not None and status.address in [profile["sense_address"], *profile["row_ports"]]:
        return None, None
    profile["source_sites"] = [{key: profile[key] for key in
        ("presence_site", "sense_site", "event_load_site", "event_sink_site", "read_sites") if key in profile}]
    value = qemu_halfword_wire_property(
        profile["row_ports"], profile["row_masks"], five_columns=True,
        row_wire_order=profile["row_wire_order"],
        senses=profile["single_key_column_sense"])
    pins = [BoardStatusInput(*pin, "status", "descriptor fold or accessory")
            for pin in profile.get("released_inputs", ())]
    value = ",".join([value, *board_properties(pins)])
    return value, profile
