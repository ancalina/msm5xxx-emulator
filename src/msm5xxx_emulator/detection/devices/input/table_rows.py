"""Table-driven row outputs and a four-column multikey scan loop."""
from __future__ import annotations

import hashlib
import re
import struct

from capstone import arm

from msm5xxx_emulator.detection.arm import _thumb_function_start, _thumb_successors
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for
from msm5xxx_emulator.detection.startup_layouts import layouts
from .startup_copy import reset_linked_input_copy


GRAMMAR = "table-row-halfword-seven-v1"


def _word(image, pc):
    return struct.unpack_from("<H", image, pc)[0] if 0 <= pc <= len(image) - 2 else -1


def _literal(image, pc, register):
    if _word(image, pc) & 0xff00 != 0x4800 | register << 8:
        return None
    return facts_for(image).thumb_literal_value(pc, register)


def _branch(image, pc, condition):
    op = _word(image, pc)
    if op >> 8 != 0xd0 | condition:
        return None
    delta = op & 255
    return pc + 4 + 2 * (delta - 256 if delta & 128 else delta)


def _clear(image, entry, descriptor, preserve, lock, unlock):
    """The same shadow mask and output pointer drive the all-row scan."""
    words = {0: 0xb500, 10: 0x8b8a, 12: 0x401a, 14: 0x838a,
             16: 0x8b8a, 18: 0x6909, 20: 0x800a, 22: 0x2800,
             30: 0xbc08, 32: 0x4718}
    facts = facts_for(image)
    return (all(_word(image, entry + off) == value for off, value in words.items())
            and _literal(image, entry + 6, 1) == descriptor
            and _literal(image, entry + 8, 3) == preserve
            and facts.thumb_call_target(entry + 2) == lock
            and facts.thumb_call_target(entry + 26) == unlock
            and _branch(image, entry + 24, 1) == entry + 30)


def _presence(image, start, end, descriptor, clear):
    facts = facts_for(image)
    found = []
    for pc in range(max(4, start - 0x100), start - 4, 2):
        reg = _word(image, pc) & 7
        if (reg not in (0, 1) or _word(image, pc) != 0x8800 | reg << 3 | reg
                or _word(image, pc + 2) != 0x0700 | reg << 3 | reg
                or _word(image, pc + 4) != 0x0f00 | reg << 3 | reg
                or _word(image, pc + 6) != 0x280f | reg << 8):
            continue
        # One harmless register move may separate the pointer and sense load.
        move = _word(image, pc - 2)
        pointer = pc - (4 if move & 0xffc7 == 0x1c00 else 2)
        op = _word(image, pointer)
        if op & 0xffc7 != 0x6b40 | reg:
            continue
        base = op >> 3 & 7
        dependencies = []
        if pointer == pc - 4 and move != 0x1c00 | base << 3:
            continue
        if _literal(image, pointer - 2, base) != descriptor:
            if base < 4:
                continue
            entry = _thumb_function_start(image, pointer)
            exits = {CodeAddress(pointer)}
            for branch_pc in range(entry, pointer, 2):
                op = _word(image, branch_pc)
                if op & 0xf800 == 0xe000 or op & 0xf000 == 0xd000:
                    exits.update(CodeAddress(target) for target in
                        _thumb_successors(image, branch_pc, len(image))
                        if not entry <= target < pointer)
            region = facts.function_region(CodeAddress(entry),
                stop_before=tuple(sorted(exits, key=lambda address: address.address)), budget=1024)
            value = facts.register_value(region, CodeAddress(pointer), arm.ARM_REG_R0 + base)
            if not region.complete or value is None or value.kind != "const" or value.value != descriptor:
                continue
            dependencies.extend((item.address, facts.decode(item).size)
                                for item in region.instructions)
            dependencies.extend((item.pool, 4) for item in region.literals)
        else:
            literal_pc = pointer - 2
            dependencies.append((((literal_pc + 4) & ~3) +
                                 (_word(image, literal_pc) & 255) * 4, 4))
        if not any(facts.thumb_call_target(call) == clear
                   for call in range(max(0, pointer - 12), pointer, 2)):
            continue
        # A no-key path exits the scan, either directly or through a short hop.
        target = _branch(image, pc + 8, 0)
        if target is None:
            if _branch(image, pc + 8, 1) != pc + 12:
                continue
            branch = _word(image, pc + 10)
            if branch & 0xf800 != 0xe000:
                continue
            delta = branch & 2047
            target = pc + 14 + 2 * (delta - 2048 if delta & 1024 else delta)
        if target < end:
            continue
        found.append((pc, dependencies))
    return found[0] if len(found) == 1 else None


def _record_row_scanners(image, config):
    """Two ROM words per row drive independently shadowed halfword banks."""
    from .byte_rows import _row_wires
    from .row_execution import _Bits, _clear_outputs, _region_values, _row_outputs
    from .sparse_rows import _row_footer, _scan_loop

    facts = facts_for(image)
    found = []
    for match in re.finditer(rb"\x00\x88\x00\x07\x00\x0f\x0f\x28", image):
        sense = match.start()
        pointer = _word(image, sense - 2)
        if sense & 1 or pointer & 0xffc7 != 0x6c40:
            continue
        base = pointer >> 3 & 7
        if base < 4:
            continue
        scans = []
        for end in range(sense + 12, min(sense + 128, len(image) - 16), 2):
            footer = _row_footer(image, end)
            if (footer is not None and footer[1] is None and footer[2] == 7
                    and sense - 0x100 <= footer[4] < sense
                    and _branch(image, sense + 8, 0) == end):
                scans.append((end, footer))
        if len(scans) != 1:
            continue
        end, (row, _, rows, finish, loop) = scans[0]
        entry = _thumb_function_start(image, loop)
        initial = _region_values(image, entry, loop)
        if initial is None or initial.get(arm.ARM_REG_R0 + row, _Bits()).value() != 0:
            continue
        descriptor = initial.get(arm.ARM_REG_R0 + base, _Bits()).value()
        if descriptor is None:
            continue
        copy = reset_linked_input_copy(image, ((descriptor, 0x48),),
            ram_base=config.ram_base, ram_size=config.ram_size,
            flash_size=config.flash_size)
        if copy is None:
            continue
        descriptor_rom = copy.source_address(descriptor, 0x48)
        address = struct.unpack_from('<I', image, descriptor_rom + 0x44)[0]
        if address != 0x03000670:
            continue
        outputs, dependencies = [], set(copy.evidence)
        for index in range(rows):
            registers = dict(initial)
            registers[arm.ARM_REG_R0 + row] = _Bits.constant(index)
            result = _row_outputs(image, loop, sense - 2, registers,
                descriptor, descriptor_rom,
                preserved_registers={arm.ARM_REG_R0 + row: index,
                                     arm.ARM_REG_R0 + base: descriptor})
            if result is None:
                break
            outputs.append(result[0])
            dependencies.update(result[1])
        wiring = _row_wires(outputs, width=16, descending=False) if len(outputs) == rows else None
        if wiring is None or len(wiring[0]) != 2:
            continue
        ports, order = wiring
        # This descriptor layout owns both output and enable pointers.
        links = [struct.unpack_from('<I', image, descriptor_rom + off)[0]
                 for off in (0, 8, 0x10, 0x18)]
        if links != [ports[0][0], ports[0][0] + 16, ports[1][0], ports[1][0] + 16]:
            continue
        clear = facts.thumb_call_target(finish)
        clear_dependencies = _clear_outputs(image, clear, ports,
            descriptor=descriptor, descriptor_rom=descriptor_rom)
        if clear_dependencies is None:
            continue
        presence = []
        for pc in range(max(entry, loop - 0x80), loop - 8, 2):
            if (_word(image, pc - 2) == pointer
                    and tuple(_word(image, pc + off) for off in (0, 2, 4, 6)) ==
                        (0x8800, 0x0700, 0x0f00, 0x280f)
                    and facts.thumb_call_target(pc - 6) == clear):
                presence.append(pc)
        if len(presence) != 1:
            continue
        before_presence = _region_values(image, entry, presence[0] - 2)
        if (before_presence is None or
                before_presence.get(arm.ARM_REG_R0 + base, _Bits()).value() != descriptor):
            continue
        dependencies.update(clear_dependencies)
        dependencies.update(((entry, finish + 4 - entry), (descriptor_rom, 0x48)))
        dependencies.update((literal.pool, 4) for pc in range(entry, finish + 4, 2)
                            if (literal := facts.literal(CodeAddress(pc))) is not None)
        scan = _scan_loop(image, sense)
        codes = list(image[scan[7]:scan[7] + 28]) if scan is not None else []
        labels = len(codes) == 28 and all(codes.count(event) == 1 for event in b'123456789*0#')
        profile = dict(grammar=GRAMMAR, rows=7, columns=4, descriptor=descriptor,
            descriptor_size=0x48, descriptor_source=descriptor_rom,
            presence_site=presence[0], sense_site=sense, sense_address=address,
            row_loop=loop, row_ports=[port for port, _ in ports],
            row_masks=[mask for _, mask in ports], row_wire_order=order,
            row_active_level=0, no_key=15, single_key_column_sense=[14, 13, 11, 7],
            wire_registers=[address, links[1], links[3]],
            copy_source=copy.source, copy_target=copy.target, copy_size=copy.size,
            labels_verified=labels, event_codes=codes, label_dependencies=[],
            token_cells=[dict(token=chr(event), event=event, row=codes.index(event) % 7,
                              column=codes.index(event) // 7)
                         for event in b'123456789*0#'] if labels else [],
            dependencies=sorted(dependencies))
        if scan is not None:
            profile.update(event_table=scan[7], event_load_site=scan[6],
                           event_register=_word(image, scan[6]) & 7)
            profile['label_dependencies'] = sorted(set(scan[8]) | {(scan[7], 28)})
        pc = presence[0]
        branch = _word(image, pc - 8)
        delta = branch & 2047
        join = pc - 4 + 2 * (delta - 2048 if delta & 1024 else delta)
        if (_word(image, pc - 26) == 0xab00
                and _literal(image, pc - 24, base) == descriptor
                and _word(image, pc - 20) == pointer
                and _word(image, pc - 18) == 0x8800
                and _word(image, pc - 16) == 0x06c0
                and _branch(image, pc - 14, 4) == pc - 6
                and _word(image, pc - 12) & 0xff00 == 0x2000
                and _word(image, pc - 10) == 0x7018
                and branch & 0xf800 == 0xe000 and join == finish + 4):
            source = 'rom-row-bit4-candidate-v1'
            profile['auxiliary_status'] = dict(address=address, width=2, mask=16,
                level=16, active_level=0, source=source, physical_identity='unverified',
                read_sites=[pc - 18], candidate_codes=[_word(image, pc - 12) & 255],
                candidate_join=join, downstream_filter='unverified')
            profile['status_input_contract'] = dict(grammar=source)
        found.append(profile)
    return found


def find_table_row_scanners(image: bytes, config=None) -> list[dict]:
    """Close row table, copy layout, pull-up polarity and column/event loops."""
    found = []
    facts = facts_for(image)
    copies = None
    for match in re.finditer(rb"\x00\x88\x00\x07\x00\x0f\x0f\x28", image):
        sense = match.start()
        if sense & 1 or _word(image, sense - 2) != 0x6b40:
            continue
        descriptor = _literal(image, sense - 4, 0)
        if descriptor is None or descriptor & 3:
            continue
        start = sense - 42
        words = {4: 0x8b91, 6: 0x4019, 12: 0x5a9a, 16: 0x439a,
                 18: 0x4311, 22: 0x8391, 24: 0x8b91, 26: 0x6912,
                 28: 0x8011, 30: 0x2800}
        shift = _word(image, start + 10)
        row = shift >> 3 & 7
        if (shift & 0xffc7 != 0x0042 or row not in (5, 6)
                or not all(_word(image, start + off) == value for off, value in words.items())
                or _literal(image, start, 2) != descriptor
                or _literal(image, start + 20, 2) != descriptor
                or _branch(image, start + 32, 1) != sense - 4
                or _word(image, start - 6) != 0x2000 | row << 8):
            continue
        preserve = _literal(image, start + 2, 3)
        table = _literal(image, start + 8, 3)
        if preserve is None or table is None or _literal(image, start + 14, 3) != preserve:
            continue
        mask = preserve ^ 0xffffffff
        if not 0 < mask <= 0xffff or mask.bit_count() != 7:
            continue
        lock = facts.thumb_call_target(start - 4)
        unlock = facts.thumb_call_target(start + 34)
        end = sense + 72
        expected = (0x3001 | row << 8, 0x0600 | row << 3 | row,
                    0x0e00 | row << 3 | row, 0x2807 | row << 8)
        if (tuple(_word(image, end + off) for off in (0, 2, 4, 6)) != expected
                or _branch(image, end + 8, 11) != start - 4
                or any(target is None or target & 1 or not 0 <= target <= len(image) - 2
                       for target in (lock, unlock))):
            continue
        clear = facts.thumb_call_target(end + 10)
        if clear is None or not _clear(image, clear, descriptor, preserve, lock, unlock):
            continue
        presence_result = _presence(image, start, end, descriptor, clear)
        if presence_result is None:
            continue
        presence, presence_dependencies = presence_result
        # Each low column bit indexes event[column * 7 + row]. The stack
        # buffer receives the actual event byte, including multiple contacts.
        decode = sense + 10
        words = {0: 0x0702, 2: 0x0f12, 4: 0x9203, 6: 0x2000,
                 8: 0x2101, 10: 0x9a03, 12: 0x4081, 14: 0x4391,
                 18: 0x00c1, 22: 0x1a09, 26: 0x1889,
                 28: 0x5c0b | row << 6, 42: 0x548b,
                 48: 0x3001, 50: 0x0600, 52: 0x0e00, 54: 0x2804}
        if (not all(_word(image, decode + off) == value for off, value in words.items())
                or _branch(image, decode + 16, 0) != decode + 44
                or _branch(image, decode + 56, 11) != decode + 8
                or _branch(image, sense + 8, 0) != end
                or _word(image, decode + 24) & 0xff00 != 0x3a00):
            continue
        event_end = _literal(image, decode + 20, 2)
        if event_end is None:
            continue
        events_at = (event_end - (_word(image, decode + 24) & 255)) & 0xffffffff
        events = list(image[events_at:events_at + 28]) if events_at <= len(image) - 28 else []
        labels_verified = len(events) == 28 and all(
            events.count(event) == 1 for event in b"123456789*0#")
        if copies is None:
            copies = layouts(image)
        mapped = [copy for copy in copies
                  if copy[2] <= descriptor <= copy[2] + copy[3] - 0x38
                  and copy[2] <= table <= copy[2] + copy[3] - 14]
        if len(mapped) != 1:
            continue
        copy_at, source, target, size, _ = mapped[0]
        descriptor_rom = source + descriptor - target
        rows_rom = source + table - target
        if (not 0 <= descriptor_rom <= len(image) - 0x38
                or not 0 <= rows_rom <= len(image) - 14
                or [struct.unpack_from("<I", image, descriptor_rom + off)[0]
                    for off in (0x10, 0x34)] != [0x03000724, 0x0300072c]):
            continue
        row_values = struct.unpack_from("<7H", image, rows_rom)
        bits = [bit for bit in range(16) if mask & 1 << bit]
        if [mask & ~value for value in row_values] != [1 << bit for bit in bits]:
            continue
        dependencies = [(start - 6, end + 14 - (start - 6)),
                        (presence - 6, 20), (clear, 34), (copy_at, 20),
                        (descriptor_rom, 0x38), (rows_rom, 14),
                        (lock, 2), (unlock, 2)]
        dependencies.extend(presence_dependencies)
        for pc in (clear + 6, clear + 8):
            dependencies.append((((pc + 4) & ~3) +
                                 (_word(image, pc) & 255) * 4, 4))
        for pc in range(start, end + 14, 2):
            op = _word(image, pc)
            if op & 0xf800 == 0x4800:
                dependencies.append((((pc + 4) & ~3) + (op & 255) * 4, 4))
        found.append({"grammar": GRAMMAR, "rows": 7, "columns": 4,
            "descriptor": descriptor, "presence_site": presence, "sense_site": sense,
            "sense_address": 0x0300072c,
            "row_loop": start - 4, "event_load_site": decode + 28,
            "row_select_mask": mask, "row_select_bits": bits,
            "row_ports": [0x03000724, 0], "row_masks": [mask, 0],
            "row_wire_order": list(range(7)), "row_active_level": 0,
            "no_key": 15, "single_key_column_sense": [14, 13, 11, 7],
            "table": table, "event_table": events_at, "event_codes": events,
            "labels_verified": labels_verified,
            "label_dependencies": [(events_at, 28)] if events else [],
            "copy_source": source, "copy_target": target, "copy_size": size,
            "descriptor_source": descriptor_rom, "rows_source": rows_rom,
            "token_cells": [{"token": chr(event), "event": event,
                "row": events.index(event) % 7, "column": events.index(event) // 7}
                for event in b"123456789*0#"] if labels_verified else [], "dependencies": dependencies})
    if config is not None:
        found.extend(_record_row_scanners(image, config))
    return found



# Whole status prefixes, with only PC-relative literal displacements removed.
# A/B identify two distinct RAM objects; their concrete addresses may relocate.
_STATUS_PREFIXES = {
    168: ('49177eb7e77c6710fd2641b7906637dc5e1e9ae8f347eab9bc01a95d213276aa',
          ((0, 5, 'D'), (6, 2, 'A'), (12, 4, 'B'), (62, 1, 'B'),
           (92, 0, 'B'), (102, 0, 'B'), (118, 0, 'B')), 20),
    146: ('eeab114a4002bb3e45602157f78447debeda09f0a398df6cafec9108f81c22da',
          ((0, 6, 'D'), (10, 5, 'A'), (32, 1, 'B'), (64, 1, 'B'),
           (86, 0, 'A'), (108, 1, 'B'), (126, 1, 'B')), 16),
    158: ('85a013815af3e418e2fb3414865a67d9b10f73edce1a1a9c171a4da268169840',
          ((0, 0, 'D'), (8, 1, 'A'), (24, 1, 'A'), (36, 2, 'B'),
           (60, 1, 'A'), (72, 2, 'B'), (88, 0, 'A'), (108, 1, 'A'),
           (118, 0, 'B'), (136, 0, 'B')), None),
    164: ('5ba26d2372441b41cf981fd8b40954414224ff5230aa978a259bff79ef30d94a',
          ((0, 5, 'D'), (10, 6, 'A'), (34, 1, 'B'), (58, 2, 'A'),
           (72, 1, 'B'), (88, 1, 'A'), (114, 2, 'A'), (126, 1, 'B'),
           (144, 1, 'B')), 16),
}


def _status_contact(image, profile, config):
    """Close bit four's separate qualification/candidate paths, not a key label."""
    limit = min(len(image), config.flash_size)
    found = []
    for size, (digest, literals, gate_offset) in _STATUS_PREFIXES.items():
        start = profile['presence_site'] - 8 - size
        if start < 0 or start + size > limit:
            continue
        body = bytearray(image[start:start + size])
        objects, spans = {'D': profile['descriptor']}, [(start, size)]
        # shortcut: keep 0x80 spare RAM bytes around state objects; use
        # individual access spans for a matching layout at a RAM boundary.
        for offset, register, role in literals:
            pc = start + offset
            value = _literal(image, pc, register)
            pool = ((pc + 4) & ~3) + (_word(image, pc) & 255) * 4
            if (value is None or not 0 <= pool <= limit - 4
                    or (role in objects and value != objects[role])
                    or (role != 'D' and not config.ram_base + 0x80 <= value
                        <= config.ram_base + config.ram_size - 0x80)):
                break
            objects[role] = value
            spans.append((pool, 4))
            body[offset] = 0
        else:
            if (objects['A'] == objects['B'] or
                    hashlib.sha256(body).hexdigest() != digest):
                continue
            joins = []
            for offset in range(0, size - 2, 2):
                pc = start + offset
                if _word(image, pc) in (0x2751, 0x275e):
                    if _word(image, pc + 2) & 0xf800 != 0xe000:
                        break
                    targets = _thumb_successors(image, pc + 2, limit)
                    if len(targets) != 1:
                        break
                    joins.append((_word(image, pc) & 255, targets[0]))
            else:
                if (sorted(event for event, _ in joins) != [0x51, 0x5e]
                        or len({join for _, join in joins}) != 1
                        or not profile['sense_site'] < joins[0][1] <= profile['sense_site'] + 0x200):
                    continue
                gate = None
                if gate_offset is not None:
                    if struct.unpack_from('<I', image, profile['descriptor_source'] + 4)[0] != 0x03000720:
                        continue
                    # shortcut: GPIO720[13] direction/physical role is unknown;
                    # trace its initializer before assigning an input/output role.
                    gate = dict(register=0x03000720, mask=0x2000,
                                required_masked=0, read_site=start + gate_offset,
                                physical_role='unverified')
                source = 'copied-row-bit4-status-v1'
                found.append(dict(address=profile['sense_address'], width=2,
                    mask=16, level=16, active_level=0, source=source,
                    physical_identity='unverified', read_sites=[start + 4],
                    candidate_codes=[0x51, 0x5e], candidate_join=joins[0][1],
                    qualification_counter_limit=10, hold_counter_limit=20, counter_units='scanner calls',
                    downstream_filter='unverified', hardware_gate=gate,
                    dependencies=spans))
    return found[0] if len(found) == 1 else None


def table_row_property(image, config, *, status_descriptor_claimed=False):
    if status_descriptor_claimed or getattr(config, "load_address", None) != 0:
        return None, None
    profiles = find_table_row_scanners(image, config)
    if len(profiles) != 1:
        return None, None
    profile = profiles[0]
    if any(not 0 <= at <= min(len(image), config.flash_size) - size
           for at, size in profile['label_dependencies']):
        profile.update(event_codes=[], labels_verified=False, token_cells=[], label_dependencies=[])
    profile['dependencies'].extend(profile['label_dependencies'])
    if 'wire_registers' in profile:
        if any(not 0 <= at <= min(len(image), config.flash_size) - size
               for at, size in profile['dependencies']):
            return None, None
        fields = (profile['descriptor'], profile['presence_site'], profile['sense_site'],
                  profile['row_ports'][0], profile['row_masks'][0],
                  profile['row_ports'][1], profile['row_masks'][1])
        value = 'matrix-halfword-wires=' + ':'.join(f'{field:x}' for field in fields)
        value += ',matrix-halfword-wire-registers=' + ':'.join(
            f'{field:x}' for field in profile['wire_registers'])
        from .matrix_switch import matrix_switch_input
        switch = matrix_switch_input(image, profile, config)
        if switch is not None:
            profile['switch_input'] = switch
            profile['switch_input_contract'] = {'grammar': switch['source']}
            if switch.get('matrix_event_sink_sites'):
                profile['event_sink'] = switch['event_sink']
                profile['event_sink_sites'] = switch['matrix_event_sink_sites']
            profile['dependencies'] = sorted(set(map(tuple, profile['dependencies'])) | set(switch['dependencies']))
        from .released_contact import append_row_contact_properties
        value = append_row_contact_properties(value, profile, config)
        return value, profile
    if (not config.ram_base <= profile["descriptor"] <= config.ram_base + config.ram_size - 0x38
            or any(not 0 <= at <= min(len(image), config.flash_size) - size
                   for at, size in profile["dependencies"])):
        return None, None
    copy = reset_linked_input_copy(image,
        ((profile["descriptor"], 0x38), (profile["table"], 14)),
        ram_base=config.ram_base, ram_size=config.ram_size,
        flash_size=config.flash_size)
    if (copy is None or (copy.source, copy.target, copy.size) !=
            (profile["copy_source"], profile["copy_target"], profile["copy_size"])
            or copy.source_address(profile["descriptor"], 0x38) != profile["descriptor_source"]
            or copy.source_address(profile["table"], 14) != profile["rows_source"]):
        return None, None
    profile["dependencies"] = sorted(set(profile["dependencies"]) | set(copy.evidence))
    # The copied table proves ascending physical pins. Keep its pull-ups and
    # contacts visible at every sense reader, including the pre-scan path.
    fields = (profile["descriptor"], profile["presence_site"], profile["sense_site"],
              profile["row_ports"][0], profile["row_masks"][0], 0, 0)
    value = "matrix-halfword-wires=" + ":".join(f"{field:x}" for field in fields)
    auxiliary = _status_contact(image, profile, config)
    if auxiliary is not None:
        profile['auxiliary_status'] = auxiliary
        profile['status_input_contract'] = {'grammar': auxiliary['source']}
        profile['dependencies'] = sorted(set(profile['dependencies']) | set(auxiliary['dependencies']))
        from .matrix_switch import matrix_switch_input
        switch = matrix_switch_input(image, profile, config)
        if switch is not None:
            profile['switch_input'] = switch
            profile['switch_input_contract'] = {'grammar': switch['source']}
            profile['dependencies'] = sorted(set(profile['dependencies']) | set(switch['dependencies']))
        from .released_contact import append_row_contact_properties
        value = append_row_contact_properties(value, profile, config)
    return value, profile
