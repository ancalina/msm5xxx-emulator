"""Descriptor row shadows with direct byte GPIO sense and copied lookup data."""
from __future__ import annotations

import re
import struct
from capstone import arm as a
from msm5xxx_emulator.detection.arm import _thumb_function_start
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for
from .row_execution import _Bits, _region_values, _row_outputs
from .startup_copy import reset_linked_input_copy
from .stack_lookup import stack_lookup_tables
from .source_flow import literal_state_entry


def _direct_reads(facts, function, address, descriptor=None, descriptor_rom=None):
    """Prove direct byte reads, masked to the nibble compared against idle."""
    found = []
    for site in function.instructions:
        ins = facts.decode(site)
        if (ins is None or ins.id != a.ARM_INS_LDRB or ins.size != 2
                or len(ins.operands) != 2 or ins.writeback
                or ins.operands[0].type != a.ARM_OP_REG
                or ins.operands[1].type != a.ARM_OP_MEM
                or ins.operands[1].mem.index):
            continue
        memory = ins.operands[1].mem
        value = facts.register_value(function, site, memory.base)
        base = value.value if value.kind == 'const' else None
        if (descriptor is not None and descriptor_rom is not None
                and value.kind == 'load' and len(value.operands) == 1
                and value.operands[0].kind == 'const'):
            offset = value.operands[0].value - descriptor
            # Resolve copied pointer slots, never writable halfword shadows.
            written = any(access.operation == 'write' and access.address < descriptor + offset + 4
                          and descriptor + offset < access.address + access.width
                          for access in function.accesses)
            if not written and offset in (0, 4, 8, 0x10, 0x14, 0x18, 0x20, 0x24, 0x28, 0x30, 0x34):
                base = struct.unpack_from('<I', facts.image, descriptor_rom + offset)[0]
        if base is None or base + memory.disp != address:
            continue
        register = ins.operands[0].reg
        shift_start = site.address + 2
        gap = facts.decode(CodeAddress(shift_start))
        if (gap is not None and gap.id in (a.ARM_INS_MOV, a.ARM_INS_ADD)
                and not {register, a.ARM_REG_PC, a.ARM_REG_SP, a.ARM_REG_LR}
                        & set(gap.regs_access()[1])):
            shift_start += gap.size
        end = shift_start + 4
        shifts = [facts.decode(CodeAddress(shift_start + offset)) for offset in (0, 2)]
        if any(shift is None or shift.id != kind or len(shift.operands) != 3
               or shift.operands[0].type != a.ARM_OP_REG
               or shift.operands[1].type != a.ARM_OP_REG
               or shift.operands[2].type != a.ARM_OP_IMM
               or shift.operands[0].reg != register
               or shift.operands[1].reg != register or shift.operands[2].imm != 28
               for shift, kind in zip(shifts, (a.ARM_INS_LSL, a.ARM_INS_LSR))):
            continue
        compare = facts.decode(CodeAddress(end))
        # One plain move to another register may separate the mask and CMP.
        if compare is not None and compare.id in (a.ARM_INS_MOV, a.ARM_INS_ADD):
            if {register, a.ARM_REG_PC, a.ARM_REG_SP, a.ARM_REG_LR} & set(compare.regs_access()[1]):
                continue
            end += compare.size
            compare = facts.decode(CodeAddress(end))
        if (compare is not None and compare.id == a.ARM_INS_CMP
                and len(compare.operands) == 2
                and compare.operands[0].type == a.ARM_OP_REG
                and compare.operands[0].reg == register
                and compare.operands[1].type == a.ARM_OP_IMM
                and compare.operands[1].imm == 15
                and all(CodeAddress(at) in function.instructions
                        for at in range(site.address, end + 2, 2))):
            found.append(site.address)
    return found


def find_direct_sense_rows(image, config):
    from .sparse_rows import _GRAMMARS, _row_footer, _scan_loop
    if config is None:
        return []
    facts, found = facts_for(image), []
    for match in re.finditer(rb"[\x00\x08\x10\x18\x20\x28\x30\x38]\x7b\x00\x07\x00\x0f\x0f\x28", image):
        sense = match.start()
        entry = _thumb_function_start(image, sense)
        if entry is None:
            continue
        entry_proof = literal_state_entry(image, entry, config.ram_base, config.ram_size)
        if entry_proof is not None:
            pointers = [site for site in entry_proof['code_pointer_sites']
                        if 0 <= site <= min(len(image), config.flash_size) - 4]
            if not pointers:
                continue
            entry = entry_proof['entry']
        function = facts.function(CodeAddress(entry), budget=2048)
        if not function.complete or function.unresolved:
            continue
        for end in range(sense + 12, min(sense + 128, len(image) - 16), 2):
            footer = _row_footer(image, end)
            if footer is None:
                continue
            row, slot, rows, finish, loop = footer
            if slot is not None or not entry < loop < sense:
                continue
            initial = _region_values(image, entry, loop)
            if initial is None or initial.get(a.ARM_REG_R0 + row, _Bits()).value() != 0:
                continue
            stack_proof = stack_lookup_tables(image, entry, loop)
            tables, table_evidence = stack_proof if stack_proof is not None else ((), ())
            values = {value.value() for value in initial.values()}
            values.update(literal.value for literal in function.literals
                          if loop <= literal.instruction.address < sense)
            descriptors = sorted(value for value in values if type(value) is int
                and value & 3 == 0
                and config.ram_base <= value <= config.ram_base + config.ram_size - 0x38)
            for descriptor in descriptors:
                copy = reset_linked_input_copy(image, ((descriptor, 0x38),),
                    ram_base=config.ram_base, ram_size=config.ram_size,
                    flash_size=config.flash_size)
                if copy is None:
                    continue
                rom = copy.source_address(descriptor, 0x38)
                if rom is None or struct.unpack_from('<I', image, rom + 0x34)[0] != 0x0300066c:
                    continue
                reads = _direct_reads(facts, function, 0x0300066c, descriptor, rom)
                if sense not in reads:
                    continue
                presences = [site for site in reads if site < loop
                             and function.dominates(CodeAddress(site), CodeAddress(loop))]
                if not presences:
                    continue
                copied = (copy.source, copy.source, copy.target, copy.size)
                ram_dependencies = set()
                scan = _scan_loop(image, sense, copied_row=copied,
                                 ram_dependencies=ram_dependencies, stack_tables=tables)
                if scan is None or scan[:6] != (row, slot, rows, end, finish, loop):
                    continue
                outputs, dependencies = [], set(copy.evidence) | set(scan[8]) | set(table_evidence)
                if entry_proof is not None:
                    dependencies.update(((entry, 2), (entry_proof['literal_pool'], 4)))
                    dependencies.update((site, 4) for site in pointers)
                for index in range(rows):
                    registers = {**initial, a.ARM_REG_R0 + row: _Bits.constant(index)}
                    result = _row_outputs(image, loop, sense, registers, descriptor, rom,
                        preserved_registers={a.ARM_REG_R0 + row: index},
                        copied_row=copied, ram_dependencies=ram_dependencies, stack_tables=tables)
                    if result is None:
                        break
                    outputs.append(result[0]); dependencies.update(result[1])
                if len(outputs) != rows:
                    continue
                ports = sorted(set().union(*(output.keys() for output in outputs)))
                if not 1 <= len(ports) <= 2 or any(port not in (0x03000660, 0x03000664, 0x03000668) for port in ports):
                    continue
                masks = [0 for _ in ports]
                for output in outputs:
                    for index, port in enumerate(ports):
                        masks[index] |= output.get(port, _Bits()).zero & 0xffff
                wires = [(port, 1 << bit) for port, mask in zip(ports, masks) for bit in range(16) if mask & 1 << bit]
                order, active_slots, inactive_slots = [], [], []
                for slot_index, output in enumerate(outputs):
                    if any((output.get(port, _Bits()).zero | output.get(port, _Bits()).one) & mask != mask for port, mask in zip(ports, masks)):
                        break
                    selected = [index for index, (port, bit) in enumerate(wires) if output.get(port, _Bits()).zero & bit]
                    if not selected:
                        inactive_slots.append(slot_index)
                        continue
                    if len(selected) != 1:
                        break
                    order.append(selected[0]); active_slots.append(slot_index)
                physical_rows = len(wires)
                if (physical_rows not in _GRAMMARS
                        or len(active_slots) + len(inactive_slots) != rows
                        or sorted(order) != list(range(physical_rows))):
                    continue
                while len(ports) < 2:
                    ports.append(0); masks.append(0)
                raw_events = list(image[scan[7]:scan[7] + 4 * rows])
                events = [raw_events[column * rows + slot_index]
                          for column in range(4) for slot_index in active_slots]
                dependencies.update(((entry, finish - entry), (rom, 0x38), (scan[7], 4 * rows)))
                from .sparse_presence import direct_auxiliary_contact
                auxiliary = direct_auxiliary_contact(image, facts, function, descriptor, rom,
                    0x0300066c, max(presences), scan[6], image[scan[6]] & 7,
                    config.ram_base, config.ram_base + config.ram_size)
                if auxiliary is not None:
                    dependencies.update(auxiliary['dependencies'])
                found.append(dict(grammar=_GRAMMARS[physical_rows], rows=physical_rows, columns=4,
                    entry=entry,
                    scan_slot_count=rows, scan_slot_order=active_slots, inactive_scan_slots=inactive_slots,
                    event_table_scan_stride=rows,
                    descriptor=descriptor, descriptor_source=rom, presence_site=max(presences),
                    sense_site=sense, sense_address=0x0300066c, read_sites=reads,
                    row_loop=loop, row_counter={'register': row}, row_ports=ports,
                    row_masks=masks, row_wire_order=order, row_active_level=0,
                    event_load_site=scan[6], event_register=image[scan[6]] & 7,
                    event_codes=events, event_table=scan[7], no_key=15,
                    single_key_column_sense=[14, 13, 11, 7],
                    labels_verified=all(events.count(event) == 1 for event in b'123456789*0#'),
                    copy_source=copy.source, copy_target=copy.target, copy_size=copy.size,
                    dependencies=sorted(dependencies), ram_dependencies=sorted(ram_dependencies),
                    **({'auxiliary_status': auxiliary, 'state_ranges': auxiliary['state_ranges']}
                       if auxiliary is not None else {})))
    return found
