"""Interrupt-woken seven-row keypad scan whose row drives span three GPIO ports."""
from __future__ import annotations
from msm5xxx_emulator.core.board_inputs import BoardStatusInput, board_properties

import re
import struct

from capstone import arm as a

from msm5xxx_emulator.detection.arm import _thumb_function_start, _thumb_successors
from msm5xxx_emulator.detection.facts import facts_for
from .byte_rows import _row_wires
from .row_execution import _Bits, _clear_outputs, _region_values, _row_outputs, _word
from .startup_copy import reset_linked_input_copy
from .transport_projection.contacts import (qemu_halfword_wire_property,
    qemu_matrix_contact_property)

GRAMMAR = "three-port-halfword-seven-row-v1"
_SENSE = 0x0300072c
_SENSES = (14, 13, 11, 7)
_SAMPLE = (0x8800, 0x0700, 0x0f00, 0x280f)  # ldrh; keep the low nibble; cmp #15


def _words(image, pc, count):
    return tuple(_word(image, pc + 2 * index) for index in range(count))


def _branch(image, pc):
    targets = [target for target in _thumb_successors(image, pc, len(image)) if target != pc + 2]
    return targets[0] if len(targets) == 1 else None


def _row_loop(image, sense):
    """The unpressed branch steps one byte counter to seven and scans again."""
    if _word(image, sense + 8) & 0xff00 != 0xd000:
        return None
    footer = _branch(image, sense + 8)
    if footer is None or not sense < footer <= len(image) - 12:
        return None
    row = _word(image, footer) >> 8 & 7
    if (_words(image, footer, 4) != (0x3001 | row << 8, 0x0600 | row * 9, 0x0e00 | row * 9, 0x2807 | row << 8)
            or _word(image, footer + 8) & 0xff00 != 0xda00
            or _branch(image, footer + 8) != footer + 12
            or _word(image, footer + 10) & 0xf800 != 0xe000):
        return None
    start = _branch(image, footer + 10)
    return (a.ARM_REG_R0 + row, start, footer + 12) if start is not None and start < sense else None


def _event_lookup(image, sense, finish, row_register):
    """Run the sense map and the event table lookup for every contact."""
    found = []
    for load in range(sense + 10, finish, 2):
        if _word(image, load) & 0xfe00 != 0x5c00:
            continue
        addresses, dependencies = [], set()
        for raw in _SENSES:
            for row in range(7):
                result = _row_outputs(image, sense + 2, load,
                    {a.ARM_REG_R0: _Bits.constant(raw), row_register: _Bits.constant(row)},
                    -0x10000, 0, capture_load=True, capture_end=finish)
                if result is not None:
                    addresses.append(result[0])
                    dependencies.update(result[1])
        if len(addresses) != 28 or addresses != list(range(addresses[0], addresses[0] + 28)):
            continue
        events = list(image[addresses[0]:addresses[0] + 28])
        if all(events.count(event) == 1 for event in b"123456789*0#"):
            found.append((load, addresses[0], events, dependencies))
    return found[0] if len(found) == 1 else None


def _contact(image, entry, presence, event_register):
    """A low bit 4 sets the scan event before the rows are driven."""
    found = [pc for pc in range(entry, presence - 10, 2)
             if _word(image, pc - 2) & 0xffc7 == 0x6b40 and _words(image, pc, 2) == (0x8800, 0x0940)
             and _word(image, pc + 4) & 0xff00 == 0xd200 and _branch(image, pc + 4) == presence - 8
             and _word(image, pc + 6) & 0xff00 == 0x2000 | event_register << 8]
    return (found[0], _word(image, found[0] + 6) & 255) if len(found) == 1 else None


def _key_irq(image, entry, finish, config):
    """Close scanner -> registrar -> interrupt callback -> scanner, then its C80 row."""
    facts = facts_for(image)
    found = {}
    for pc in range(finish, min(finish + 0x200, len(image) - 8), 2):
        callback, line = facts.thumb_literal_value(pc, 1), _word(image, pc + 2)
        registrar = facts.thumb_call_target(pc + 4)
        if (callback is None or not callback & 1 or callback > len(image) - 0x40
                or line & 0xffe0 != 0x2000 or registrar is None):
            continue
        # registrar: row = table + line * 28; row->callback = callback
        if (_word(image, registrar + 0x28) != 0x201c or _words(image, registrar + 0x2c, 2) != (0x4360, 0x1840)
                or _word(image, registrar + 0x3a) != 0x6147):
            continue
        table = facts.thumb_literal_value(registrar + 0x2a, 1)
        isr = callback & ~1
        calls = {at: facts.thumb_call_target(at) for at in range(isr, isr + 0x38, 2)}
        if (table is None or not any(target in (entry, entry - 2) for target in calls.values())
                or not any(target == registrar and _words(image, at - 4, 2) == (0x2100, line)
                           for at, target in calls.items())):
            continue
        row = table + (line & 31) * 28
        copy = reset_linked_input_copy(image, ((row, 28),), ram_base=config.ram_base,
            ram_size=config.ram_size, flash_size=config.flash_size)
        source = copy.source_address(row, 28) if copy is not None else None
        if source is None:
            continue
        status, enable, mask = struct.unpack_from("<3I", image, source)
        if (status, enable) == (0x03000c80, 0x03000c94) and 0 < mask <= 0x8000 and not mask & mask - 1:
            found[row + 0x14, callback, mask] = registrar
    return next(iter(found)) if len(found) == 1 else None


def _slide_open_level(image, descriptor, finish):
    """GPIO0's startup read and edge handler share the scanner's event sink."""
    facts = facts_for(image)
    sinks = {facts.thumb_call_target(pc) for pc in range(finish, min(finish + 0x200, len(image) - 4), 2)}
    found = []
    # ldr r0,[r0,#4]; ldrh; carry = bit 0; r0 = carry
    for match in re.finditer(rb"\x40\x68\x00\x88\x40\x08\x01\xd3\x01\x20\x00\xe0\x00\x20", image):
        pc = match.start()
        if pc & 1 or facts.thumb_literal_value(pc - 2, 0) != descriptor:
            continue
        handler = next((target for at in range(pc + 14, pc + 22, 2)
                        if (target := facts.thumb_call_target(at)) is not None), None)
        if handler is None:
            continue
        # The handler toggles the stored level, so a high pin takes the BNE arm.
        split = next((_branch(image, at) for at in range(handler, handler + 0x40, 2)
                      if _word(image, at) & 0xff00 == 0xd100), None)
        if split is None or not handler < split <= len(image) - 0x60:
            continue
        low, high = ({(_word(image, at) & 255, facts.thumb_call_target(at + 2))
                      for at in range(start, end, 2) if _word(image, at) & 0xfffe == 0x2086}
                     for start, end in ((handler, split), (split, split + 0x60)))
        if (len(low) == len(high) == 1 and {event for event, _ in low} == {0x87}
                and {event for event, _ in high} == {0x86}
                and {sink for _, sink in low | high} <= sinks - {None}):
            found.append(pc)
    return 1 if len(found) == 1 else None


def find_three_port_scanners(image, config):
    facts = facts_for(image)
    found = []
    for match in re.finditer(re.escape(struct.pack("<4H", *_SAMPLE)), image):
        sense = match.start()
        pointer = _word(image, sense - 2) if sense >= 2 else 0
        if sense & 1 or pointer & 0xffc7 != 0x6b40:  # ldr r0,[descriptor,#0x34]
            continue
        loop = _row_loop(image, sense)
        if loop is None:
            continue
        row_register, start, finish = loop
        descriptor_register = a.ARM_REG_R0 + (pointer >> 3 & 7)
        entry = _thumb_function_start(image, start)
        initial = _region_values(image, entry, start)
        if initial is None or initial.get(row_register, _Bits()).value() != 0:
            continue
        descriptor = initial.get(descriptor_register, _Bits()).value()
        if (descriptor is None or descriptor & 3
                or not config.ram_base <= descriptor <= config.ram_base + config.ram_size - 0x38):
            continue
        copy = reset_linked_input_copy(image, ((descriptor, 0x38),), ram_base=config.ram_base,
            ram_size=config.ram_size, flash_size=config.flash_size)
        source = copy.source_address(descriptor, 0x38) if copy is not None else None
        if source is None or any(struct.unpack_from("<I", image, source + offset)[0] != _SENSE
                                 for offset in (8, 0x34)):
            continue
        outputs, dependencies = [], set(copy.evidence)
        for row in range(7):
            result = _row_outputs(image, start, sense, {**initial, row_register: _Bits.constant(row)},
                descriptor, source, preserved_registers={row_register: row, descriptor_register: descriptor})
            if result is None:
                break
            outputs.append(result[0])
            dependencies.update(result[1])
        wiring = _row_wires(outputs, width=16, descending=False) if len(outputs) == 7 else None
        if wiring is None or [port for port, _ in wiring[0]] != [_SENSE - 12, _SENSE - 8, _SENSE - 4]:
            continue
        ports, order = wiring
        presences = []
        for pc in range(entry + 10, start, 2):
            if _word(image, pc - 2) == pointer and _words(image, pc, 4) == _SAMPLE:
                proof = _clear_outputs(image, facts.thumb_call_target(pc - 8), ports,
                    descriptor=descriptor, descriptor_rom=source)
                if proof is not None:
                    presences.append((pc, proof))
        lookup = _event_lookup(image, sense, finish, row_register)
        if len(presences) != 1 or lookup is None:
            continue
        presence, proof = presences[0]
        event_load, table, events, lookup_dependencies = lookup
        contact = _contact(image, entry, presence, _word(image, event_load) & 7)
        key_irq = _key_irq(image, entry, finish, config)
        if contact is None or key_irq is None:
            continue
        dependencies |= proof | lookup_dependencies | {(table, 28), (source, 0x38), (entry, finish - entry)}
        found.append({"grammar": GRAMMAR, "rows": 7, "columns": 4, "descriptor": descriptor,
            "presence_site": presence, "sense_site": sense, "sense_address": _SENSE,
            "row_ports": [port for port, _ in ports], "row_masks": [mask for _, mask in ports],
            "row_wire_order": order, "event_codes": events, "event_table": table,
            "event_load_site": event_load, "event_register": _word(image, event_load) & 7,
            "no_key": 15, "single_key_column_sense": list(_SENSES),
            "released_contact": {"grammar": GRAMMAR, "status_site": contact[0]},
            "sideband_input": {"register": _SENSE, "register_width": 1, "mask": 0x10,
                               "polarity": "active-low", "event": contact[1]},
            "key_irq": key_irq, "slide_open_level": _slide_open_level(image, descriptor, finish),
            "dependencies": sorted(dependencies)})
    return found


def three_port_row_property(image, config, *, status_descriptor_claimed=False, irq=True):
    from .ordered_seven_rows import find_ordered_rows

    if config.load_address != 0:
        return None, None
    profiles = find_three_port_scanners(image, config) if irq and not status_descriptor_claimed else []
    if not profiles:
        profiles = find_ordered_rows(image)
    if len(profiles) != 1:
        return None, None
    profile = profiles[0]
    if any(not 0 <= at <= min(len(image), config.flash_size) - size for at, size in profile["dependencies"]):
        return None, None
    wires = [value for port in zip(profile["row_ports"], profile["row_masks"]) for value in port]
    status = config.board_status_input
    polled = "key_irq" not in profile
    if status is not None and (not polled or any(
            status.address == port and status.mask & mask
            for port, mask in zip(profile["row_ports"], profile["row_masks"]))):
        return None, None
    value = (qemu_halfword_wire_property(profile["row_ports"], profile["row_masks"], five_columns=polled)
             + ",matrix-halfword-third-port=" + ":".join(f"{field:x}" for field in wires[4:]))
    if polled:
        return value, profile
    contact = qemu_matrix_contact_property(_SENSE,
        profile['released_contact'].get('active_low_mask', 0x10),
        profile['released_contact'].get('inactive_level', 0x10))
    if contact is None:
        return None, None
    value += ("," + contact
        + ",matrix-key-irq=" + ":".join(f"{field:x}" for field in profile["key_irq"]))
    if profile["slide_open_level"] is not None:
        # shortcut: the slide stays open, make it switchable once its GPIO0 edge route is modeled.
        slide = BoardStatusInput(profile["row_ports"][0], 1, profile["slide_open_level"],
                                 "fold", "three port slide", profile["slide_open_level"])
        value += "," + board_properties([slide])[0]
    return value, profile
