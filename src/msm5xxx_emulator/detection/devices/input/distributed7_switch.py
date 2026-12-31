"""Seven-row scanner whose row switch, key table, end key and lid are read from code.

The row switch gives the scan order, each case writes one drive pattern through
three locked GPIO shadows, and the end key and the lid post to the same queue.
"""
import re
import struct

from msm5xxx_emulator.detection.arm import _thumb_function_start, thumb_bl_target, thumb_literal_value
from .distributed7 import PORT_BASE, SEVEN_ROW_KEYS, SEVEN_ROW_LABELS, switch_row_values

# Double the halfword offset, jump, then the branch taken for a row past the table.
_JUMP = re.compile(rb"\xdb\x18\x9f\x44.[\xe0-\xe7]", re.S)
# Low nibble of the sense port, 15 = no key, column = lookup[nibble], event = (lookup - 28)[column * 7 + row].
_SENSE = re.compile(rb"(.\x48)\x00\x79\x00\x07\x00\x0f\x0f\x28.\xd0(.\x49)\x08\x5c\xc3\x00\x18\x1a\x1c\x39\x40\x18(..)", re.S)
_END_KEY = re.compile(rb"(.\x4e)\x30\x79\x10\x22\x02\x40.{14}\x00\x2a.\xd1", re.S)
# One when bit 0 of the port is set; a clear bit takes the branch.
_LID_READ = re.compile(rb"(.\x48).\xb5\x00\x78\xc0\x07\xc0\x0f.\x4f.\xd0\x00\x20.\x60(.\xe0)", re.S)
# Opened (reader returned one) posts 0x5f, closed posts 0x60.
_LID_SCAN = re.compile(rb".\xb5(.[\xf0-\xf7].[\xf8-\xff])\x00\x21\x01\x23\x01\x28.\x4c(.\xd1)\x01\x22.{2}(.\xe0)"
                       rb"\x00\x22.{2}\x00\x27\x00\x2a.\x48(.\xd0)", re.S)


def _branch(image, at):
    word = struct.unpack_from("<H", image, at)[0]
    if word >> 12 == 0xD:
        return at + 4 + ((word & 0xFF ^ 0x80) - 0x80) * 2
    return at + 4 + ((word & 0x7FF ^ 0x400) - 0x400) * 2


def _lid(image, entry, sink):
    """Return the reader when the scan posts the open and closed events for its two results."""
    scan = _LID_SCAN.match(image, entry)
    if scan is None:
        return None
    # The branches must separate "one" from "not one", and "open" from "closed".
    if (_branch(image, scan.start(2)) != scan.start(3) + 2
            or _branch(image, scan.start(3)) != scan.start(3) + 6):
        return None
    closed = _branch(image, scan.start(4))
    end = closed + 0x40
    posts = [[value for value in (0x5F, 0x60) if bytes((value, 0x27)) in image[at:to]]
             for at, to in ((scan.end(), closed), (closed, end))]
    calls = [{thumb_bl_target(image, at) for at in range(start, to, 2)}
             for start, to in ((scan.end(), closed), (closed, end))]
    reader = thumb_bl_target(image, scan.start(1))
    read = None if reader is None else _LID_READ.match(image, reader)
    if (posts != [[0x5F], [0x60]] or any(sink not in found for found in calls) or read is None
            or thumb_literal_value(image, reader, 0) != PORT_BASE
            or image[_branch(image, read.start(2)):][:2] != b"\x01\x20"):
        return None
    return reader


def find_switched_seven_row_profiles(image):
    profiles = []
    for jump in _JUMP.finditer(image):
        at = jump.start()
        if at & 3 != 2 or at < 10 or at + 22 > len(image):
            continue
        compare, _, table, add, load = struct.unpack_from("<5H", image, at - 10)
        row = compare >> 8 & 7
        if (compare != 0x2807 | row << 8 or table != 0xA302
                or add != 0x181B | row << 6 or load != 0x5A1B | row << 6):
            continue
        cases = [at + 6 + 2 * offset for offset in struct.unpack_from("<7H", image, at + 6)]
        sense = _SENSE.match(image, _branch(image, at + 4))
        start = _thumb_function_start(image, at)
        decoded = switch_row_values(image, cases)
        if sense is None or start is None or decoded is None:
            continue
        rows, shadows, _ = decoded
        event_load = struct.unpack("<H", sense[3])[0]
        event = event_load & 7
        lookup = thumb_literal_value(image, sense.start(2), 1)
        if (event_load != 0x5C00 | row << 6 | event
                or thumb_literal_value(image, sense.start(1), 0) != PORT_BASE + 0x30
                or lookup is None or not 28 <= lookup <= len(image) - 16
                or [image[lookup + nibble] for nibble in (14, 13, 11, 7)] != [0, 1, 2, 3]):
            continue
        end_keys = [key for key in _END_KEY.finditer(image, start, at)
                    if thumb_literal_value(image, key.start(1), 6) == PORT_BASE + 0x30]
        if len(end_keys) != 1 or bytes((0x51, 0x20 | event)) not in image[end_keys[0].end():at]:
            continue
        # The accepted key leaves through "event -> r0; call queue".
        moved = struct.pack("<H", 0x1C00 | event << 3)
        tail = image[sense.end():sense.end() + 0x100]
        sinks = {thumb_bl_target(image, sense.end() + call.start() + 2)
                 for call in re.finditer(re.escape(moved), tail)} - {None}
        if len(sinks) != 1:
            continue
        sink = sinks.pop()
        lids = {_lid(image, target, sink) for target in
                (thumb_bl_target(image, call) for call in range(start, at, 2)) if target is not None} - {None}
        events = list(image[lookup - 28:lookup])
        if len(lids) != 1 or any(events.count(value) != 1 for value in b"123456789*0#"):
            continue
        profiles.append(dict(
            grammar="distributed-seven-byte-v1", source_variant="row-switch-v1", function=start,
            register=PORT_BASE + 0x34, register_width=1, presence_site=end_keys[0].start(), sense_site=sense.start(),
            rows=7, columns=4, sense_bits=4, no_key=15, single_key_column_sense=[14, 13, 11, 7],
            gpio_ports=[dict(address=PORT_BASE + offset, mask=mask, shadow=shadow)
                        for offset, mask, shadow in zip((12, 8, 4), (0x66, 6, 0x80), shadows)],
            row_values=rows, global_values=[0, 0, 0], event_table=lookup - 28, event_codes=events,
            event_table_formula="event_codes[column * 7 + row]", producer=dict(enqueue=sink),
            lid_input=dict(address=PORT_BASE, mask=1, open_value=1, reader=lids.pop()),
            sideband_input=dict(address=PORT_BASE + 0x34, mask=0x10, released_value=0x10, press_event=0x51),
            provisional_mappings={
                bit: dict(event=code, label=SEVEN_ROW_LABELS[bit], rule="same-image-table-and-functional-controls",
                          semantic_status="source-verified-functional-control")
                for bit, code in SEVEN_ROW_KEYS.items() if events.count(code) == 1},
            unmapped_events=[], extra_host_keys={23: SEVEN_ROW_LABELS[23]}))
    return profiles
