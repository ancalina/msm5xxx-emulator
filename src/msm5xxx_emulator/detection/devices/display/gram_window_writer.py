"""Boot panel code that fills a 16/17 window and streams index 22 pixels."""
from __future__ import annotations
import re
import struct
from msm5xxx_emulator.detection.contracts import BodySpec
from msm5xxx_emulator.detection.facts import facts_for

# fill(x0, y0, x1, y1, colour): window registers 16 and 17, then index 22.
_FILL = {0x00: 0xB5FF, 0x02: 0x1C04, 0x04: 0x1C1D, 0x06: 0x2116, 0x08: 0x2005, 0x0A: 0x05C0, 0x0C: 0x9E09, 0x12: 0x9802, 0x16: 0x3801, 0x18: 0x0200,
    0x1A: 0x4320, 0x1C: 0x0401, 0x1E: 0x0C09, 0x20: 0x1C38, 0x26: 0x2117, 0x28: 0x1F38, 0x2E: 0x1E68, 0x30: 0x9901, 0x32: 0x0200, 0x34: 0x4308,
    0x36: 0x0401, 0x38: 0x0C09, 0x3A: 0x1C38, 0x40: 0x2122, 0x42: 0x1F38, 0x48: 0xE009, 0x4A: 0x9F01, 0x4C: 0xE004, 0x4E: 0x1C31, 0x56: 0x3701,
    0x58: 0x42AF, 0x5A: 0xDBF8, 0x5C: 0x3401, 0x5E: 0x9A02, 0x60: 0x4294, 0x62: 0xDBF2, 0x64: 0xBCFF, 0x66: 0xBC08, 0x68: 0x4718}
_FILL_SPEC = BodySpec.thumb(0x6A, _FILL, {0x14: 7, 0x50: 0}, (0x0E, 0x22, 0x2A, 0x3C, 0x44, 0x52))
_STORE = bytes.fromhex("01807047")  # STRH r1,[r0]; BX lr


def find_gram_window(image: bytes) -> dict[str, object] | None:
    """Return the panel, its graphic RAM and ports, or None when ambiguous."""
    facts = facts_for(image)
    found = []
    for entry in facts.string_candidates(bytes.fromhex("ffb5041c1d1c1621")):
        body = _FILL_SPEC.match(facts, entry)
        if body is None:
            continue
        store, data = body.targets[0x0E], body.values[0x14]
        command = 5 << 23
        if (set(body.targets.values()) != {store} or image[store:store + 4] != _STORE or body.values[0x50] != data or data != command + 4):
            continue
        # The splash clears the visible panel: LDR r2,=colour; MOV r3,#height;
        # STR r2,[sp]; MOV r2,#width; MOV r1,#0; MOV r0,#0; BL fill.
        visible = set()
        for site, target in facts.call_candidates():
            if target == entry and site >= 12:
                words = struct.unpack_from("<6H", image, site - 12)
                if (words[0] & 0xFF00 == 0x4A00 and words[1] & 0xFF00 == 0x2300 and words[2] == 0x9200 and words[3] & 0xFF00 == 0x2200
                        and words[4:] == (0x2100, 0x2000)):
                    visible.add((words[3] & 0xFF, words[1] & 0xFF))
        # The initializer clears the whole graphic RAM one pixel per call.
        memory, lines = set(), set()
        start = max(0, entry - 0x400)
        for at in range(start, entry - 10, 2):
            words = struct.unpack_from("<5H", image, at)
            if words[0] & 0xFF00 == 0x2F00 and words[1:3] == (0xDBF8, 0x3401) and words[3] & 0xFF00 == 0x2C00 and words[4] == 0xDBF4:
                memory.add((words[0] & 0xFF, words[3] & 0xFF))
            # Index 01 selects the driven line count in units of eight.
            if (words[0] == 0x2101 and facts.thumb_call_target(at + 4) == store
                    and (value := facts.thumb_literal_value(at + 8, 1)) is not None and facts.thumb_call_target(at + 12) == store):
                lines.add(((value & 0x1F) + 1) * 8)
        if len(visible) != 1 or len(memory) != 1:
            continue
        (width, height), (columns, rows) = visible.pop(), memory.pop()
        if lines != {height} or not (0 < width <= columns and 0 < height <= rows):
            continue
        found.append({"width": width, "height": height, "columns": columns, "rows": rows, "command_port": command, "data_port": data,
            "spans": [(start, entry + 0x6A + 8 - start), (store, 4)]})
    return found[0] if len(found) == 1 else None if found else _initialized_window(facts)


# MOVS rN,#a; LSLS rN,rN,#b; STRH r0,[rN,#c]; BX lr: one leaf per port.
_LEAF = re.compile(rb"(?=[\x01-\xFF][\x21-\x23][\x00-\xFF][\x01-\x07][\x00-\xFF][\x80-\x87]\x70\x47)", re.S)


def _port_leaves(image):
    leaves = {}
    for match in _LEAF.finditer(image):
        at = match.start()
        if at & 1:
            continue
        base, shift, store = struct.unpack_from("<3H", image, at)
        register = base >> 8 & 7
        if shift & 0x3F == register * 9 and store & 0x3F == register << 3:
            port = ((base & 0xFF) << (shift >> 6 & 31)) + (store >> 6 & 31) * 2
            if 0x02000000 <= port < 0x03000000:
                leaves[at] = port
    return leaves


def _initializer(facts, entry, command, data, limit=0x240):
    """Return the constant register writes and the last pixel loop bound of a routine."""
    image, values, writes, index, bound = facts.image, {}, {}, None, None
    at = entry
    while at < min(entry + limit, len(image) - 3):
        op, after = struct.unpack_from("<2H", image, at)
        register, low, middle = op >> 8 & 7, op & 7, op >> 3 & 7
        target = facts.thumb_call_target(at) if op >> 11 == 30 else None
        if target is not None:
            if target == command:
                index = values.get(0)
            elif target == data and index is not None and index != 0x22:
                writes.setdefault(index, values.get(0))
            values.pop(1, None)
            at += 4
            continue
        if op >> 11 == 4:  # MOVS rd,#imm
            values[register] = op & 0xFF
        elif op >> 11 == 9:  # LDR rd,=value
            values[register] = facts.thumb_literal_value(at, register)
        elif op >> 11 == 0 and values.get(middle) is not None:  # LSLS / MOVS rd,rm
            values[low] = values[middle] << (op >> 6 & 31) & 0xFFFFFFFF
        elif op >> 11 in (6, 7) and values.get(register) is not None:  # ADDS / SUBS rd,#imm
            values[register] = values[register] + (op & 0xFF if op >> 11 == 6 else -(op & 0xFF)) & 0xFFFFFFFF
        elif op & 0xFFC0 == 0x4280 and after >> 8 == 0xDB and index == 0x22:  # CMP rn,rm; BLT
            bound = values.get(middle)
        elif op & 0xFF00 == 0xBD00 or op & 0xFF87 == 0x4700:
            break
        at += 2
    return writes, bound


def _initialized_window(facts):
    """Admit the initializer that sets the whole window, then clears exactly its pixels."""
    image = facts.image
    leaves = _port_leaves(image)
    pairs = [(command, data) for command, port in leaves.items() for data, other in leaves.items() if other == port + 2]
    if not pairs:
        return None
    calls = {}
    for site, target in facts.call_candidates():
        if target in leaves and image[max(0, site - 2):site] == b"\x16\x20":
            calls.setdefault(target, []).append(site)
    found = {}
    for command, data in pairs:
        for site in calls.get(command, ()):
            entry = next((at for at in range(site, max(-1, site - 0x100), -2) if image[at + 1] == 0xB5), None)
            if entry is None:
                continue
            writes, bound = _initializer(facts, entry, command, data)
            if any(writes.get(index) is None for index in (0x01, 0x05, 0x16, 0x17, 0x21)):
                continue
            x, y = writes[0x16], writes[0x17]
            width, height, lines = (x >> 8) + 1, (y >> 8) + 1, ((writes[0x01] & 0x1F) + 1) * 8
            # Index 01 selects the driven line count in units of eight.
            if (x & 0xFF or y & 0xFF or max(x, y) > 0xFFFF or writes[0x21] or writes[0x05] & 0x38 != 0x30
                    or bound != width * height or not height <= lines < height + 8):
                continue
            found[entry] = {"width": width, "height": height, "columns": width, "rows": lines,
                "command_port": leaves[command], "data_port": leaves[data],
                "spans": [(entry, 0x240), (command, 8), (data, 8)]}
    return next(iter(found.values())) if len(found) == 1 else None
