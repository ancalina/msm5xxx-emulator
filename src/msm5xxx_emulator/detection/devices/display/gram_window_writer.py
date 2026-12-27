"""Boot panel code that fills a 16/17 window and streams index 22 pixels."""
from __future__ import annotations
import re
import struct
import capstone.arm as a
from msm5xxx_emulator.detection.arm import _thumb_function_start
from msm5xxx_emulator.detection.contracts import BodySpec
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for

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
    return found[0] if len(found) == 1 else None


# movs rN, #0x16; optional port = n << k; strh rN, [port]
_WINDOW_INDEX = re.compile(rb'\x16[\x20-\x27](?:.[\x20-\x27].[\x00-\x07])?.\x80', re.S)
# movs rN, #5; strh rN, [port]
_MODE_INDEX = re.compile(rb'\x05[\x20-\x27].\x80', re.S)
# cmp x, #width; blt; next y as a halfword; cmp y, #height; blt
_SCREEN_LOOP = re.compile(rb'(.)[\x28-\x2f].\xdb\x01[\x30-\x37].\x04.\x0c(.)[\x28-\x2f].\xdb', re.S)


def _function(facts, entry, registers=None):
    body = facts.function(CodeAddress(entry, 'thumb'), budget=1024, initial_registers=registers or {})
    return body if body.complete and not body.truncated and not body.unresolved else None


def _span(entry, body):
    return entry, max(pc.address for pc in body.instructions) + 2 - entry


def _entry_mode(facts, image, command):
    """Entry mode from the only initializer that programs it on this port."""
    modes = set()
    for entry in {_thumb_function_start(image, match.start()) for match in _MODE_INDEX.finditer(image)
                  if not match.start() & 1}:
        body = _function(facts, entry)
        writes = [(use.address, use.value) for use in body.accesses
                  if use.operation == 'write' and use.width == 2] if body else []
        modes |= {data for index, data in zip(writes, writes[1:])
                  if index == (command, 0x05) and data[0] == command + 2}
    return modes.pop()[1] if len(modes) == 1 else None


def find_called_gram_window(image: bytes) -> dict[str, object] | None:
    """Return the panel whose window setter and full-screen loop use the same ports."""
    if not isinstance(image, bytes):
        return None
    facts, ports, spans = facts_for(image), set(), set()
    x0, y0, x1, y1 = 1, 2, 3, 4
    for entry in {_thumb_function_start(image, match.start()) for match in _WINDOW_INDEX.finditer(image)
                  if not match.start() & 1}:
        for order in ((x0, x1, y0, y1), (x0, y0, x1, y1)):
            body = _function(facts, entry, dict(zip((a.ARM_REG_R0, a.ARM_REG_R1, a.ARM_REG_R2, a.ARM_REG_R3), order)))
            writes = [(use.address, use.value) for use in body.accesses
                      if use.operation == 'write' and use.width == 2] if body else []
            if len(writes) < 7 or len(writes) % 2 == 0 or None in writes[-1]:
                continue
            command = writes[-1][0]
            sent = dict(zip((value for _, value in writes[::2]), (value for _, value in writes[1::2])))
            mode = sent[0x05] if 0x05 in sent else _entry_mode(facts, image, command)
            # The last two arguments are the far corner or the size.
            windows = [(x1 << 8 | x0, bottom << 8 | y0, y0 << 8 | x0) for bottom in (y1, y0 + y1 - 1)]
            if ([address for address, _ in writes] == [command + index % 2 * 2 for index in range(len(writes))]
                    and writes[-1][1] == 0x22 and (mode or 0) & 0x38 == 0x30
                    and (sent.get(0x16), sent.get(0x17), sent.get(0x21)) in windows):
                ports.add(command)
                spans.add(_span(entry, body))
    if len(ports) != 1:
        return None
    command, sizes = ports.pop(), set()
    for match in _SCREEN_LOOP.finditer(image):
        entry = None if match.start() & 1 else _thumb_function_start(image, match.start())
        body = None if entry is None else _function(facts, entry)
        if body and any(use.address == command + 2 and use.width == 2 for use in body.accesses):
            sizes.add((match[1][0], match[2][0]))
            spans.add(_span(entry, body))
    if len(sizes) != 1 or min(size := sizes.pop()) < 16:
        return None
    # shortcut: graphic RAM beyond the visible panel is not modelled, upgrade when firmware uses it.
    return {"width": size[0], "height": size[1], "columns": size[0], "rows": size[1],
            "command_port": command, "data_port": command + 2, "spans": sorted(spans)}
