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

# clear(colour): for each row, index 21 = row<<8, then index 22 and one pixel per column.
_ROW_CLEAR = re.compile(rb"\xb0\xb4\x22\x27\x00\x22\x01\x24\x64\x06\xe3\x1d\x21\x25(.)\x33\x25\x80\x11\x02\x19\x80\x27\x80\x00\x21\x18\x80\x01\x31"
                        rb"\x09\x06\x09\x0e(.)\x29\xf9\xdb\x01\x32\x12\x06\x12\x0e(.)\x2a\xef\xdb\xb0\xbc\x70\x47", re.S)
# Full window: index 16 = (width-1)<<8, index 17 = (height-1)<<8.
_FULL_WINDOW = re.compile(rb"\x16\x20\x01\x21\x49\x06\x08\x80(.)\x20.\x4a\x00\x02\x10\x80\x17\x20\x08\x80(.)\x20\x00\x02\x10\x80\x70\x47", re.S)

_VENEER = bytes.fromhex("7847c04600c09fe51cff2fe1")  # BX pc; NOP; LDR ip,[pc]; BX ip; .word target


def _row_clear_window(image: bytes, facts) -> list[dict[str, object]]:
    """Panel whose row-by-row clear covers exactly its full window."""
    clears = [match for match in _ROW_CLEAR.finditer(image) if not match.start() & 1]
    if not clears:
        return []
    called = {target for _, target in facts.call_candidates()}
    called |= {struct.unpack_from("<I", image, at + 12)[0] & ~1 for at in facts.string_candidates(_VENEER) if at in called and at + 16 <= len(image)}
    found, command = [], 1 << 25
    for clear in clears:
        offset, width, height = (value[0] for value in clear.groups())
        data = command + 7 + offset  # ADD r3,r4,#7; ADD r3,#offset
        for window in _FULL_WINDOW.finditer(image):
            if (window.start() & 1 or not {clear.start(), window.start()} <= called or not width or not height
                    or tuple(value[0] + 1 for value in window.groups()) != (width, height)
                    or facts.thumb_literal_value(window.start() + 10, 2) != data):
                continue
            found.append({"width": width, "height": height, "columns": width, "rows": height, "command_port": command, "data_port": data,
                "spans": [(match.start(), match.end() - match.start()) for match in (clear, window)]})
    return found


def find_gram_window(image: bytes) -> dict[str, object] | None:
    """Return the panel, its graphic RAM and ports, or None when ambiguous."""
    facts = facts_for(image)
    found = _row_clear_window(image, facts)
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
    from .inline_gram_writer import find_inline_gram_windows
    found.extend(find_inline_gram_windows(image))
    return found[0] if len(found) == 1 else None
