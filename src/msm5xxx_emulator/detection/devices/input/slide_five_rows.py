"""Polled 5x5 halfword keypad whose end key and slide share the status port."""
from __future__ import annotations

import re
import struct

from msm5xxx_emulator.core.board_inputs import BoardStatusInput, board_properties
from msm5xxx_emulator.detection.facts import facts_for
from .descriptor import _descriptor_mmio_provenance
from .transport_projection.contacts import qemu_halfword_wire_property

SENSE, LINES, STATUS = 0x0300072C, 0x03000728, 0x03000720
_END, _HEADSET, _SLIDE = 0x08, 0x10, 0x20
_IDLE = _END | _HEADSET | _SLIDE  # end key released, no headset, slide open


def _code(text: str) -> re.Pattern:
    """Hex halfwords in file order; '.' marks a byte that depends on placement."""
    return re.compile(b"".join(b"(.)" if part == "(.)" else b"." if part == ".." else re.escape(bytes.fromhex(part))
                               for part in text.split()), re.S)


# Nothing is scanned while status bit 3, the end key, is low. Five lines go low one
# at a time through shadow[0x2c]; code = table[row_of[sense] * 5 + line], row_of
# being 0x19 bytes past the table.
_SCAN = _code("""
    (.) 4d 0024 6868 0088 0009 .. d3 .. .. .. .. 686b 0088 c006 c00e 1f28 .. d0
    .. 49 cc78 002c .. d1 1f28 .. d0 0027 1f26 052f .. da
    .. .. .. .. a98d 4909 4901 0122 ba40 1206 120e d243 3240 1143 a985 a98d 2a6a 1180
    0028 01d1 .. .. .. .. 686b 0088 c006 c00e 1f28 .. d0
    (.) 49 085c 8300 1818 1939 4018 c45d .. e0 0137 3f06 3f0e 052f .. db""")
# The slide interrupts on GPIO 5. Startup stores its level and waits for the other one.
_SLIDE_START = _code("(.) 4f 7868 0088 2023 1840 (.) 4a (.) 49 .. d0 0120 0870 0021 0520")
# The handler flips that state, waits for the way back and posts 0x8f (closed) or 0x8e (open).
_SLIDE_EDGE = _code("""(.) 49 90b5 0878 .. 4a .. 4b (.) 4c 9f18 0028 .. d0 0020 0870
    .. .. .. .. .. .. .. .. .. 49 ff23 8a89 0133 9a43 8a81 8a89 0968 0a80 0028 01d1 .. .. .. ..
    221c 0121 0520 .. .. .. .. b879 0228 .. d0 1b28 .. d0 8f20 .. e0 0a21 0120 .. .. .. ..
    90bc 08bc 1847 0120 0870 0021 221c 0520 .. .. .. .. b879 0228 .. d0 1b28 .. d0 8e20""")
# GPIO 3 interrupt: post the end key, then wait for its release
_END_PRESS = _code("0320 00b5 .. .. .. .. 5120 .. .. .. .. 0121 0320 (.) 4a .. .. .. .. 08bc 1847")
# Seen in the running menus. The soft keys are menu, web and phone book; 0x88 changes the idle picture.
_HANDSET = {0: 0x84, 1: 0x54, 2: 0x52, 3: 0x50, 4: 0x8A, 5: 0x86, 6: 0x89, 8: 0x8B, 9: 0x55, 10: 0x8C, 24: 0x85, 25: 0x87, 26: 0x88}


def _single(pattern, image):
    found = [match for match in pattern.finditer(image) if not match.start() & 1]
    return found[0] if len(found) == 1 else None


def slide_five_row_property(image: bytes, config) -> tuple[str | None, dict | None]:
    if (not isinstance(image, bytes) or getattr(config, "load_address", None) != 0
            or getattr(config, "board_status_input", None) is not None):
        return None, None
    matches = [_single(pattern, image) for pattern in (_SCAN, _SLIDE_START, _SLIDE_EDGE, _END_PRESS)]
    if None in matches:
        return None, None
    scan, start, edge, end = matches
    literal = facts_for(image).thumb_literal_value
    descriptor, row_of = literal(scan.start(), 5), literal(scan.start(2), 1)
    release = literal(end.start(1), 2)
    if (descriptor is None or descriptor & 3 or literal(start.start(), 7) != descriptor
            or not literal(start.start(2), 2) == literal(edge.start(2), 4) == edge.start() | 1
            or literal(start.start(3), 1) is None or literal(start.start(3), 1) != literal(edge.start(), 1)
            or row_of is None or not 0x19 <= row_of <= len(image) - 32
            or release is None or not release & 1 or release >= len(image)):
        return None, None
    provenance = _descriptor_mmio_provenance(image, descriptor)
    if provenance is None or any(
            struct.unpack_from("<I", image, provenance["source"] + offset)[0] != address
            for offset, address in ((0x04, STATUS), (0x20, LINES), (0x34, SENSE))):
        return None, None
    senses = sorted((31 ^ 1 << bit for bit in range(5)), key=lambda sense: image[row_of + sense])
    codes = image[row_of - 0x19:row_of]
    if [image[row_of + sense] for sense in senses] != list(range(5)) or len(set(codes)) != 25 or not set(b"0123456789*#") <= set(codes):
        return None, None
    pins = [BoardStatusInput(STATUS, _IDLE, _IDLE, "fold", "polled five-line scanner")]
    value = ",".join((qemu_halfword_wire_property([LINES], [0x1F], five_columns=True, senses=senses), *board_properties(pins)))
    return value, {
        "grammar": "halfword-five-column-rows-v1", "rows": 5, "columns": 5, "single_key_column_sense": senses, "no_key": 31,
        "sense_address": SENSE, "register": STATUS, "register_width": 2, "row_wire_order": list(range(5)),
        "event_codes": list(codes), "handset_key_events": _HANDSET if set(_HANDSET.values()) <= set(codes) else {},
        "board_pins": (STATUS, _IDLE, _IDLE), "end_status_levels": (_IDLE ^ _END, _IDLE), "fold_mask": _SLIDE,
        "dependencies": (*((match.start(), len(match[0])) for match in matches), (row_of - 0x19, 0x38), (provenance["source"], 0x38))}
