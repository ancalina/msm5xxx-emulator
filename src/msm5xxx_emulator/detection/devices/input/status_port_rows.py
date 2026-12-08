"""Six-row, five-column scanner whose end, fold and headset pins sit on its GPIO ports."""
from __future__ import annotations

import re
import struct

# ldr r4, =descriptor; test port[0x14] bit 7 for the end key (0x51); presence read of port[0x34]
_PRESCAN = re.compile(rb'(.)\x4c\x00\x27\x60\x69\x00\x88\x00\x0a\x01\xd2\x51\x27.\xe0.{4}\x61\x6b\x20\x1c\x09\x88', re.S)
# drive bit row+2 of port[0] low among 0xfc, then read port[0x34]
_ROWS = re.compile(rb'.\x4a\xfc\x23\x91\x89\x99\x43\x01\x23\xab\x40\x1b\x06\x1b\x0e\xfc\x25\xdb\x43\x2b\x40\x19\x43'
                   rb'\x91\x81\x91\x89\x12\x68\x11\x80\x00\x28\x01\xd1.{4}.\x4a\x50\x6b\x00\x88', re.S)
# event = table[column * 6 + row]
_TABLE = re.compile(rb'(.)\x4a\x09\x0e\x51\x5c\x06\x23\x1e\x3a\x59\x43\x89\x18\x0f\x5d', re.S)
# port[0x14] bit 4 set posts 0x91, clear 0x92 (folder open, closed)
_FOLD = (re.compile(rb'.\x49\x01\x20\x49\x69\x09\x88\x49\x09\x00\xd2', re.S), b'\x91\x20\x00\x2f\x00\xd1\x92\x20')
# port[4] bit 9 clear posts 0x7e, set 0x7f (headset in, out)
_HEADSET = (re.compile(rb'.\x49\x01\x26\x48\x68\x00\x88\x80\x0a\x00\xd3\x00\x26', re.S), b'\x7e\x20\x00\x2f\x00\xd1\x7f\x20')

# App key bit to this scanner family's event byte: menu, up, left, OK, right, down.
_KEY_EVENTS = {0: 0x09, 1: 0x54, 4: 0x85, 5: 0x9c, 6: 0x86, 9: 0x55}


def _literal(image: bytes, at: int) -> int:
    pool = ((at + 4) & ~3) + 4 * image[at]
    return int.from_bytes(image[pool:pool + 4], 'little')


def _only(pattern: re.Pattern, image: bytes) -> re.Match | None:
    matches = [match for match in pattern.finditer(image) if not match.start() & 1]
    return matches[0] if len(matches) == 1 else None


def _port_descriptors(image: bytes) -> list[tuple[int, ...]]:
    """Initialised port tables: row, input, strobe, two status and a repeated strobe pointer."""
    found = []
    for match in re.finditer(rb'(?=..\x00\x03)', image, re.S):
        at = match.start()
        if at & 3 or at + 0x38 > len(image):
            continue
        words = struct.unpack_from('<14I', image, at)
        row, strobe, status = words[0], words[2], words[4]
        if (words[1] == row and words[5] == status and words[13] == strobe
                and len({row, strobe, status}) == 3
                and all(0x03000000 <= word < 0x03001000 and not word & 1
                        for word in (row, strobe, status))):
            found.append((row, status))
    return found


def status_port_row_property(image: bytes):
    """Machine properties and host profile, or (None, None)."""
    prescan, rows, table = (_only(pattern, image) for pattern in (_PRESCAN, _ROWS, _TABLE))
    if None in (prescan, rows, table) or any(
            _only(code, image) is None or events not in image for code, events in (_FOLD, _HEADSET)):
        return None, None
    descriptor = _literal(image, prescan.start())
    keys_at = _literal(image, table.start()) - 0x1e
    keys = image[keys_at:keys_at + 30] if 0 <= keys_at <= len(image) - 30 else b''
    ports = _port_descriptors(image)
    if len(keys) != 30 or len(ports) != 1 or descriptor & 3:
        return None, None
    row, status = ports[0]
    presence, sense = prescan.end() - 2, rows.end() - 2
    value = (f'matrix-halfword-five-wires={descriptor:x}:{presence:x}:{sense:x}:{row:x}:fc:0:0,'
             # end key released and folder open; no headset (bit 9 of the input port)
             f'board-status-input={status:x}:90:90,board-status-input-peer={row + 1:x}:2:2')
    profile = {'grammar': 'halfword-five-column-rows-v1', 'rows': 6, 'columns': 5,
               'senses': (30, 29, 27, 23, 15), 'no_key': 31, 'row_wire_order': list(range(6)),
               'event_codes': list(keys), 'end_status_levels': (0x10, 0x90),
               'handset_key_events': dict(_KEY_EVENTS)}
    return value, profile
