"""Byte index/data ports whose accessors wait out a bus turnaround delay."""
from __future__ import annotations

import re

_BL = rb'.[\xf0-\xf7].[\xf8-\xff]'
# state = [ldr]; delay(table[state]); state = 0 (write) or 1 (read); r0 = n << s; access
_WRITE = re.compile(rb'\x90\xb5.\x4c\x07\x1c\x20\x68.\x49\x80\x00\x08\x58' + _BL +
                    rb'\x00\x20\x20\x60(.)\x20(.[\x00-\x07])([\x07\x87]\x70)', re.S)
_READ = re.compile(rb'\x80\xb5.\x4f.\x49\x38\x68\x80\x00\x08\x58' + _BL +
                   rb'\x01\x20\x38\x60(.)\x20(.[\x00-\x07])([\x00\x80]\x78)', re.S)
# Burst forms: r5 = n << s once, then strb r0 or r4 to [r5, #2] inside the loop.
_BURST = re.compile(rb'\xb0\xb5.\x1c.\x1c.\xd0.\x4d.\x49\x28\x68\x80\x00\x08\x58' + _BL +
                    rb'\x00\x20\x28\x60(.)\x25(.\x05)(?:.\xe0\x38\x78\x01\x37(\xa8\x70)|.\xe0(\xac\x70))', re.S)


def _base(match):
    shift = int.from_bytes(match[2], 'little')
    return match[1][0] << (shift >> 6 & 31)


def find_turnaround_byte_port(image: bytes) -> dict[str, object] | None:
    """Require exactly one reader and writer of each port at one external base."""
    sites: dict[str, list[int]] = {}
    spans, bases = [], set()
    for kind, pattern in (('write', _WRITE), ('read', _READ)):
        found = [match for match in pattern.finditer(image) if not match.start() & 1]
        if len(found) != 2:
            return None
        for match in found:
            port = 2 if match[3][0] & 0x80 else 0
            name = f'{kind}_{port}'
            if name in sites:
                return None
            sites[name] = [match.start(3)]
            spans.append((match.start(), match.end() - match.start()))
            bases.add(_base(match))
    if len(bases) != 1:
        return None
    base = bases.pop()
    # 0x02c00000 and above belongs to an existing LCD port.
    if not 0x02880000 <= base < 0x02c00000:
        return None
    for match in _BURST.finditer(image):
        if not match.start() & 1 and _base(match) == base:
            sites['write_2'].append(match.start(3) if match[3] else match.start(4))
            spans.append((match.start(), match.end() - match.start()))
    return {'family': 'opaque', 'grammar': 'turnaround-byte-port-v1', 'static_status': 'accepted',
            'reject_reason': None, 'base': base, 'data_offset': 2, 'sites': sites,
            'block_write_offsets': [], 'nor_dependencies': sorted(spans), 'ram_dependencies': []}
