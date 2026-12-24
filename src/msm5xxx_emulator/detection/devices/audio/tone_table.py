"""Tone writer that reads each note's period and clock selector from a table."""
from __future__ import annotations
import re
import struct

from msm5xxx_emulator.detection.facts import facts_for

_CLOCK = 307500
# Hex code; L<r> is a literal load into register r and BL is any call.
_SHAPE = ('e000 L1 0491 4418 6188 0391 0298 4143 L0 BL 0604 360c 0399 2079 091a c943 0904 090c 0191 0090 BL 0004 000c 0021 L2 1172 1177 '
          '3312 L1 0b77 331c 0b76 0199 0912 1171 0199 1170 0028 01d1 BL e800 0499 4418 6588 0298 291c 4143 L0 BL 0604 360c 2079 281a c043 '
          '0104 090c 0191 BL 0004 000c 3112 L2 1174 311c 1173 0199 0912 1176 0199 1175 0099 4023 1943 1172 2179 4023 1943 1177')
_WRITER = re.compile(b''.join(
    b'[\x00-\xff][\xf0-\xf7][\x00-\xff][\xf8-\xff]' if word == 'BL' else
    b'[\x00-\xff]' + re.escape(bytes([0x48 | int(word[1])])) if word[0] == 'L' else re.escape(bytes.fromhex(word))
    for word in _SHAPE.split()))
_SIZE = 0xA6
_CONTROL_STORES = (0x36, 0x38, 0x3E, 0x42, 0x48, 0x4C, 0x86, 0x8A, 0x90, 0x94, 0x9C, 0xA4)
_LITERALS = ((0x02, 1), (0x10, 0), (0x34, 2), (0x3C, 1), (0x64, 0), (0x84, 2))
_NOTES = 0x4A
_DTMF = (697, 770, 852, 941, 1209, 1336, 1477, 1633)


def _note_table(image: bytes, table: int) -> bool:
    """The rows must rise in pitch and hold every DTMF tone at the block's clock."""
    if not 0 <= table <= len(image) - 8 * _NOTES:
        return False
    pitches = []
    for note in range(_NOTES):
        index, period, selector, _pad, _spare = struct.unpack_from('<HHBBH', image, table + 8 * note)
        if index != note or bool(period) != bool(selector) or selector >= 0x40:
            return False
        if period:
            pitches.append(_CLOCK * selector / period)
    return (pitches == sorted(pitches) and
            all(any(abs(pitch - tone) < tone * 0.005 for pitch in pitches) for tone in _DTMF))


def find_table_tone_writer(image: bytes) -> dict[str, object] | None:
    """Return the unique table-driven writer of the two-channel tone block."""
    image = bytes(image)
    matches = [match.start() for match in _WRITER.finditer(image) if not match.start() & 1]
    if len(matches) != 1:
        return None
    start = matches[0]
    facts = facts_for(image)
    values = [facts.thumb_literal_value(start + offset, register) for offset, register in _LITERALS]
    if None in values or values[1:] != [10000, 0x030006C0, 0x030006A0, 10000, 0x030006C0] or not _note_table(image, values[0]):
        return None
    return {'writer_offset': start, 'writer_store_offsets': [start + offset for offset in _CONTROL_STORES],
            'source_dependencies': [{'offset': start, 'size': _SIZE}, {'offset': values[0], 'size': 8 * _NOTES}]}
