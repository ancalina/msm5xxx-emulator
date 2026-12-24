"""Find a monochrome writer that sets page and column with two packed commands."""
import struct

from ...arm import _thumb_function_start
from ...facts import facts_for

# (column, pixels, row offset): 0xa0 | row offset / 4 | column >> 6, then 0xc0 | column & 63
_CURSOR = bytes.fromhex('0006000e0906090e1206120e002900d002e0c0000006000e91088211'
                        '11430906090ea02319438006800e0006000ec0270743081c')
_COMMAND = bytes.fromhex('0006000e012149060870f746')
_DATA = bytes.fromhex('0006000e012149068870f746')
_ROWS = 10
_COLUMNS = 128


def _row_offsets(image, entry):
    """Check the switch that turns a row number into its descending page offset."""
    if entry < 0 or entry + 0x4e > len(image):
        return False
    words = struct.unpack_from('<39H', image, entry)
    return (words[8] == 0x2900 | _ROWS and words[9] & 0xff00 == 0xd200
            and all(words[19 + 2 * row] == 0x2700 | (8 * (_ROWS - 1 - row)) for row in range(_ROWS - 1)))


def has_mono_cursor_writer(image):
    """Close the cursor, both port writers and a full 128 by 80 copy loop."""
    if not isinstance(image, bytes):
        return False
    facts = facts_for(image)
    limit = min(len(image), 0x80000)
    body = image.find(_CURSOR, 0, limit)
    if body < 0 or image.find(_CURSOR, body + 1, limit) >= 0:
        return False
    cursor = _thumb_function_start(image, body)
    command = facts.thumb_call_target(body + len(_CURSOR))
    if (cursor is None or command is None or image[command:command + 24] != _COMMAND + _DATA
            or facts.thumb_call_target(body + len(_CURSOR) + 6) != command):
        return False
    calls = [(site, target) for site, target in facts.call_candidates('thumb') if site < limit]
    for start in {_thumb_function_start(image, site) for site, target in calls if target == cursor} - {None}:
        inside = [(site, target) for site, target in calls if start <= site < start + 0x100
                  and _thumb_function_start(image, site) == start]
        targets = {target for _, target in inside}
        end = max(site for site, _ in inside)
        words = struct.unpack_from(f'<{(end - start) // 2}H', image, start)
        limits = {word & 0xff for word in words if word & 0xf800 == 0x2800}
        if ({cursor, command + 12} <= targets and {_ROWS, _COLUMNS} <= limits
                and any(_row_offsets(image, target) for target in targets)):
            return True
    return False
