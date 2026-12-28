"""Find a 42/43 window panel that is filled from a full-size RGB565 copy in RAM."""
import struct

from capstone import arm as a

from msm5xxx_emulator.detection.arm import _thumb_function_start
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for

_PORT = 0x02000000
# Left and right are the ends of a group of four columns, so a driver that rounds to groups keeps them.
_LEFT, _TOP, _RIGHT, _BOTTOM = 64, 5, 67, 13


def _entries(image, facts):
    """List called functions that load 0x42 and soon after 0x43."""
    targets = {target for _, target in facts.call_candidates('thumb')}
    entries = set()
    for register in range(8):
        for site in facts.string_candidates(struct.pack('<H', 0x2042 | register << 8)):
            if not site & 1 and any(struct.pack('<H', 0x2043 | other << 8) in image[site + 2:site + 32]
                                    for other in range(8)):
                entry = _thumb_function_start(image, site)
                # The start may be found at the first PUSH, a few constants after the real entry.
                entries.update(at for at in range((site if entry is None else entry) - 16, site + 2, 2) if at in targets)
                if entry in targets:
                    entries.add(entry)
    return sorted(entries)


def _halfwords(body, port):
    return sorted((use for use in body.accesses if use.operation == 'write' and use.width == 2
                   and use.address == port), key=lambda use: use.instruction.address)


def _setup(body):
    """Return the panel size from a start-up list that sets the whole window and turns the display on."""
    values = [use.value for use in _halfwords(body, _PORT)]
    if body.calls or body.back_edges or not values or values[-1] != 0x51 or any(type(v) is not int for v in values):
        return None
    sizes = {(values[at + 5] + 1, values[at + 2] + 1) for at in range(len(values) - 5)
             if values[at] == 0x42 and values[at + 3] == 0x43 and not values[at + 1] and not values[at + 4]}
    return sizes.pop() if len(sizes) == 1 else None


def _writer(facts, body):
    """Return the row length in bytes when nested loops copy the RAM picture to the pixel port."""
    if [use.value for use in _halfwords(body, _PORT)] != [0x42, _TOP, _BOTTOM, 0x43, _LEFT, _RIGHT]:
        return None
    pixels = _halfwords(body, _PORT + 2)
    if body.calls or len(pixels) != 1:
        return None
    pixel = pixels[0].instruction.address
    store = facts.decode(pixels[0].instruction)
    if (sum(target <= pixel <= branch for branch, target in body.back_edges) != 2
            or not any((load := facts.decode(pc)) is not None and load.id == a.ARM_INS_LDRH
                       and load.operands[0].reg == store.operands[0].reg and pixel - 16 <= pc.address < pixel
                       for pc in body.instructions)):
        return None
    pictures = [literal.value for literal in body.literals if 0x01000000 <= literal.value < 0x02000000]
    rows = {(use.value - picture - _LEFT * 2) // _TOP for use in body.accesses for picture in pictures
            if use.operation == 'write' and use.width == 4 and type(use.value) is int
            and use.value > picture + _LEFT * 2 and not (use.value - picture - _LEFT * 2) % _TOP}
    return rows


def find_shadow_window43(image):
    """Return the panel whose start-up window matches the row length of its RAM picture."""
    facts = facts_for(image)
    setups, writers = [], []
    for entry in _entries(image, facts):
        start = CodeAddress(entry, 'thumb')
        body = facts.function(start, budget=512, initial_registers={
            a.ARM_REG_R0: _LEFT, a.ARM_REG_R1: _TOP, a.ARM_REG_R2: _RIGHT, a.ARM_REG_R3: _BOTTOM})
        if not body.complete or body.unresolved or body.truncated:
            continue
        size = _setup(body)
        rows = _writer(facts, body) if size is None else None
        if size is not None:
            setups.append((size, body))
        elif rows:
            writers.append((rows, body))
    if len({size for size, _ in setups}) != 1:
        return None
    width, height = setups[0][0]
    writers = [body for rows, body in writers if width * 2 in rows]
    if not 64 <= width <= 255 or not 64 <= height <= 255 or len(writers) != 1:
        return None
    evidence = []
    for body in (*(body for _, body in setups), *writers):
        first = body.entry.address
        end = max(pc.address + facts.decode(pc).size for pc in body.instructions)
        evidence.append({'span': (first, end - first), 'extra_spans': [(literal.pool, 4) for literal in body.literals]})
    return {'width': width, 'height': height, 'x_origin': 0, 'y_origin': 0,
            'protocol': 'shadow-window43', 'evidence': evidence}
