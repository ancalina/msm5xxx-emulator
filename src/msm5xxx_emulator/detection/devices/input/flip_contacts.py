"""Flip level and END contact of the polled six-row keypad driver."""
from __future__ import annotations

from msm5xxx_emulator.core.config import BoardStatusInput
from msm5xxx_emulator.detection.arm import _thumb_function_start
from msm5xxx_emulator.detection.contracts import match_thumb_pattern
from msm5xxx_emulator.detection.facts import facts_for
from .descriptor import _descriptor_mmio_provenance

# shortcut: only these linked Thumb poll/key grammars are recognized; extend when another code-backed layout is proven.
# level = (port[8] & 2) == 2; post 6 when it became set, 8 when it became clear.
_POLL = bytes.fromhex('64490120097a02231940022900d000200006000e05905e490598c97b88422dd005985b49c873'
                      '7bf095f90004000c009005990620002900d1082007063f0e5449087b032802d1ff20fff730fe381cfff7')
_INIT = bytes.fromhex('524c0120217a02231940022900d000204f4ff873f97b0620002900d108200006000efff703fb')
# The same contact in a poll that keeps its event in R5 and hops over a branch island.
_ISLAND_POLL = bytes.fromhex('84490120097a02231940022900e0ece000d0002005062d0e7a48c07b854227d07848c57300f1bffa0604'
                             '360c0620002d00d1082005062d0e7248007b032802d1ff20fff796fd281cfff793fdff20fff790fd')
_ISLAND_INIT = bytes.fromhex('397a012002231940022900d000203b4ff873f97b0620002900d108200006000efff770faff20fff76dfa')
# Bit 4 low selects event 0x51 ahead of the matrix scan, then joins its debounce.
_END = bytes.fromhex('f0b5494da87b00286cd14848042115f08dfe0027464c2079102318400126002801d151274ee0')
_JOIN = bytes.fromhex('297b01290dd00020022910d0032921d1002f05d168732e73ff20fff74fff14e004e06f73002f'
                      '10d002202873f0bd697b8f4205d103202873381cfff73ffff5e76f73002ff2d12e736873')


# state = port & 8; set counts once and posts 0x5f, clear counts twice and posts 0x60.
_FOLD = (
    (0x00, bytes.fromhex('f0b5644a10780821014063480ed0634900260e7062490125'), ((2, 2), (0x0a, 0), (0x0e, 1), (0x14, 1))),
    (0x2c, bytes.fromhex('5a490025'), ((0, 1),)),
    (0x66, bytes.fromhex('0027002d564a574b574c36d0'), ((4, 2), (6, 3), (8, 4))),
    (0xc0, bytes.fromhex('887901300006000e8871012800da5ce0012000228871ca7120704a715f2751e0'), ()),
    (0xfa, bytes.fromhex('e87901300006000ee871022840db0120e871a97168712170254932486027'), ((0x18, 1), (0x1a, 0))),
)
_FOLD_POST = bytes.fromhex('381cfff7d1fe381cf0bc08bc1847')
# level = (*ports[1] & 0x10) != 0, or a software override; post 6 when it became set, 8 when clear.
_DESCRIPTOR_POLL = bytes.fromhex('4b49012049680988490900d20020ea7b454910430006000e06904979884236d0414906984871'
                                 'e5f1deff0004000c061c06990620002900d108200006000e0190')

# Startup skips the closed event 8 when bit 0 of the descriptor's second port is high.
# level = *descriptor[1] & 1; post 6 (open) or 8 (closed) and then 0xff, and
# register the pin's edge callback for the opposite level.
_DISPLAY_INIT = bytes.fromhex("004840680088c007c00f1b220049920151180028004f09d04c72062000f000f8ff2000f0"
                      "00f83a1c002109e000204872082000f000f8ff2000f000f83a1c0121002000f000f8")

_DESCRIPTOR_INIT = bytes.fromhex('084800b540680088400805d20820fff719fdff20fff716fd')
# The same choice with the open state kept: bit 0 high stores 1 and posts 6, low stores 0 and posts 8.
_DESCRIPTOR_STATE_INIT = bytes.fromhex(
    '16484068008838406721164d49014919' '0028134c09d04f73062000f041faff2000f03efa' '221c002109e000204873082000f036faff2000f033fa')

# The same choice from a build that keeps the constants of both paths in registers.
_DESCRIPTOR_REGISTER_INIT = bytes.fromhex(
    '594840680088c007c00f5949594a012751180028554e09d04f700620fef71effff20fef71bff321c002134e0'
    '002048700820fef713ffff20fef710ff')


def _unique(image, pattern, anchor, size, calls, literals):
    """Match the only occurrence of a fixed instruction run and its masked sites."""
    found = []
    cursor = 0
    while (cursor := image.find(pattern[anchor:anchor + size], cursor)) >= 0:
        match = match_thumb_pattern(image, cursor - anchor, pattern, calls, literals)
        if match is not None:
            found.append((cursor - anchor, *match))
        cursor += 2
    return found[0] if len(found) == 1 else None


def _polled_flip(port, sinks, states, evidence):
    """Both direct poll layouts share the boot state and event sink."""
    if not 0x03000000 <= port < 0x03001000 or len(sinks) != 1 or len(states) != 1:
        return None
    return BoardStatusInput(port + 8, 2, 2, "fold", evidence, 1)


def find_flip_status(image):
    """Return the flip contact, open by default, when boot and poll post the same events."""

    island = _unique(image, _ISLAND_POLL, 2, 12, (0x24, 0x42, 0x48, 0x4e), ((0, 1), (0x18, 0), (0x20, 0), (0x38, 0)))
    if island is not None:
        init = _unique(image, _ISLAND_INIT, 2, 12, (0x20, 0x26), ((0x0e, 7),))
        if init is None:
            return None
        _, calls, values = island
        return _polled_flip(values[0], {calls[0x42], calls[0x48], calls[0x4e], *init[1].values()},
                            {values[0x18], values[0x20], values[0x38], init[2][0x0e]}, "island poll")

    descriptor = find_descriptor_flip(image)
    if descriptor is not None:
        return descriptor

    poll = _unique(image, _POLL[:-2], 2, 14, (0x26, 0x48), ((0, 1), (0x16, 1), (0x22, 1), (0x3e, 1)))
    init = _unique(image, _INIT, 2, 14, (0x22,), ((0, 4), (0x10, 7)))
    if poll is None or init is None:
        return None
    at, calls, values = poll
    sink = facts_for(image).thumb_call_target(at + 0x4e)
    port = values[0]
    if port != init[2][0] or sink is None:
        return None
    return _polled_flip(port, {calls[0x48], init[1][0x22], sink},
                        {values[0x16], values[0x22], values[0x3e], init[2][0x10]}, "flip poll")


def find_fold_poll(image):
    """Return the fold contact of the polled scanner that posts 0x5f open and 0x60 closed."""
    facts = facts_for(image)
    found = set()
    cursor = 0
    while (cursor := image.find(_FOLD[3][1], cursor)) >= 0:
        entry = cursor - _FOLD[3][0]
        cursor += 2
        if entry < 0 or entry & 1:
            continue
        parts = [match_thumb_pattern(image, entry + offset, code, (), literals) for offset, code, literals in _FOLD]
        if (None in parts or match_thumb_pattern(image, entry + 0x184, _FOLD_POST, (2,), ()) is None
                or not any(target == entry for _, target in facts.call_candidates())):
            continue
        port = parts[0][1][2]
        if 0x03000000 <= port < 0x03001000:
            found.add(BoardStatusInput(port, 8, 8, "fold", "fold poll events", 1))
    return next(iter(found)) if len(found) == 1 else None
def register_flip_init(image):
    """Match the display task that reads the contact and arms its edge interrupt."""
    return _unique(image, _DESCRIPTOR_REGISTER_INIT, 2, 8, (0x1c, 0x22, 0x32, 0x38),
                   ((0, 0), (0x0a, 1), (0x0c, 2), (0x14, 6)))


def find_descriptor_flip(image, config=None, *, display_task=False):
    """Return the flip contact read through an initialised port table, open by default."""
    if config is None:
        # The display task only owns the pin after its keypad has claimed the row wires.
        if display_task:
            init = _unique(image, _DISPLAY_INIT, 2, 10, (0x1c, 0x22, 0x32, 0x38, 0x42),
                           ((0, 0), (0x0c, 1), (0x14, 7)))
        else:
            init = _unique(image, _DESCRIPTOR_INIT, 2, 12, (0x0e, 0x14), ((0, 0),))
            if init is None:
                init = _unique(image, _DESCRIPTOR_STATE_INIT, 2, 8, (0x1a, 0x20, 0x30, 0x36),
                               ((0, 0), (0x0a, 5), (0x12, 4)))
            if init is None:
                init = register_flip_init(image)
        if init is None or len({target for offset, target in init[1].items() if offset != 0x42}) != 1:
            return None
        row = _descriptor_mmio_provenance(image, init[2][0])
        if row is None or (not display_task and row['kind'] != 'validated-scatter'):
            return None
        port = int.from_bytes(image[row['source'] + 4:row['source'] + 8], 'little')
        return BoardStatusInput(port, 1, 1, "fold", "scatter descriptor init", 1) if port in (0x03000720, 0x03000724) else None
    linker = getattr(config, 'linker', None)
    poll = _unique(image, _DESCRIPTOR_POLL, 2, 14, (0x26,), ((0, 1), (0x10, 1), (0x20, 1)))
    if poll is None or linker is None or poll[2][0x10] != poll[2][0x20]:
        return None
    offset = poll[2][0] + 4 - linker.data_target
    if not 0 <= offset <= linker.data_size - 4:
        return None
    source = linker.data_source + offset
    port = int.from_bytes(image[source:source + 4], 'little')
    return BoardStatusInput(port, 0x10, 0x10, "fold", "linked descriptor poll", 1) if 0x03000000 <= port < 0x03001000 else None


def end_key_contact(image, profile):
    """Return the direct END contact that shares the matrix scan's candidate filter."""
    if profile.get('sense_address') != 0x03000694 or type(profile.get('presence_site')) is not int:
        return None
    entry = _thumb_function_start(image, profile['presence_site'])
    if entry is None:
        return None
    start = match_thumb_pattern(image, entry, _END, (0x0e,), ((2, 5), (0x0a, 0), (0x14, 4)))
    join = match_thumb_pattern(image, entry + 0xc4, _JOIN, (0x1a, 0x3a), ())
    if start is None or join is None or start[1][0x14] != 0x03000690 or len(set(join[0].values())) != 1:
        return None
    pin = BoardStatusInput(profile["sense_address"], 16, 16, "end", "polled-six-row-bit4-filter-v1", 0)
    return {'sideband_input': {'register': pin.address, 'register_width': 1, 'mask': pin.mask,
                               'polarity': 'active-low', 'event': 0x51, 'release_event': 0xff,
                               'physical_identity': 'unverified', 'read_sites': [entry + 0x16]},
            'sideband_input_contract': {'grammar': pin.evidence,
                                        'dependencies': [(entry, len(_END)), (entry + 0xc4, len(_JOIN))]}}
