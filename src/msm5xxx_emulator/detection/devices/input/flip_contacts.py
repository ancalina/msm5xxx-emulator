"""Flip level and END contact of the polled six-row keypad driver."""
from __future__ import annotations

from msm5xxx_emulator.core.config import BoardStatusInput
from msm5xxx_emulator.detection.arm import _thumb_function_start
from msm5xxx_emulator.detection.contracts import match_thumb_pattern
from msm5xxx_emulator.detection.facts import facts_for

# shortcut: only these linked Thumb poll/key grammars are recognized; extend when another code-backed layout is proven.
# level = (port[8] & 2) == 2; post 6 when it became set, 8 when it became clear.
_POLL = bytes.fromhex('64490120097a02231940022900d000200006000e05905e490598c97b88422dd005985b49c873'
                      '7bf095f90004000c009005990620002900d1082007063f0e5449087b032802d1ff20fff730fe381cfff7')
_INIT = bytes.fromhex('524c0120217a02231940022900d000204f4ff873f97b0620002900d108200006000efff703fb')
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


def find_flip_status(image):
    """Return the flip contact, open by default, when boot and poll post the same events."""
    poll = _unique(image, _POLL[:-2], 2, 14, (0x26, 0x48), ((0, 1), (0x16, 1), (0x22, 1), (0x3e, 1)))
    init = _unique(image, _INIT, 2, 14, (0x22,), ((0, 4), (0x10, 7)))
    if poll is None or init is None:
        return None
    at, calls, values = poll
    sink = facts_for(image).thumb_call_target(at + 0x4e)
    port = values[0]
    if (port != init[2][0] or not 0x03000000 <= port < 0x03001000
            or {values[0x16], values[0x22], values[0x3e]} != {init[2][0x10]}
            or sink is None or {calls[0x48], init[1][0x22]} != {sink}):
        return None
    return BoardStatusInput(port + 8, 2, 2)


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
            found.add(BoardStatusInput(port, 8, 8))
    return next(iter(found)) if len(found) == 1 else None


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
    return {'sideband_input': {'register': 0x03000694, 'register_width': 1, 'mask': 16,
                               'polarity': 'active-low', 'event': 0x51, 'release_event': 0xff,
                               'physical_identity': 'unverified', 'read_sites': [entry + 0x16]},
            'sideband_input_contract': {'grammar': 'polled-six-row-bit4-filter-v1',
                                        'dependencies': [(entry, len(_END)), (entry + 0xc4, len(_JOIN))]}}
