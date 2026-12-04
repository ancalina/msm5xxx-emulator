"""Code-proven intrusive REX task and signal-timer layout."""
from __future__ import annotations

import re
import struct

from ...arm import thumb_bl_target, thumb_literal_value

_WAIT = (
    0xB5B0, 0x1C07, 0xF1A5, 0xFA18, 0x4D0C, 0x1C04, 0x6868, 0x68C1, 0x4039, 0xD109,
    0x6107, 0x1DE8, 0x3005, 0x6980, 0x60A8, 0x6901, 0x2900, 0xD1FA, 0xF1A5, 0xF9AA,
    0x6868, 0x2C00, 0x68C7, 0xD101, 0xF1A5, 0xFA0E, 0x1C38, 0xBCB0, 0xBC08, 0x4718,
)

_TICK = (
    0xB5F0, 0x1C04, 0xF124, 0xFD3A, 0x1C05, 0x4810, 0x1FC6, 0x3E0D, 0x6807, 0xE012,
    0x68B8, 0x42A0, 0xD80C, 0x2000, 0x60B8, 0xCF03, 0x3F08, 0x6008, 0x6878, 0x6839,
    0x6048, 0x68F8, 0x6939, 0xF7FF, 0xFF74, 0xE001, 0x1B00, 0x60B8, 0x683F, 0x42B7,
    0xD1EA, 0x2D00, 0xD101, 0xF124, 0xFD29, 0xBCF0, 0xBC08, 0x4718,
)

_INIT = (
    0xB5F0, 0x1C07, 0x1C0E, 0x1C1D, 0x0050, 0x0880, 0x0080, 0x1840, 0x1FC1, 0x393D,
    0x1C0C, 0x2033, 0xF125, 0xF883, 0x1D21, 0x9805, 0xF125, 0xF87F, 0x1DE1, 0x3101,
    0x9806, 0xF125, 0xF87A, 0x1DE1, 0x3131, 0x4816, 0xF125, 0xF875, 0x1DE1, 0x3135,
    0x4814, 0xF125, 0xF870, 0x2000, 0x60B8, 0xC750, 0x3F08, 0x60F8, 0x6138, 0x617D,
    0x2D00, 0xD019, 0xF124, 0xFCB7, 0x490E, 0x6989, 0x694A, 0x42AA, 0xD8FB, 0x69CA,
    0x61B9, 0x61FA, 0x69CA, 0x6197, 0x4A09, 0x61CF, 0x3A0C, 0x6891, 0x6949, 0x42A9,
    0xD200, 0x6097, 0x2800, 0xD101, 0xF124, 0xFCAF, 0xF124, 0xFC53, 0xBCF0, 0xBC08,
    0x4718,
)


_BOOTSTRAP = (
    0x491B, 0x2300, 0x6008, 0x1DC8, 0x30B9, 0x8183, 0x312C, 0x608B, 0x60CB, 0x610B,
    0x3880, 0x6048, 0x600B, 0xC00A, 0x1DC8, 0x3021, 0x3920, 0x6188, 0x61CB, 0x61C1,
    0x6183, 0x390C, 0x6048, 0x6088, 0x4910, 0x2200, 0x9201, 0x9100, 0x1DC1, 0x2228,
    0x3119, 0xF7FF, 0xFF2E,
)


def _matches(image: bytes, position: int, template: tuple[int, ...]) -> bool:
    if position < 0 or position + len(template) * 2 > len(image):
        return False
    words = struct.unpack_from(f"<{len(template)}H", image, position)
    index = 0
    while index < len(template):
        expected, actual = template[index], words[index]
        if expected & 0xF800 == 0xF000:
            if actual & 0xF800 != 0xF000 or words[index + 1] & 0xE800 != 0xE800:
                return False
            index += 2
            continue
        mask = 0xFF00 if expected & 0xF800 in (0x4800, 0xA000) else 0xFFFF
        if actual & mask != expected & mask:
            return False
        index += 1
    return True


def _positions(image: bytes, template: tuple[int, ...]):
    anchor = struct.pack("<H", template[0]) if template[1] & 0xF800 == 0x4800 else struct.pack("<2H", *template[:2])
    position = 0
    while (position := image.find(anchor, position)) >= 0:
        if not position & 1 and _matches(image, position, template):
            yield position
        position += 1


def _entries(image: bytes, constructor: int) -> dict[int, int]:
    """Close direct literal TCB/entry arguments to this proven constructor."""
    result = {}
    conflicts = set()
    calls = re.finditer(rb"[\x00-\xff][\xf0-\xf7][\x00-\xff][\xf8-\xff]", image)
    for match in calls:
        call = match.start()
        if call & 1 or thumb_bl_target(image, call) != constructor:
            continue
        # shortcut: straight-line literal arguments only; extend for computed TCB/entry pointers.
        registers = [None] * 8
        entry = None
        for site in range(max(0, call - 40), call, 2):
            word = struct.unpack_from("<H", image, site)[0]
            if word & 0xF800 == 0x4800:
                register = word >> 8 & 7
                registers[register] = thumb_literal_value(image, site, register)
            elif word & 0xF800 == 0x2000:
                registers[word >> 8 & 7] = word & 255
            elif word & 0xF800 == 0x0000:
                value = registers[word >> 3 & 7]
                registers[word & 7] = (value << (word >> 6 & 31)) & 0xFFFFFFFF if value is not None else None
            elif word & 0xFE00 == 0x1C00:
                value = registers[word >> 3 & 7]
                registers[word & 7] = (value + (word >> 6 & 7)) & 0xFFFFFFFF if value is not None else None
            elif word & 0xF800 == 0x3000:
                register = word >> 8 & 7
                value = registers[register]
                registers[register] = value + (word & 255) if value is not None else None
            elif word & 0xF800 == 0x9000:
                if word & 255 == 0:
                    entry = registers[word >> 8 & 7]
            else:
                registers = [None] * 8
                entry = None
        tcb = registers[0]
        if tcb and entry and entry & 1 and entry < len(image):
            if tcb in conflicts:
                continue
            if tcb in result and result[tcb] != entry:
                result.pop(tcb)
                conflicts.add(tcb)
            else:
                result[tcb] = entry
    return result


def _find_plain_task_profile(image: bytes) -> dict | None:
    """Require wait, stack construction and timer mutation to agree on globals."""
    candidates = []
    ticks = list(_positions(image, _TICK))
    constructors = list(_positions(image, _INIT))
    for wait in _positions(image, _WAIT):
        base = thumb_literal_value(image, wait + 8, 5)
        if base is None or base & 3 or base < 0x100000:
            continue
        matching_constructors = [constructor for constructor in constructors if
            thumb_literal_value(image, constructor + 88, 1) == base + 12 and
            thumb_literal_value(image, constructor + 108, 2) == base + 12]
        if len(matching_constructors) != 1:
            continue
        constructor = matching_constructors[0]
        matching_ticks = [tick for tick in ticks if thumb_literal_value(image, tick + 10, 0) == base + 64]
        if len(matching_ticks) != 1:
            continue
        profile = dict(signature="rex-intrusive-32-v1", current=base + 4,
            task_head=base + 12, timer_head=base + 64, timer_tail=base + 44,
            idle_tcb=None, idle_pc=None, wait=wait, constructor=constructor,
            timer_tick=matching_ticks[0], entries=_entries(image, constructor))
        bootstraps = []
        for match in re.finditer(b"\x00\x23\x08\x60\xc8\x1d", image):
            boot = match.start() - 2
            if (_matches(image, boot, _BOOTSTRAP) and
                thumb_literal_value(image, boot, 1) == base and
                thumb_bl_target(image, boot + 62) == constructor):
                entry = thumb_literal_value(image, boot + 48, 1)
                if entry is not None and entry & 1 and image[entry - 1:entry + 1] == b"\xfe\xe7":
                    bootstraps.append((boot, entry - 1))
        if len(bootstraps) == 1:
            boot, idle = bootstraps[0]
            profile.update(idle_tcb=base + 84, idle_pc=idle, idle_layout=0, bootstrap=boot)
        # shortcut: task inspection does not require an idle binding; enable warp only after its bootstrap is closed.
        candidates.append(profile)
    return candidates[0] if len(candidates) == 1 else None


def find_task_profile(image: bytes) -> dict | None:
    profile = _find_plain_task_profile(image)
    if profile is not None:
        return profile
    from .callback_tasks import find_callback_task_profile
    profile = find_callback_task_profile(image)
    if profile is not None:
        return profile
    from .backend_tasks import find_backend_task_profile
    profile = find_backend_task_profile(image)
    if profile is not None:
        return profile
    from .single_tasks import find_single_task_profile
    profile = find_single_task_profile(image)
    if profile is not None:
        return profile
    from .signal_tasks import find_signal_task_profile
    profile = find_signal_task_profile(image)
    if profile is not None:
        return profile
    from .suspend_tasks import find_suspend_task_profile
    return find_suspend_task_profile(image)
