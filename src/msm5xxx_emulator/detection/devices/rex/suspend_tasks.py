"""REX suspend-byte tasks with signal-only intrusive timers."""
import re
import struct
from ...arm import thumb_bl_target, thumb_literal_value
from .tasks import _matches, _positions
from .callback_tasks import _CALLBACK_WAIT

_SELECT_SUSPEND = (
    0x6980, 0x4908, 0xE000, 0x6980, 0x1DC2, 0x3219, 0x6088, 0x7B12, 0x2A00, 0xD1F8,
    0x6902, 0x2A00, 0xD1F5, 0x6A02, 0x2A00, 0xD1F2, 0x4770,
)

_SET_SUSPEND = (
    0xB5F0, 0x1C07, 0x1C0C, 0xF1CB, 0xFB06, 0x1C05, 0x68B8, 0x2800, 0xD106, 0x4911,
    0x6079, 0x6808, 0x6038, 0x6808, 0x6047, 0x600F, 0x68BE, 0x60BC, 0x2C00, 0xD10C,
    0xCF03, 0x3F08, 0x6008, 0x6878, 0x6839, 0x6048, 0x6939, 0x2900, 0xD007, 0x68F8,
    0xF1CB, 0xFBA7, 0xE003, 0x370C, 0xCF03, 0xF1CB, 0xFBA8, 0x2D00, 0xD101, 0xF1CB,
    0xFAEE, 0x1C30, 0xBCF0, 0xBC08, 0x4718,
)

_TICK_SUSPEND = (
    0xB5F0, 0x1C07, 0x480F, 0x4E0F, 0x2500, 0x3E14, 0x6800, 0xE013, 0x6881, 0x6804,
    0x42B9, 0xD80C, 0x6085, 0x6842, 0x6014, 0x6841, 0x6802, 0x6051, 0x6901, 0x2900,
    0xD005, 0x68C0, 0xF1CB, 0xFB70, 0xE001, 0x1BC9, 0x6081, 0x1C20, 0x42B0, 0xD1E9,
    0xBCF0, 0xBC08, 0x4718,
)

_CTOR_SUSPEND = (
    0xB5FF, 0xAA01, 0x1C07, 0xCA05, 0x1C1E, 0x1880, 0x1FC1, 0x393D, 0x1C0D, 0x2400,
    0x2033, 0xF1CC, 0xF9FB, 0x1D29, 0x9809, 0xF1CC, 0xF9F7, 0x1DE9, 0x3101, 0x980A,
    0xF1CC, 0xF9F2, 0x1DE9, 0x3125, 0x9801, 0xF1CC, 0xF9ED, 0x1DE9, 0x3131, 0x482C,
    0xF1CC, 0xF9E8, 0x1DE9, 0x3135, 0x4829, 0xF1CC, 0xF9E3, 0x603D, 0x9801, 0x1DFD,
    0x6078, 0x9A02, 0x2000, 0x60B8, 0x647A, 0x60F8, 0x6138, 0x617E, 0x6238, 0x6278,
    0x62B8, 0x990C, 0x3519, 0x7329, 0x1DF9, 0x3129, 0x643F, 0x73C8, 0x980B, 0x2800,
    0xD00D, 0x980B, 0x1939, 0x5D00, 0x3130, 0x7108, 0x2800, 0xD006, 0x1C60, 0x0400,
    0x0C00, 0x1C21, 0x1C04, 0x290B, 0xDBF1, 0x2E00, 0xD100, 0xE024, 0xF1CB, 0xFA22,
    0x1C04, 0x4813, 0x4A12, 0x6980, 0x3270, 0xE000, 0x6980, 0x6941, 0x42B1, 0xD901,
    0x4290, 0xD1F9, 0x69C1, 0x61B8, 0x61F9, 0x69C1, 0x618F, 0x490B, 0x61C7, 0x390C,
    0x6888, 0x6940, 0x42B0, 0xD205, 0x7B28, 0x2800, 0xD102, 0x608F, 0xF1CB, 0xF9A6,
    0x2C00, 0xD000, 0xE001, 0xF1CB, 0xFA0B, 0xBCFF, 0xBC08, 0x4718,
)

_BOOT_SUSPEND = (
    0x492A, 0x2300, 0x6008, 0x482A, 0x2200, 0x8183, 0x1DC8, 0x304D, 0x6083, 0x60C3,
    0x6103, 0x6003, 0x3014, 0x3154, 0x6048, 0x3814, 0x3114, 0x6008, 0x3014, 0x6043,
    0x3014, 0x395C, 0x6188, 0x3870, 0x61C3, 0x3070, 0x6183, 0x3870, 0x3170, 0x61C8,
    0x397C, 0x3070, 0x6048, 0x6088, 0x9203, 0x4A1F, 0xA11A, 0x2000, 0x9102, 0x9200,
    0x2201, 0x4916, 0x0292, 0x31C4, 0x9001, 0x1FC8, 0x3841, 0xF7FF, 0xFE51,
)

_WRAPPER_SUSPEND = (
    0xB5FF, 0xB086, 0x1C0F, 0x1C0C, 0x9812, 0x9B11, 0xAE0F, 0x0789, 0x0F89, 0xCE60,
    0xD001, 0x1D3A, 0x1A54, 0x2200, 0x9205, 0x9500, 0x9A08, 0x9003, 0x1BE0, 0x1A12,
    0x2100, 0x9104, 0x9302, 0x9601, 0x9B09, 0x1C21, 0x9806, 0xF7FF, 0xFF69, 0xB00A,
    0xBCF0, 0xBC08, 0x4718,
)


def find_suspend_task_profile(image):
    candidates = []
    constructors = list(_positions(image, _CTOR_SUSPEND))
    for wait in _positions(image, _CALLBACK_WAIT):
        base = thumb_literal_value(image, wait + 8, 5)
        selector = thumb_bl_target(image, wait + 26)
        timer_set = thumb_bl_target(image, wait + 68)
        tick = wait - 72
        if (base is None or base & 3 or base < 0x100000 or selector is None or
            not _matches(image, selector, _SELECT_SUSPEND) or
            thumb_literal_value(image, selector + 2, 1) != base or timer_set is None or
            not _matches(image, timer_set, _SET_SUSPEND) or
            thumb_bl_target(image, wait + 74) != wait or
            not _matches(image, tick, _TICK_SUSPEND)):
            continue
        head = thumb_literal_value(image, timer_set + 18, 1)
        if (head is None or thumb_literal_value(image, tick + 4, 0) != head or
            thumb_literal_value(image, tick + 6, 6) != head or
            thumb_bl_target(image, timer_set + 60) != thumb_bl_target(image, tick + 44)):
            continue
        matching = [ctor for ctor in constructors if
            thumb_literal_value(image, ctor + 162, 0) == base + 12 and
            thumb_literal_value(image, ctor + 164, 2) == base + 12 and
            thumb_literal_value(image, ctor + 194, 1) == base + 12]
        if len(matching) != 1:
            continue
        constructor = matching[0]
        profile = dict(signature='rex-intrusive-suspend20-v1', current=base + 4,
            task_head=base + 12, task_next=24, task_prev=28, priority_offset=20,
            name_offset=52, name_size=12, status_byte=44, status_word=32,
            idle_tcb=None, idle_pc=None, wait=wait, selector=selector, constructor=constructor,
            timer_head=head, timer_tail=head - 20, timer_set=timer_set,
            timer_tick=tick, timer_signal_only=True, entries={})
        bootstraps = []
        for match in re.finditer(b"\x00\x23\x08\x60", image):
            boot = match.start() - 2
            if (not _matches(image, boot, _BOOT_SUSPEND) or
                thumb_literal_value(image, boot, 1) != base or
                thumb_literal_value(image, boot + 82, 1) != base or
                thumb_literal_value(image, boot + 70, 2) != wait + 85 or
                image[wait + 84:wait + 86] != b"\xfe\xe7" or head != base + 104):
                continue
            name_word = struct.unpack_from('<H', image, boot + 72)[0]
            name = ((boot + 76) & ~3) + (name_word & 255) * 4
            wrapper = thumb_bl_target(image, boot + 94)
            if (image[name:name + 14] != b"REX Idle Task\0" or wrapper is None or
                not _matches(image, wrapper, _WRAPPER_SUSPEND) or
                thumb_bl_target(image, wrapper + 54) != constructor):
                continue
            bootstraps.append(boot)
        if len(bootstraps) == 1:
            profile.update(idle_tcb=base + 124, idle_pc=wait + 84,
                           idle_layout=5, bootstrap=bootstraps[0])
        candidates.append(profile)
    return candidates[0] if len(candidates) == 1 else None
