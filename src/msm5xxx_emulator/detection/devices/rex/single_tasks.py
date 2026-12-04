"""REX tasks with singly linked absolute-deadline timer groups."""
from capstone import arm as a
from ...arm import thumb_bl_target, thumb_literal_value
from ...facts import CodeAddress, facts_for
from .tasks import _matches, _positions
from .backend_tasks import _DEFINE
from .deadline_idle import find_deadline_idle

_WAIT_SINGLE = (
    0xB570, 0x1C04, 0xF7FF, 0xFCEC, 0x2800, 0xD004, 0x4A6B, 0x4949, 0x4870, 0xF10B,
    0xEBBE, 0xF7FF, 0xFCF3, 0x2800, 0xD005, 0x2069, 0x0100, 0x4A6D, 0x4943, 0xF10B,
    0xEBB4, 0xF10B, 0xEB88, 0x1C05, 0x4E37, 0x2001, 0x6230, 0x6AB0, 0x68C1, 0x4021,
    0xD10E, 0x6104, 0x6FC1, 0x2900, 0xD004, 0x6F80, 0x2800, 0xDB01, 0xF10B, 0xEBB2,
    0x482F, 0x3038, 0xF7FF, 0xFC44, 0xF10B, 0xEBA0, 0x6AB0, 0x2D00, 0x68C4, 0xD101,
    0xF10B, 0xEB7C, 0x1C20, 0xBD70,
)

_SELECT_SINGLE = (
    0xB5B0, 0x1C04, 0xD104, 0xA2ED, 0xA1F5, 0x48F7, 0xF10B, 0xEF50, 0x6A64, 0x2C00,
    0xD105, 0x48F4, 0xA2F4, 0xA1F1, 0x3008, 0xF10B, 0xEF48, 0x25CF, 0x00AD, 0xE007,
    0x6A64, 0x2C00, 0xD104, 0xA2EF, 0xA1EB, 0x1C28, 0xF10B, 0xEF3C, 0x2058, 0x5D00,
    0x2800, 0xD1F3, 0x6AE0, 0x2800, 0xD1F0, 0x6920, 0x2800, 0xD002, 0x6A20, 0x2800,
    0xDDEA, 0x48F0, 0x62C4, 0xBDB0,
)

_NOTIFY_SINGLE = (
    0xB5FF, 0xB081, 0x1C1E, 0x1C15, 0x1C04, 0x2800, 0x9F0B, 0xD104, 0xA225, 0xA116,
    0x482C, 0xF7DC, 0xFD08, 0x1C20, 0x9902, 0xF7FF, 0xFFBE, 0x2E00, 0xD007, 0x2D00,
    0xD105, 0x4827, 0xA227, 0xA10F, 0x3008, 0xF7DC, 0xFCFA, 0x6065, 0x60A6, 0x980A,
    0x60E0, 0x6167, 0xB005, 0xBDF0,
)

_INIT_SINGLE = (
    0xB570, 0x1C05, 0x1C0C, 0xD100, 0x4C3F, 0xF790, 0xEB40, 0x1C06, 0x68E1, 0x482C,
    0x2900, 0xD102, 0x68C1, 0x60E1, 0x60C4, 0x69AB, 0x2B00, 0xD014, 0x1C01, 0x4283,
    0xD10E, 0x4827, 0x1C22, 0x1C29, 0x3070, 0xF790, 0xEB26, 0x4832, 0xA125, 0x30F0,
    0xF7DC, 0xFC78, 0x1C28, 0xF7FF, 0xFEBD, 0xE002, 0x68C0, 0x4288, 0xD1EB, 0x2E00,
    0xD101, 0xF790, 0xEB22, 0x2140, 0x1C28, 0xF0B9, 0xE960, 0x602C, 0xBD70,
)

_SET_SINGLE = (
    0xB5F8, 0x1C0F, 0x1C1E, 0x1C15, 0x1C04, 0x2800, 0xD106, 0xA200, 0x3A60, 0xA100,
    0x39A0, 0x48E7, 0xF7DC, 0xFC8B, 0x6820, 0x2800, 0xD10D, 0x2300, 0x2200, 0x1C21,
    0x48E3, 0xF790, 0xEA7E, 0xA100, 0x48E0, 0x39BC, 0x3004, 0xF7DC, 0xFBCE, 0x48E0,
    0x6020, 0x1C20, 0x3030, 0x9000, 0x7A00, 0x42B0, 0xD102, 0x6AA0, 0x42B8, 0xD005,
    0x1C31, 0x1C38, 0x62A7, 0xF0BD, 0xE9F0, 0x62E0, 0x6AE7, 0x2D00, 0xD00D, 0x9800,
    0x7A00, 0x42B0, 0xD102, 0x6B20, 0x42A8, 0xD005, 0x1C31, 0x1C28, 0x6325, 0xF0BD,
    0xE9E0, 0x6360, 0x6B65, 0x9800, 0x7206, 0xF790, 0xEA58, 0x1C06, 0x1C20, 0xF7FF,
    0xFDEC, 0xF0BD, 0xE9E6, 0x6260, 0x19C0, 0x61E0, 0x6225, 0x6820, 0x7A01, 0x2900,
    0xD003, 0x1C21, 0xF7FF, 0xFDCB, 0xE005, 0x1C21, 0x48C4, 0xF7FF, 0xFDC6, 0xF7FF,
    0xFD9E, 0x2E00, 0xD101, 0xF790, 0xEA42, 0xBDF8,
)

_REARM_SINGLE = (
    0xB5F8, 0x1C04, 0x1C0F, 0xF10B, 0xEF8A, 0x1C05, 0x2102, 0x1C20, 0xF10B, 0xEF8A,
    0x1C06, 0x6860, 0x68A1, 0xF000, 0xF9DD, 0x2302, 0x2200, 0x1C39, 0x1C20, 0xF10B,
    0xEF86, 0x2D00, 0xD101, 0xF10B, 0xEF88, 0x1C30, 0xBDF8,
)

_COUNTER_SINGLE = (
    0x4A22, 0x6B50, 0x1C01, 0x6B50, 0x4288, 0xD1FB, 0x4770,
)

_INSERT_SINGLE = (
    0xB570, 0x69CA, 0x6806, 0x1B95, 0x1D02, 0xE001, 0x1C1A, 0x323C, 0x6813, 0x2B00,
    0xD003, 0x69DC, 0x1BA4, 0x42AC, 0xD9F6, 0x6188, 0x6810, 0x63C8, 0x6011, 0xBD70,
)


def _import_value(image, site):
    facts = facts_for(image)
    call = facts.decode(CodeAddress(site, 'thumb'))
    if (call is None or call.id != a.ARM_INS_BLX or
        not call.operands or call.operands[0].type != a.ARM_OP_IMM):
        return None
    target = call.operands[0].imm & 0xFFFFFFFF
    literal = facts.literal(CodeAddress(target, 'arm'))
    if literal is None or not literal.value & 1:
        return None
    if literal.register == a.ARM_REG_PC:
        return literal.value
    branch = facts.decode(CodeAddress(target + 4, 'arm'))
    if (literal.register == a.ARM_REG_IP and branch is not None and
        branch.id == a.ARM_INS_BX and branch.operands[0].type == a.ARM_OP_REG and
        branch.operands[0].reg == literal.register):
        return literal.value
    # shortcut: literal-PC and LDR-IP/BX-IP imports only; extend after proving another veneer.
    return None


def _resolve(image, site, bias):
    direct = thumb_bl_target(image, site)
    if direct is not None:
        return direct
    value = _import_value(image, site)
    return (value & ~1) + bias if value is not None else None


def find_single_task_profile(image):
    waits = list(_positions(image, _WAIT_SINGLE))
    if not waits:
        return None
    definitions = list(_positions(image, _DEFINE))
    notifications = list(_positions(image, _NOTIFY_SINGLE))
    rearms = list(_positions(image, _REARM_SINGLE))
    candidates = []
    for wait in waits:
        base = thumb_literal_value(image, wait + 48, 6)
        selector = thumb_bl_target(image, wait + 84)
        if (base is None or base & 3 or base < 0x100000 or selector is None or
            not _matches(image, selector, _SELECT_SINGLE) or
            thumb_literal_value(image, selector + 82, 0) != base or
            thumb_literal_value(image, wait + 80, 0) != base):
            continue
        nearby = [define for define in definitions if wait - 0x1000 < define < wait]
        if len(nearby) != 1:
            continue
        define = nearby[0]
        value = _import_value(image, define + 14)
        if value is None:
            continue
        for notify in notifications:
            bias = notify - (value & ~1)
            if bias < 0 or bias & 3:
                continue
            initialize = thumb_bl_target(image, notify + 30)
            if initialize is None or not _matches(image, initialize, _INIT_SINGLE):
                continue
            registry = thumb_literal_value(image, initialize + 18, 0)
            for rearm in rearms:
                if not define < rearm < wait:
                    continue
                timer_set = _resolve(image, rearm + 38, bias)
                if timer_set is None or not _matches(image, timer_set, _SET_SINGLE):
                    continue
                if thumb_literal_value(image, timer_set + 172, 0) != registry:
                    continue
                insert = thumb_bl_target(image, timer_set + 164)
                if (insert is None or not _matches(image, insert, _INSERT_SINGLE) or
                    thumb_bl_target(image, timer_set + 174) != insert):
                    continue
                counter = _resolve(image, timer_set + 142, bias)
                if counter is None or not _matches(image, counter, _COUNTER_SINGLE):
                    continue
                clock = thumb_literal_value(image, counter, 2)
                group = thumb_literal_value(image, define + 12, 1)
                if clock is None or registry is None or group is None:
                    continue
                candidates.append(dict(signature='rex-single-deadline64-v1',
                    current=base + 40, task_head=base + 56, idle_tcb=None, idle_pc=None,
                    wait=wait, selector=selector, timer_set=timer_set, timer_define=define,
                    timer_initialize=initialize, timer_registry=registry, rex_timer_group=group,
                    tick_register=clock + 52, entries={}, task_next=36, task_prev=40,
                    status_byte=88, status_word=44, callback_count=32, priority_offset=None,
                    timer_words=16, timer_previous=None, timer_group_next=12, rom_bias=bias))
                candidates[-1].update(find_deadline_idle(image, base, wait, bias=bias, single=True))
    return candidates[0] if len(candidates) == 1 else None
