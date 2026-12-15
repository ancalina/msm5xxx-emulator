"""Periodic tick of the 0xC80 controller, resolved from its descriptor table.

Samsung boards of this generation keep one 28-byte row per interrupt: status
and enable registers, mask, shadow pointers, default and installed callback.
The dispatcher runs from NOR or from internal RAM that a boot loader also
uses, so its copy is chosen by the code it holds rather than by its address.
"""
from __future__ import annotations
import struct
from msm5xxx_emulator.detection.arm import arm_b_word_target
from msm5xxx_emulator.detection.facts import facts_for
from msm5xxx_emulator.detection.startup_reset_copy import reset_linked_copy

_STATUS, _ENABLE, _MASK = 0x03000C80, 0x03000C94, 0x0200
_ROW = 28
_INTERVAL_NS = 5_000_000  # The five-unit policy shared by every REX tick route.

def _literals(image: bytes, start: int, end: int):
    """Yield (site, register, value) for each PC-relative Thumb load."""
    for at in range(start, end - 1, 2):
        op = struct.unpack_from("<H", image, at)[0]
        pool = ((at + 4) & ~3) + (op & 0xFF) * 4
        if op & 0xF800 == 0x4800 and pool + 4 <= len(image):
            yield at, op >> 8 & 7, struct.unpack_from("<I", image, pool)[0]

def _dispatcher(image: bytes, masks: int, banks: int) -> tuple[int, int] | None:
    """Return the routine that masks, acknowledges and dispatches each bank."""
    found = {}
    needle, position = struct.pack("<I", masks), -1
    while (position := image.find(needle, position + 1)) >= 0:
        if position & 3:
            continue
        entry = image.rfind(b"\xF0\xB5", max(0, position - 0x300), position)
        if entry < 0 or entry & 1 or entry in found:
            continue
        # POP {r4-r7}; POP {r3}; BX r3.
        end = image.find(bytes.fromhex("f0bc08bc1847"), entry, position)
        if end < 0:
            continue
        loads = list(_literals(image, entry, end))
        status_sites = [(at, register) for at, register, value in loads if value == _STATUS]
        body = [struct.unpack_from("<H", image, at)[0] for at in range(entry, end, 2)]
        def after_status(form, extra=0):
            return any(op & 0xFFF8 == form | register << 3 and (not extra or extra | register << 8 in window)
                for at, register in status_sites for window in (body[(at - entry) // 2 + 1:(at - entry) // 2 + 8],) for op in window)
        # STRH to status+0 and status+4 acknowledges a row by writing its mask
        # back; a third bank is polled as ADD rN,#0x20 and LDRH [rN,#0x10].
        if (any(value == masks for _, _, value in loads) and after_status(0x8000) and after_status(0x8080)
                and after_status(0x8A00, 0x3020) == (banks == 3)):
            found[entry] = end + 6 - entry
    return next(iter(found.items())) if len(found) == 1 else None

def _tick_callback(image: bytes, index: int) -> int | None:
    """Return the callback installed for the row that walks the REX timers."""
    from .rules import _legacy_rex_timer_target
    facts, found = facts_for(image), set()
    for site, register, value in _literals(image, 0, len(image)):
        if register != 1 or not value & 1 or not 0 < value < len(image) - 0x60 or image[site + 2:site + 4] != bytes((index, 0x20)):
            continue
        if facts.thumb_call_target(site + 4) is None:
            continue
        entry = value & ~1
        calls = (facts.thumb_call_target(at) for at in range(entry, entry + 0x58, 2))
        if any(target is not None and 0 <= target < len(image) and _legacy_rex_timer_target(image, target) is not None for target in calls):
            found.add(entry)
    return found.pop() if len(found) == 1 else None

def find_table_tick(image: bytes, *, ram_base: int, ram_size: int, flash_size: int, overlays=()) -> tuple[int, ...] | None:
    """Return the native controller route, or None when any link is open."""
    if len(image) < 0x100:
        return None
    prefix, rows, position = struct.pack("<3I", _STATUS, _ENABLE, _MASK), [], -1
    while (position := image.find(prefix, position + 1)) >= 0:
        if position + _ROW <= len(image):
            masks, active, default, installed = struct.unpack_from("<4I", image, position + 12)
            # The active shadows follow one mask halfword per bank plus a pad.
            banks = (active - masks) // 2 - 1
            if (active - masks in (6, 8) and ram_base <= masks < ram_base + ram_size - 0x1000 and default & 1 and installed == 0):
                rows.append((position, masks, banks))
    if len(rows) != 1:
        return None
    row, masks, banks = rows[0]
    vector = arm_b_word_target(struct.unpack_from("<I", image, 0x18)[0], 0x18)
    if vector is not None and not vector & 3 and 0x20 <= vector <= len(image) - 4 and vector < ram_base:
        # A boot loader in front of the program forwards the vector once.
        vector = arm_b_word_target(struct.unpack_from("<I", image, vector)[0], vector)
    if vector is None or not ram_base <= vector < ram_base + ram_size - 4:
        return None
    table = masks + 4 * (banks + 1)
    dispatcher = _dispatcher(image, masks, banks)
    copy = reset_linked_copy(image, ((vector, 4), (table, _ROW)), ram_base=ram_base, ram_size=ram_size, flash_size=flash_size)
    if dispatcher is None or copy is None:
        return None
    runtime_row, vector_source = copy.target + row - copy.source, copy.source_address(vector, 4)
    index, remainder = divmod(runtime_row - table, _ROW)
    if remainder or not 0 < index < 64 or vector_source is None or vector_source + 4 > len(image):
        return None
    wrapper = arm_b_word_target(struct.unpack_from("<I", image, vector_source)[0], vector)
    callback = _tick_callback(image, index)
    if (callback is None or wrapper is None or wrapper & 3 or not 0 <= wrapper <= len(image) - 0x34
            or struct.unpack_from("<4I", image, wrapper) != (0xE24EE004, 0xE92D540F, 0xE14F0000, 0xE92D0001)):
        return None
    load = struct.unpack_from("<I", image, wrapper + 0x28)[0]
    pool = wrapper + 0x30 + (load & 0xFFF)
    if load & 0xFFFFF000 != 0xE59F3000 or pool + 4 > len(image):
        return None
    slot = struct.unpack_from("<I", image, pool)[0]
    entry, size = dispatcher
    runtime = {entry + item.target - item.source for item in overlays if item.source <= entry and entry + size <= item.source + item.size} or {entry}
    if len(runtime) != 1 or slot & 3 or not ram_base <= slot < ram_base + ram_size - 4:
        return None
    handler = runtime.pop()
    # The controller setup installs exactly this dispatcher: LDR r1,=entry; MOV r0,#0.
    if not any(register == 1 and value == handler | 1 and image[site + 2:site + 4] == b"\x00\x20" for site, register, value in _literals(image, 0, len(image))):
        return None
    route = (_STATUS, _ENABLE, _MASK, _INTERVAL_NS, vector, wrapper, slot, handler, size, runtime_row + 0x14, callback)
    return route + ((3,) if banks == 3 else ())
