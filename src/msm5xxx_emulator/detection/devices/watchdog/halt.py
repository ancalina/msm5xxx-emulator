"""Byte-pulse watchdog whose failure paths stop in an interrupt-locked halt.

The periodic owner counts down a report table read from its own literal, and
the firmware recovers from fatal states by locking interrupts and branching to
itself until the watchdog resets the board. No guest code is patched.
"""

from __future__ import annotations
import re
from msm5xxx_emulator.detection.contracts import BodySpec
from msm5xxx_emulator.detection.facts import facts_for
from msm5xxx_emulator.detection.devices.watchdog.rules import _ram, _WAIT_SPEC, DEFAULT_TIMEOUT_MS
from msm5xxx_emulator.detection.devices.watchdog.leaf import leaf_services
from msm5xxx_emulator.detection.devices.watchdog.rebuild import _irq_veneer

# Ten timed pet periods, then one report byte per table entry; an expired
# entry with a positive reload pets once, otherwise it is disabled (0xFF).
_TASK = { 0x0: 0xB5F0, 0x8: 0x2700, 0xA: 0x2501, 0xC: 0x036D, 0xE: 0x2264, 0x10: 0x200D, 0x12: 0x02C0, 0x1A: 0x1C04, 0x20: 0x0BE0, 0x22: 0xD301, 0x28:
    0x0BA0, 0x2A: 0xD307, 0x2C: 0x2108, 0x2E: 0x1C30, 0x34: 0x1C29, 0x3C: 0x3701, 0x3E: 0x043F, 0x40: 0x0C3F, 0x42: 0x2F0A, 0x44: 0xDBE3, 0x48: 0x2200, 0x4C:
    0x24FF, 0x4E: 0x351C, 0x50: 0x5CA8, 0x52: 0x3801, 0x54: 0x0600, 0x56: 0x0E00, 0x58: 0x54A8, 0x5A: 0xD109, 0x5C: 0x00D0, 0x5E: 0x1A80, 0x60: 0x19C0, 0x62:
    0x7980, 0x64: 0x2800, 0x66: 0xDD02, 0x6C: 0xE000, 0x6E: 0x54AC, 0x70: 0x3201, 0x72: 0x0412, 0x74: 0x0C12, 0x78: 0xD3EA, 0x7A: 0xE7C5, }
_COUNT = 0x76  # CMP r2, #entries; the entry count is read from the code.
_LITERALS = {0x06: 6, 0x14: 1, 0x36: 0, 0x46: 5, 0x4A: 7}
_CALLS = (0x02, 0x16, 0x1C, 0x24, 0x30, 0x38, 0x68)
_TASK_SPEC = BodySpec(0x7C, tuple(sorted([(off, op, 0xFFFF) for off, op in _TASK.items()] + [(_COUNT, 0x2A00, 0xFF00)])), tuple(sorted(_LITERALS.items())),
    _CALLS)
# PUSH {lr}; BL interrupt lock; B next; B self.
_HALT_SPEC = BodySpec.thumb(10, {0: 0xB500, 6: 0xE7FF, 8: 0xE7FE}, calls=(2,))
_HALT_ANCHOR = re.compile(rb"\x00\xb5[\x00-\xff]{4}\xff\xe7\xfe\xe7")
_BL = re.compile(rb"(?=[\x00-\xff][\xf0-\xf7][\x00-\xff][\xf8-\xff])")


def _halts(image: bytes) -> list[int]:
    """Return interrupt-locked self-branches that at least one BL reaches."""
    facts = facts_for(image)
    halts = []
    for match in _HALT_ANCHOR.finditer(image):
        entry = match.start()
        body = _HALT_SPEC.match(facts, entry)
        if body is not None and _irq_veneer(image, body.targets[2], False):
            halts.append(entry)
    if not halts:
        return []
    called = {facts.thumb_call_target(m.start()) for m in _BL.finditer(image) if not m.start() & 1}
    return [entry for entry in halts if entry in called]


def find_halt_watchdog_profile(image: bytes):
    facts = facts_for(image)
    services = leaf_services(facts)
    if not services:
        return None
    candidates = []
    for task in facts.string_candidates(bytes.fromhex("f0b5")):
        body = _TASK_SPEC.match(facts, task)
        if body is None:
            continue
        values, calls = body.values, body.targets
        service, count = calls[0x1C], image[task + _COUNT]
        timer, table = values[0x14], values[0x4A]
        wait = _WAIT_SPEC.match(facts, calls[0x16])
        if (service not in services or calls[0x68] != service or calls[0x02] in (service, task) or wait is None or wait.targets[8] == wait.targets[14]
                or values[0x46] != timer or not _ram(timer) or timer & 3 or not _ram(values[0x06]) or not _ram(values[0x36]) or not count
                or not 0 <= table <= len(image) - count * 7):
            continue
        candidates.append((task, service, count))
    if len(candidates) != 1:
        return None
    halts = _halts(image)
    if not halts:
        return None
    task, service, count = candidates[0]
    return dict(signature="thumb-byte-leaf-dog-halt-v1", image_size=len(image), register=services[service][8], mask=1, timeout_ms=DEFAULT_TIMEOUT_MS,
        service_address=service, task_address=task, suppression_address=services[service][0], shadow_address=None, wait_argument=100, report_count=count,
        report_stride=7, halt_address=halts[0])
