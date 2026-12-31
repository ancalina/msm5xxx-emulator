"""Firmware-linked DSP host image transfer profiles."""
from __future__ import annotations

from msm5xxx_emulator.detection.facts import facts_for
from msm5xxx_emulator.detection.values import CodeAddress


_WORD_COUNT = 0x1000
_MSM = (0x03000000, 0x04000000)


def _op(facts, address: int):
    if address < 0 or address & 1:
        return None
    return facts.decode(CodeAddress(address, "thumb"), cache=False)


def _matches(facts, address: int, mnemonic: str, operands: str) -> bool:
    instruction = _op(facts, address)
    if instruction is None:
        return False
    compact = instruction.op_str.lower().replace(" ", "")
    return instruction.mnemonic.lower() == mnemonic and compact == operands


def _branch_target(facts, address: int, mnemonic: str) -> int | None:
    instruction = _op(facts, address)
    if (instruction is None or instruction.mnemonic.lower() != mnemonic or
            len(instruction.operands) != 1):
        return None
    return instruction.operands[0].imm


def _copy_helper(facts, entry: int) -> bool:
    """Require the called routine to copy exactly the requested halfwords."""
    sequence = (
        (0x00, "push", "{r7,lr}"),
        (0x02, "movs", "r3,#0"),
        (0x06, "adds", "r7,r3,#0"),
        (0x08, "lsls", "r7,r7,#1"),
        (0x0A, "ldrh", "r7,[r1,r7]"),
        (0x0C, "adds", "r3,#1"),
        (0x0E, "strh", "r7,[r0]"),
        (0x10, "cmp", "r3,r2"),
        (0x14, "pop", "{r7,pc}"),
    )
    if any(not _matches(facts, entry + delta, name, operands)
           for delta, name, operands in sequence):
        return False
    return (_branch_target(facts, entry + 0x04, "b") == entry + 0x10 and
            _branch_target(facts, entry + 0x12, "blt") == entry + 0x06)


def _audio_loader(facts, entry: int) -> int | None:
    """Return the host base only for a closed 0x1000-word loader path."""
    prologue = ((0x00, "push", "{r4,r5,r6,r7,lr}"),
                (0x02, "adds", "r4,r1,#0"),
                (0x04, "adds", "r7,r0,#0"),
                (0x06, "movs", "r0,#0x40"))
    if any(not _matches(facts, entry + delta, name, operands)
           for delta, name, operands in prologue):
        return None
    literal = facts.thumb_literal_value
    base = literal(entry + 0x4A, 1)
    data = literal(entry + 0x6C, 0)
    fill = literal(entry + 0x74, 0)
    repeated_base = literal(entry + 0x76, 1)
    if (base is None or data != base + 12 or repeated_base != base or
            fill != 0xFFFF or
            not _MSM[0] <= base <= _MSM[1] - 0x20 or base & 3):
        return None
    path = ((0x50, "strh", "r0,[r1,#8]"),
            (0x60, "ldr", "r1,[r1,#8]"),
            (0x62, "movs", "r2,#1"),
            (0x64, "lsls", "r2,r2,#0xc"),
            (0x66, "subs", "r7,r2,r1"),
            (0x68, "lsls", "r2,r1,#0x10"),
            (0x6A, "ldr", "r1,[r6,r0]"),
            (0x7A, "strh", "r0,[r1,#0xc]"),
            (0x7C, "subs", "r7,#1"),
            (0x7E, "cmp", "r7,#0"))
    if any(not _matches(facts, entry + delta, name, operands)
           for delta, name, operands in path):
        return None
    helper = facts.thumb_call_target(entry + 0x70)
    if helper is None or not _copy_helper(facts, helper):
        return None
    if _branch_target(facts, entry + 0x80, "bgt") != entry + 0x7A:
        return None
    return base


def find_dsp_host_transfer(image: bytes, *, code_limit: int | None = None) -> dict[str, int] | None:
    """Locate the called audio DSP image upload loop and derive its host port."""
    if not isinstance(image, bytes):
        return None
    limit = len(image) if code_limit is None else min(len(image), code_limit)
    if limit < 16:
        return None
    facts = facts_for(image[:limit])
    profiles = set()
    entries = {target for _, target in facts.call_candidates("thumb")
               if 0 <= target < limit}
    for at in entries:
        base = _audio_loader(facts, at)
        if base is not None:
            profiles.add(base)
    if len(profiles) != 1:
        return None
    audio_base = profiles.pop()
    return {"audio_base": audio_base, "word_count": _WORD_COUNT}


def dsp_host_transfer_property(image: bytes) -> str | None:
    profile = find_dsp_host_transfer(image)
    if profile is None:
        return None
    return "dsp-host-transfer=" + ":".join(
        f"{value:x}" for value in
        (profile["audio_base"], profile["word_count"], profile.get("demod_base", 0),
         profile.get("readback_base", 0), profile.get("status_address", 0),
         profile.get("status_value", 0)))
