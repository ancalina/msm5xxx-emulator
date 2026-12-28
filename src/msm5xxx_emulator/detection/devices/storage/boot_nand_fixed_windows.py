"""Independently proven main-image windows for fixed-row NAND boots."""
from __future__ import annotations

import struct

from msm5xxx_emulator.detection.facts import facts_for, source_prefix
from .boot_nand_word_windows import (
    _PAGE, _CODE_LIMIT, _UPLOAD_SPANS, _valid_spans,
    _validated_upload_ranges, _callers, _copy_source, _linked_evidence,
    _owners_with_accesses, _constructors, _pointer_field,
    _typed_502_control, _typed_502_evidence,
    _linked_owners,
)

_CALLBACK_WINDOWS = ((0x48000000, _PAGE), (0x50C00000, _PAGE), (0x58C00000, _PAGE))
_MAIN_PAGES = (0x30010000, 0x50203000, 0x62800000, 0x65000000, 0x65800000)
# shortcut: limit upload extents to this 16 MiB aperture and 64 KiB sections;
# widen when linked setup code proves other window geometry.
_UPLOAD_FAMILY_END = _UPLOAD_SPANS[-1][0] + 0x01000000
_UPLOAD_SECTION_SIZE = 0x10000


def _append_page(windows, evidence, base, spans):
    if not spans or any(item is None for item in spans):
        return
    windows.add((base, _PAGE))
    evidence.extend(spans)


def find_fixed_row_main_windows(image: bytes):
    """Return only pages supported by linked accesses in the main code prefix."""
    if not isinstance(image, bytes) or len(image) < 0x10000:
        return None
    prefix = source_prefix(image, min(len(image), _CODE_LIMIT))
    constants = (struct.pack('<I', 0x30010000), b'\x30\x20\x50',
                 struct.pack('<I', 0x65800840))
    constructed = (struct.pack('<HH', 0x2000 | register << 8 | immediate,
                    shift << 6 | register << 3 | register)
                   for immediate, shift in ((0x65, 24), (0xC5, 23))
                   for register in range(8))
    if not any(pattern in prefix for pattern in (*constants, *constructed)):
        return None
    facts = facts_for(prefix)
    callers = _callers(facts)
    windows = set()
    evidence = []

    # This routine has a linked word read from the base of this page.
    for function in _copy_source(facts):
        _append_page(windows, evidence, 0x30010000,
                     _linked_evidence(facts, function, callers))

    # The called clock-control routine commits its mode before continuing
    # peripheral initialization. Preserve the register for subsequent reads.
    for reference in facts.literal_references(0x65800840):
        if reference.instruction.isa != 'thumb':
            continue
        for function in _linked_owners(facts, reference.instruction.address, callers):
            if (function.calls and any(use.operation == 'write'
                    and use.address == 0x65800840 and use.width == 4
                    and use.value == 6 for use in function.accesses)):
                _append_page(windows, evidence, 0x65800000,
                             _linked_evidence(facts, function, callers))

    # Keep timer and signal pages independent: each must close its own source.
    timer_reads = _owners_with_accesses(facts, 0x65, 24, 0x65000000,
        {("read", 0x18, 4), ("read", 0x1C, 4)}, callers)
    timer_writes = _owners_with_accesses(facts, 0x65, 24, 0x65000000,
        {("write", 4, 4), ("write", 0x10, 4), ("write", 0x14, 4)}, callers)
    if timer_reads and timer_writes:
        timer = {function.entry.address: function
                 for function in (*timer_reads, *timer_writes)}
        _append_page(windows, evidence, 0x65000000,
                     [item for function in timer.values()
                      for item in _linked_evidence(facts, function, callers)])

    signal_owners = _owners_with_accesses(facts, 0xC5, 23, 0x62800000,
        {("write", 0, 4), ("write", 8, 4)}, callers)
    pointer_owners = _constructors(facts, 0xC5, 23, callers)
    if signal_owners and any(_pointer_field(facts, function, 0x62800000)
                             for function in pointer_owners):
        signal = {function.entry.address: function
                  for function in (*signal_owners, *pointer_owners)}
        _append_page(windows, evidence, 0x62800000,
                     [item for function in signal.values()
                      for item in _linked_evidence(facts, function, callers)])

    control = _typed_502_control(facts)
    if control is not None:
        _append_page(windows, evidence, 0x50203000,
                     _typed_502_evidence(facts, control))

    if not windows:
        return None
    ordered = sorted(windows)
    merged = []
    for base, length in ordered:
        if merged and merged[-1][0] + merged[-1][1] == base:
            merged[-1] = (merged[-1][0], merged[-1][1] + length)
        else:
            merged.append((base, length))
    unique_evidence = []
    seen = set()
    for item in evidence:
        if item is None:
            continue
        key = (tuple(item.get("span", ())),
               tuple(tuple(span) for span in item.get("extra_spans", ())))
        if key not in seen:
            seen.add(key)
            unique_evidence.append(item)
    return {"version": 1,
            "windows": [{"base": base, "length": length}
                        for base, length in merged],
            "evidence": unique_evidence}


def _independent_upload_windows(profile, image_size):
    ranges = _validated_upload_ranges(profile, image_size)
    base, length = _UPLOAD_SPANS[-1]
    if (ranges is None or not 2 <= len(ranges) <= 8 or profile.get('units') != [2, 4]
            or any(not base <= start < end <= _UPLOAD_FAMILY_END
                   or start // _UPLOAD_SECTION_SIZE != (end - 1) // _UPLOAD_SECTION_SIZE
                   for start, end in ranges)):
        return None
    if not any(start <= base and base + length <= end for start, end in ranges):
        return None
    return [{'base': start, 'length': end - start} for start, end in ranges]


def _independent_word_windows(upload, main, image_size):
    if not isinstance(main, dict) or not _valid_spans(main.get('evidence'), image_size):
        return None
    pages = main.get('windows')
    if (not isinstance(pages, list) or len(pages) != len(_MAIN_PAGES)
            or any(not isinstance(item, dict) or type(item.get('base')) is not int
                   or type(item.get('length')) is not int for item in pages)
            or {(item['base'], item['length']) for item in pages} != {
                (base, _PAGE) for base in _MAIN_PAGES}):
        return None
    ranges = [(base, base + length) for base, length in _CALLBACK_WINDOWS]
    ranges.extend((item['base'], item['base'] + item['length'])
                  for item in (*upload, *pages))
    merged = []
    for start, end in sorted(ranges):
        if merged and start < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return [{'base': start, 'length': end - start} for start, end in merged]
