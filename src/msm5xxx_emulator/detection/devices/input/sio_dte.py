"""Detect the SIO ioctl DTE-ready query and its active-low GPIO input."""
from __future__ import annotations

import re

from msm5xxx_emulator.core.config import BoardStatusInput
from msm5xxx_emulator.detection.facts import facts_for


def _half(image, at):
    return int.from_bytes(image[at:at + 2], 'little') if 0 <= at <= len(image) - 2 else -1


def _branch(image, at):
    op = _half(image, at)
    if op & 0xf800 != 0xe000:
        return None
    disp = op & 0x7ff
    return at + 4 + ((disp ^ 0x400) - 0x400) * 2


def find_sio_dte_input(image: bytes) -> BoardStatusInput | None:
    facts = facts_for(image)
    found = set()
    # The case stores the sampled bit and then inverts it for ioctl callers.
    # shortcut: this Thumb jump-table compiler layout is the proven SIO class;
    # upgrade when another complete dispatcher and caller chain is verified.
    marker = bytes.fromhex('396801200870')
    pos = 0
    while (pos := image.find(marker, pos)) >= 0:
        start = pos - 12
        pos += 2
        if start < 0 or start & 1:
            continue
        load, read, move, ands, cmp_, branch = (_half(image, start + 2 * i) for i in range(6))
        mask = move & 0xff
        if (load & 0xff00 != 0x4800 or read & 0xf83f != 0x7800 or
            move & 0xff00 != 0x2300 or not mask or mask & (mask - 1) or
            ands != 0x4018 or cmp_ != 0x2800 | mask or branch != 0xd103):
            continue
        if image[start + 18:start + 26] != bytes.fromhex('01e0386802703968'):
            continue
        if image[start + 26:start + 38] != bytes.fromhex('01200a78002a00d000200870'):
            continue
        base = facts.thumb_literal_value(start, 0)
        address = None if base is None else base + ((read >> 6) & 31)
        if address is None or not 0x03000000 <= address < 0x03800000:
            continue
        for entry in range(max(0, start - 0x400) & ~1, start, 2):
            # r2 is ioctl number, r3 its output pointer; table is indexed by r6.
            if image[entry:entry + 10] != bytes.fromhex('f0b5161c1f1c00228d00'):
                continue
            if (_half(image, entry + 10) & 0xff00 != 0x2e00 or
                (_half(image, entry + 10) & 0xff) <= 10 or
                _half(image, entry + 12) & 0xff00 != 0x4c00 or
                _half(image, entry + 14) & 0xff00 != 0xd200 or
                image[entry + 18:entry + 24] != bytes.fromhex('9b5d5b009f44')):
                continue
            adr = _half(image, entry + 16)
            if adr & 0xff00 != 0xa300:
                continue
            table = ((entry + 20) & ~3) + (adr & 0xff) * 4
            if table + 10 >= len(image):
                continue
            case_jump = entry + 26 + image[table + 10] * 2
            case = _branch(image, case_jump)
            if case is None or case > start or start - case > 24:
                continue
            if (_half(image, case) != 0x2900 or _half(image, case + 2) & 0xff00 != 0xd000 or
                case + 6 + (_half(image, case + 2) & 0xff) * 2 != start):
                continue
            # Find the wrapper preserving the command and output pointer and a
            # caller issuing ioctl 10 through that same wrapper.
            p = 0
            while (p := image.find(bytes.fromhex('2a1c231c'), p)) >= 0:
                call = p + 4
                p += 2
                if facts.thumb_call_target(call) != entry:
                    continue
                wrapper = image.rfind(bytes.fromhex('f0b5141c0d1c071c'), max(0, call - 100), call)
                if wrapper < 0:
                    continue
                q = 0
                while (q := image.find(bytes.fromhex('0a21'), q)) >= 0:
                    if not q & 1:
                        call = q + 2
                        # Some callers load the signed stream number into r0
                        # between selecting ioctl 10 and calling the wrapper.
                        if _half(image, call) & 0xfe07 == 0x5e00:
                            call += 2
                        if facts.thumb_call_target(call) == wrapper:
                            found.add(BoardStatusInput(address, mask, mask))
                            break
                    q += 2
    if not found:
        return _direct_ioctl_dte(image, facts)
    return next(iter(found)) if len(found) == 1 else None


# ioctl(port, stream, number, out): r1 = 1, bounded halfword jump table on r2.
_DIRECT_ENTRY = re.compile(rb'\xf0\xb5\x06\x1c\x08\x1c\x1f\x1c\x8c\x00\x01\x21.\x2a.[\x48-\x4f]\x04\xd2\x03\xa3'
                           rb'\x9b\x18\x9b\x5a\xdb\x18\x9f\x44', re.S)
# Stream 0 samples the pin into *out (1 when high) and then inverts *out.
_DIRECT_CASE = re.compile(rb'\x00\x28.\xd0\x01\x28.\xd0', re.S)
_DIRECT_SAMPLE = re.compile(rb'.\x48(.\x30)?(..)(..)\x02\xd3\x38\x68\x01\x70\x02\xe0\x3a\x68\x00\x20\x10\x70'
                            rb'\x38\x68\x02\x78\x00\x2a\x00\xd0\x00\x21\x01\x70', re.S)


def _direct_ioctl_dte(image, facts):
    """The same query when the case reads the GPIO port address directly."""
    found, calls = set(), None
    for match in _DIRECT_ENTRY.finditer(image):
        entry = match.start()
        table = ((entry + 0x16) & ~3) + 0xc
        if entry & 1 or image[entry + 12] <= 10 or table + 22 > len(image):
            continue
        case = entry + 0x1e + 2 * _half(image, table + 20)
        if _DIRECT_CASE.match(image, case) is None:
            continue
        stream0 = case + 6 + 2 * ((image[case + 2] ^ 0x80) - 0x80)
        sample = _DIRECT_SAMPLE.match(image, stream0)
        if sample is None:
            continue
        add = int.from_bytes(sample.group(1), 'little') & 0xff if sample.group(1) else 0
        load, shift = (int.from_bytes(sample.group(index), 'little') for index in (2, 3))
        base = facts.thumb_literal_value(stream0, 0)
        count = shift >> 6 & 31
        if (base is None or load & 0xf83f != 0x7800 or shift & 0xf83f != 0x0800 or not 0 < count <= 8):
            continue
        address = base + add + (load >> 6 & 31)
        if not 0x03000600 <= address < 0x03000800:
            continue
        # A wrapper of the ioctl is called with ioctl number 10.
        calls = facts.call_candidates() if calls is None else calls
        wrappers = {site for site, target in calls if target == entry}
        wrappers = {image.rfind(b'\xf0\xb5', max(0, site - 0x40), site) for site in wrappers}
        if any(target in wrappers and _half(image, site - 2) == 0x210a for site, target in calls):
            mask = 1 << (count - 1)
            found.add(BoardStatusInput(address, mask, mask))
    return next(iter(found)) if len(found) == 1 else None
