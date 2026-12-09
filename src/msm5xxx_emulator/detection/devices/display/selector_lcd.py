"""Source evidence for a selector/data LCD bridge and its clear extent."""
from __future__ import annotations
import struct
from capstone import arm as a
from msm5xxx_emulator.detection.arm import _thumb_function_start
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for


def _register_initialization(image, facts, entries):
    """Find the matching controller setup near a proven window writer."""
    entries = tuple(entries)
    candidates = set()
    for reg in range(8):
        for site in facts.string_candidates(struct.pack('<H', 0x2061 | reg << 8)):
            if site & 1 or not any(abs(site - entry) < 0x2000 for entry in entries):
                continue
            entry = _thumb_function_start(image, site)
            if entry is not None:
                candidates.add(entry)
    targets = {target for _, target in facts.call_candidates()}
    for entry in candidates:
        if not any(entry - offset in targets for offset in range(0, 10, 2)):
            continue
        body = facts.function(CodeAddress(entry, 'thumb'), budget=768)
        if not body.complete or body.unresolved or body.truncated:
            continue
        writes = sorted((u for u in body.accesses if u.operation == 'write'
                         and u.address in (0x1c000000, 0x1c000002) and u.width == 2),
                        key=lambda u: u.instruction.address)
        pairs = set()
        for index in range(len(writes) - 3):
            group = writes[index:index + 4]
            if ([u.address for u in group] == [0x1c000000, 0x1c000002] * 2
                    and [group[0].value, group[2].value] == [0, 1]
                    and type(group[1].value) is int and type(group[3].value) is int):
                pairs.add((group[1].value, group[3].value))
        # shortcut: other setup variants keep their existing path, upgrade
        # when their panel behavior is independently verified.
        if {(0x08, 0x0808), (0x61, 0x001a), (0x70, 0x0003)} <= pairs:
            end = max(pc.address + facts.decode(pc).size for pc in body.instructions)
            return [{'span': [entry, end - entry]}, *(
                {'span': [literal.pool, 4]} for literal in body.literals)]
    return None


def _register_window(image):
    facts = facts_for(image)
    entries = set()
    for reg in range(8):
        for site in facts.string_candidates(struct.pack('<H', 0x2044 | reg << 8)):
            if site & 1 or not any(struct.pack('<H', 0x2045 | other << 8)
                                   in image[site + 2:site + 40] for other in range(8)):
                continue
            entry = _thumb_function_start(image, site)
            if entry is not None:
                entries.add(entry)
    if entries:
        targets = {target for _, target in facts.call_candidates()}
        entries = {entry for entry in entries
                   if any(entry - offset in targets for offset in range(0, 10, 2))}
    found = []
    for entry in entries:
        body = facts.function(CodeAddress(entry, 'thumb'), budget=1024)
        if not body.complete or body.unresolved or body.truncated:
            continue
        writes = sorted((u for u in body.accesses if u.operation == 'write'
                         and u.address in (0x1c000000, 0x1c000002) and u.width == 2),
                        key=lambda u: u.instruction.address)
        for i in range(len(writes) - 7):
            window = writes[i:i + 8]
            if ([u.address for u in window] != [0x1c000000, 0x1c000002] * 4
                    or [u.value for u in window[:3]] != [0, 0x44, 1]
                    or [u.value for u in window[4:7]] != [0, 0x45, 1]):
                continue
            x, y = window[3].value, window[7].value
            if (type(x) is not int or type(y) is not int or x & 255 or y & 255
                    or not 63 <= x >> 8 <= 254 or not 63 <= y >> 8 <= 254):
                continue
            width, height = (x >> 8) + 1, (y >> 8) + 1
            for pixel in writes[i + 8:]:
                if pixel.address != 0x1c000002:
                    continue
                counts = []
                for branch, target in body.back_edges:
                    if target <= pixel.instruction.address <= branch:
                        compare = facts.decode(CodeAddress(branch - 2, 'thumb'))
                        if (compare is not None and compare.id == a.ARM_INS_CMP
                                and len(compare.operands) == 2
                                and compare.operands[1].type == a.ARM_OP_IMM):
                            counts.append(compare.operands[1].imm)
                if width in counts and height in counts and len(counts) >= 2:
                    end = max(pc.address + facts.decode(pc).size for pc in body.instructions)
                    found.append({'base': 0x1c000000, 'mode': 'selector-data',
                                  'width': width, 'height': height,
                                  'evidence': [{'span': [entry, end - entry]}, *(
                                      {'span': [literal.pool, 4]} for literal in body.literals)]})
    if not found or any((item['width'], item['height']) !=
                        (found[0]['width'], found[0]['height']) for item in found[1:]):
        return None
    init = _register_initialization(image, facts, (item['evidence'][0]['span'][0]
                                                    for item in found))
    if init is None:
        return None
    found[0]['evidence'] = [item for result in found for item in result['evidence']]
    found[0]['evidence'].extend(init)
    return found[0]

def find_selector_lcd_profile(image: bytes) -> tuple[dict | None, str]:
    """Require window programming and a matching nested pixel-clear loop."""
    if not isinstance(image, bytes):
        return None, 'selector-lcd-image-not-bytes'
    prefix = struct.pack('<6H', 0x2000, 0x8020, 0x2044, 0x8060, 0x2001, 0x8020)
    found = []
    at = 0
    while True:
        at = image.find(prefix, at)
        if at < 0:
            break
        start = at
        at += 2
        if start & 1 or start + 34 > len(image):
            continue
        words = struct.unpack_from('<17H', image, start)
        if (words[6] & 0xff00 != 0x2100 or words[7:14] != (0x0209, 0x8061, 0x2100, 0x8021, 0x2145, 0x8061, 0x8020) or words[14] & 0xff00 != 0x2000 or words[15:]
            != (0x0200, 0x8060)):
            continue
        width, height = (words[6] & 0xff) + 1, (words[14] & 0xff) + 1
        if not 1 < width < 256 or not 1 < height < 256:
            continue
        bases = []
        for pc in range(max(0, start - 32), start - 3, 2):
            if struct.unpack_from('<3H', image, pc) == (0x2407, 0x2000, 0x06a4):
                bases.append(pc)
        if len(bases) != 1:
            continue
        clear = struct.pack('<6H', 0x802b, 0x806c, 0x3101, 0x0609, 0x0e09, 0x2900 | width)
        stops = []
        for pc in range(start + 34, min(start + 0x180, len(image) - 28), 2):
            if image[pc:pc + 12] != clear:
                continue
            loop = struct.unpack_from('<14H', image, pc)
            if loop[6] != 0xd3f8 or loop[9:14] != (0x3201, 0x0612, 0x0e12, 0x2a00 | height, 0xd3f0):
                continue
            # Between rows, service the watchdog through the established
            # output register without replacing the pixel-write route.
            if loop[7:9] != (0x703b, 0x703e):
                continue
            if struct.unpack_from('<H', image, pc - 2)[0] != 0x2100:
                continue
            stops.append(pc)
        if len(stops) != 1:
            continue
        found.append({'base': 0x1c000000, 'mode': 'selector-data', 'width': width, 'height': height, 'evidence':[{'span':[bases[0], start + 34 - bases[0]]}, {'span':[stops[0]
            - 2, 30]}]})
    if not found:
        register_window = _register_window(image)
        if register_window is not None:
            return register_window, 'accepted'
    if len(found) != 1:
        return None, 'selector-lcd-absent-or-ambiguous'
    return found[0], 'accepted'
