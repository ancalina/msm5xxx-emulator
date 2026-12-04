"""Closed three-bar policy with live source flags and an 8/13-count margin."""
import hashlib
import struct

from ...signatures import find_all

# Complete source bodies; only BL relocations and real LDR-literal displacements
# are normalized. The cached-query dispatch tables remain part of the signature.
_SIGNATURES = {
    'bar': (272, 'b15321fff78cea4f278a75c3fa5912863c96b11c677c7a278b983213a0ed728e',
        (2, 10, 18, 40, 70, 132, 146, 238, 262), (48, 52, 74, 88, 104, 150, 170, 204)),
    'producer': (420, '2049f11d3e289afe485b54d3afd7633c00ce9f77a9f2c3d2d01188e326906377',
        (26, 204, 274, 370, 384, 388, 414), (2, 18, 30, 44, 104, 116, 136, 148, 150, 162, 188, 216, 234, 266, 292, 304, 312, 338, 340, 348, 362, 398, 408)),
    'sampler': (208, '068affa8f8c128d0f334de4c341e055e2bceeec3ce57e02fbabd9103415dd931',
        (18, 42, 62, 142, 166, 198), (22, 34, 146, 158)),
    'setter': (388, 'f721fb1e635de8a1831630f67a95d7185e53d31990b1b2c2f474e9baf2cbcdae',
        (370,), (2, 16, 368)),
    'getter': (258, 'ee5725545fc120a9e7fb4ae58769dd64fecee3417caa2abec70b4ba38a8c4774',
        (252,), (2, 16, 250)),
    'bias': (44, '8897629b261cc157b7ef68f4efe671f4e75f16fcff0f92d990659fbb6d7a1b47',
        (6,), ()),
}


def _closed(image, facts, entry, role):
    size, expected, calls, literals = _SIGNATURES[role]
    if entry < 0 or entry & 1 or entry + size > len(image):
        return None
    body = bytearray(image[entry:entry + size])
    values, targets, pools = {}, {}, []
    for offset in literals:
        word = struct.unpack_from('<H', body, offset)[0]
        if word & 0xf800 != 0x4800:
            return None
        value = facts.thumb_literal_value(entry + offset, word >> 8 & 7)
        pool = ((entry + offset + 4) & ~3) + (word & 255) * 4
        if value is None or pool + 4 > len(image):
            return None
        values[offset] = value
        pools.append((pool, pool + 4))
        body[offset] = 0
    for offset in calls:
        target = facts.thumb_call_target(entry + offset)
        if target is None or not 0 <= target < len(image):
            return None
        targets[offset] = target
        body[offset:offset + 4] = bytes(4)
    if hashlib.sha256(body).hexdigest() != expected:
        return None
    return values, targets, (entry, entry + size), tuple(pools)


def find_profile(image, facts, ram_base, ram_size, reader, reader_size, selector):
    matches = []
    for position in find_all(image, bytes.fromhex('69461320')):
        bar_entry = position - 36
        bar = _closed(image, facts, bar_entry, 'bar')
        if bar is None:
            continue
        values, calls, _, _ = bar
        getter_entry = calls[40]
        getter = _closed(image, facts, getter_entry, 'getter')
        if getter is None:
            continue
        for position_ in find_all(image, bytes.fromhex('4b208001281880790028')):
            producer_entry = position_ - 4
            producer = _closed(image, facts, producer_entry, 'producer')
            if producer is None:
                continue
            pv, pc, _, _ = producer
            sampler = _closed(image, facts, pc[26], 'sampler')
            bias = _closed(image, facts, pc[204], 'bias')
            setter = _closed(image, facts, pc[384], 'setter')
            if any(node is None for node in (sampler, bias, setter)):
                continue
            gv, gc, _, _ = getter
            sv, sc, _, _ = sampler
            tv, tc, _, _ = setter
            if (sc[62] != reader or bias[1][6] != getter_entry or
                    gv[2] != tv[2] or gv[16] != tv[16] or gc[252] != tc[370] or
                    sc[198] != pc[274] or pc[274] != pc[414] or
                    pv[2] != pv[44] or pv[2] != pv[148] or pv[2] != values[74] or
                    pv[18] != pv[338] or pv[18] != pv[348] or
                    len({pv[i] for i in (30, 104, 116, 136, 216, 266, 304, 312, 340, 398, 408)}) != 1 or
                    pv[234] != pv[292] or pv[234] != values[150] + 2 or
                    values[88] != values[170] or values[88] != values[204] or
                    values[88] != values[150] + 1 or values[52] + 2 != values[150] or
                    sv[22] != sv[146] or sv[34] != 0x03000660 or sv[158] != sv[34]):
                continue
            root = pv[2]
            flags = (root + pv[150] + 15, pv[162], root + 0x164,
                     root + 0x179, pv[188], gv[2] + 22)
            empty, bar1, bar2 = root + 0x12ab, values[150], values[88]
            margin = values[48] + 1
            spans = ((empty, 1), (bar1, 1), (bar2, 1), (margin, 1),
                     (pv[18], 1), (pv[30] - 0x30, 0x38), (pv[234], 10),
                     (pv[362], 1), (sv[22], 1), (gv[2], 0x50), (gv[16], 16))
            spans += tuple((address, 2 if i == 5 else 1) for i, address in enumerate(flags))
            if not all(ram_base <= address <= ram_base + ram_size - length for address, length in spans):
                continue
            nodes = (bar, producer, sampler, bias, setter, getter)
            pools = {span for node in nodes for span in node[3]}
            for offset in range(0, reader_size, 2):
                word = struct.unpack_from('<H', image, reader + offset)[0]
                if word & 0xf800 == 0x4800:
                    pool = ((reader + offset + 4) & ~3) + (word & 255) * 4
                    pools.add((pool, pool + 4))
            if any(end > len(image) for _, end in pools):
                continue
            matches.append(dict(entry=bar_entry, empty=empty, bar1=bar1, bar2=bar2,
                                margin=13, margin_address=margin, source_bias=flags,
                                selector=selector, raw_bounds=(90, 255),
                                code_intervals=tuple(node[2] for node in nodes) + ((reader, reader + reader_size),),
                                literal_intervals=tuple(sorted(pools))))
    return matches[0] if len(matches) == 1 else None
