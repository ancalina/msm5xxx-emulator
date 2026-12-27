"""MA2 register ports proven by the driver's page bit and status register pairs."""
from __future__ import annotations

import re

from msm5xxx_emulator.detection.facts import facts_for

SOURCE_CLASS = "cached-index-port-command-v1"
_CALL = rb'.[\xf0-\xf7].[\xf8-\xff]'
# writer(index, value): r5 = state, r6 = port; if state[1] != index { [port] = index; state[1] = index }; [port + 2] = value
_WRITER = re.compile(rb'\xf0\xb5.\x4d\x07\x1c\x68\x78\x0c\x1c(.)\x26(.[\x00-\x07])\xb8\x42\x09\xd1' + _CALL + rb'\xb4\x70\x00\x28\x01\xd1' + _CALL
                     + rb'\xf0\xbc\x08\xbc\x18\x47' + _CALL + rb'\x37\x70\xb4\x70\x00\x28\x01\xd1' + _CALL + rb'\x6f\x70\xf2\xe7', re.S)
# reader(index): the same with r4 = port; returns [port + 2]
_READER = re.compile(rb'\xb0\xb5.\x4d\x07\x1c\x68\x78(.)\x24(.[\x00-\x07])\xb8\x42\x07\xd1' + _CALL + rb'\xa4\x78\x00\x28\x0b\xd1' + _CALL + rb'\x08\xe0'
                     + _CALL + rb'\x27\x70\xa4\x78\x00\x28\x01\xd1' + _CALL + rb'\x6f\x70\x20\x1c\xb0\xbc\x08\xbc\x18\x47', re.S)
# page(value): value &= 1; write(15, value)
_PAGE = re.compile(rb'\x80\xb5\xc7\x07\xff\x0f\x39\x1c\x0f\x20' + _CALL, re.S)
# page(0); (read(first) << 8) | read(first + 1)
_STATUS = re.compile(rb'\x80\xb5\x00\x20' + _CALL + rb'(.)\x20' + _CALL + rb'\x07\x1c(.)\x20' + _CALL + rb'\x39\x02\x08\x43', re.S)


def _base(match):
    shift = int.from_bytes(match[2], 'little')
    # lsls port, port, #n
    return match[1][0] << (shift >> 6) if shift & 7 == shift >> 3 & 7 else None


# An interrupt handler puts back the saved page, then the saved index: state[2] and state[3].
_RESTORE = re.compile(rb'\x80\xb5(.)\x4f\xb8\x78.{4}\xf8\x78(.)\x21(.[\x00-\x07])\x78\x70\x78\x78\x08\x70\x80\xbc', re.S)

# pin(): returns 1 while the active-low input bit is clear
_PIN = re.compile(rb'(.)\x48(.[\x78-\x7f])(.[\x08\x09])\x01\xd2\x01\x20\x70\x47\x00\x20\x70\x47', re.S)


def _request_pin(image, facts, status):
    """Return the polled interrupt input: its caller services the chip, down to the status reader, only while it is low."""
    def near(entry, size):
        return {target for at in range(entry, entry + size, 2) if (target := facts.thumb_call_target(at)) is not None}

    found = {}
    for match in _PIN.finditer(image):
        at, load, shift = match.start(), int.from_bytes(match[2], 'little'), int.from_bytes(match[3], 'little')
        base, bit = facts.thumb_literal_value(at, 0), (shift >> 6 & 31) - 1
        if at & 1 or load & 0x3f or shift & 0x3f or base is None or not 0 <= bit < 8:
            continue
        address = base + (load >> 6 & 31)
        callers = [site for site, target in facts.call_candidates("thumb") if target == at and image[site + 4:site + 6] == b'\x00\x28']
        if 0x03000660 <= address < 0x03000780 and any(
                status in near(service, 0x80) for site in callers for pump in near(site + 6, 0x40) for service in near(pump, 0x40)):
            found[at] = [address, 1 << bit]
    return found.popitem() if len(found) == 1 else None


def _register_spans(image, facts, writes, reads):
    """Return the page selector and status readers when the page bit in register 15 and both status pairs identify the chip."""
    pages = {m.start() for m in _PAGE.finditer(image)
             if not m.start() & 1 and writes(facts.thumb_call_target(m.start() + 10))}
    status = {m[1][0]: m.start() for m in _STATUS.finditer(image)
              if not m.start() & 1 and m[2][0] == m[1][0] + 1 and facts.thumb_call_target(m.start() + 4) in pages
              and all(reads(facts.thumb_call_target(m.start() + at)) for at in (10, 18))}
    used = {facts.thumb_call_target(at + 4) for at in status.values()}
    if len(used) != 1 or set(status) != {8, 11}:
        return None
    return {(used.pop(), 14), *((at, 0x1a) for at in status.values())}, status[8]


def find_unnamed_ma2(image):
    """Accept the one indexed port of an image without a chip name when its registers are those of an MA2."""
    from . import _transport_clusters
    clusters = [cluster for cluster in _transport_clusters(image) if "ma2-command-v1" in cluster["grammars"]]
    if len(clusters) != 1:
        return None
    cluster, sites = clusters[0], {}
    for site in cluster["sites"]:
        sites.setdefault(f"{site['kind']}_{site['port_offset']}", []).append(int(site["offset"]))
    # write(index, value), write_block(index, bytes, count) and read(index), in this order
    if {name: len(at) for name, at in sites.items()} != {"write_0": 3, "write_2": 2, "read_2": 1}:
        return None

    def holds(*offsets):
        return lambda entry: entry is not None and all(entry <= at < entry + 0x20 for at in offsets)

    spans = _register_spans(image, facts_for(image), holds(sites["write_0"][0], sites["write_2"][0]),
                            holds(sites["write_0"][2], sites["read_2"][0]))
    if spans is None:
        return None
    spans, status = spans
    pin = _request_pin(image, facts_for(image), status)
    if pin is not None:
        spans.add((pin[0], 16))
    restores = []
    page = next(at for at, size in spans if size == 14)
    for match in _RESTORE.finditer(image):
        shift = int.from_bytes(match[3], 'little')
        if (not match.start() & 1 and facts_for(image).thumb_call_target(match.start() + 6) == page
                and shift & 0x3f == 9 and match[2][0] << (shift >> 6) == cluster["base"]):
            restores.append(match.start() + 0x14)
            spans.add((match.start(), 0x18))
    if len(restores) > 1:
        return None
    sites["write_0"] += restores
    begin, end = max(0, int(cluster["begin"]) - 64), int(cluster["end"])
    return {"family": "ma2", "grammar": "ma2-command-v1", "source_class": "banked-register-port-v1", "static_status": "accepted",
            "reject_reason": None, "base": cluster["base"], "data_offset": cluster["data_offset"], "begin": cluster["begin"],
            "end": end, "sites": sites, "index_restore_sites": restores,
            "irq_pin": pin and pin[1], "block_write_offsets": cluster["block_write_offsets"],
            "nor_dependencies": sorted({(begin, end - begin), *spans})}


def find_cached_index_ma2(image):
    writers, readers = ([m for m in pattern.finditer(image) if not m.start() & 1] for pattern in (_WRITER, _READER))
    if len(writers) != 1 or len(readers) != 1:
        return None
    writer, reader = writers[0].start(), readers[0].start()
    base, facts = _base(writers[0]), facts_for(image)
    state = facts.thumb_literal_value(writer + 2, 5)
    if (not base or _base(readers[0]) != base or state is None or facts.thumb_literal_value(reader + 2, 5) != state
            or int.from_bytes(writers[0][2], 'little') & 7 != 6 or int.from_bytes(readers[0][2], 'little') & 7 != 4):
        return None
    lock, unlock = facts.thumb_call_target(writer + 0x12), facts.thumb_call_target(writer + 0x1c)
    if (lock is None or unlock is None
            or any(facts.thumb_call_target(at) != lock for at in (writer + 0x26, reader + 0x10, reader + 0x20))
            or any(facts.thumb_call_target(at) != unlock for at in (writer + 0x32, reader + 0x1a, reader + 0x2c))):
        return None

    def wraps(entry, target):
        return entry is not None and any(facts.thumb_call_target(at) == target for at in range(entry, entry + 0x18, 2))

    spans = _register_spans(image, facts, lambda entry: wraps(entry, writer), lambda entry: wraps(entry, reader))
    if spans is None:
        return None
    nor = {(writer, 0x3c), (reader, 0x3c), *spans[0], *((((at + 6) & ~3) + image[at + 2] * 4, 4) for at in (writer, reader))}
    return {"family": "ma2", "grammar": "ma2-command-v1", "source_class": SOURCE_CLASS, "static_status": "accepted",
            "reject_reason": None, "base": base, "data_offset": 2, "begin": writer, "end": reader + 0x3a,
            "sites": {"write_0": [writer + 0x2a, reader + 0x24], "write_2": [writer + 0x16, writer + 0x2c],
                      "read_2": [reader + 0x14, reader + 0x26]},
            "block_write_offsets": [], "nor_dependencies": sorted(nor), "ram_dependencies": [[state, 2]]}
