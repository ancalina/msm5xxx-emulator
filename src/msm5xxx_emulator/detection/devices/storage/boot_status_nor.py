"""Source-linked primary boot-sector transactions on the protected x16 bus."""
from __future__ import annotations

from msm5xxx_emulator.detection.contracts import BodySpec
from msm5xxx_emulator.detection.facts import facts_for

_CALLER = BodySpec.thumb_body(bytes.fromhex(
    'f8b57f273f04381cf5f777ff0024124d01262e702c70f5f794ff0028f9d1'
    '04480422391c1430f5f7fffef8bc08bc1847'), calls=(8, 22, 38),
    literals=((14, 5), (30, 0)))
_ERASE = BodySpec.thumb_body(bytes.fromhex(
    'b0b51f4d041c287800280dd0012805d0022809d10120b0bc08bc1847'
    '27f3d1ff19491948f3f7edf96008e860a96840004418201cfff773fe'
    '20202080d0202080012028700020e6e7'), calls=(28, 36, 52),
    literals=((2, 5), (32, 1), (34, 0)))
_POLL = BodySpec.thumb_body(bytes.fromhex(
    '0e4bd8689968400040187021018001880a0609d550220280ff220280'
    '00201870880601d40020704701207047'), literals=((0, 3),))
_PROGRAM = BodySpec.thumb_body(bytes.fromhex(
    'f7b5071c002085b002905248161c0078002855d1069dff212806000e0131081a049052e0'
    '0698000617d1ff2101318e4213d32c1c281cfff7dbfe41202080002041007a5a62520130'
    '8028f9dbff3eff370137013eff35013526e0ff21049a0131301cb24200d204986c086400'
    '88421bd8387803940090208801900398fff7b8fee80703d4ff210902009802e000980002'
    'ff2108430199039a084040211180039a1080013e013701357021218020880206fbd55021'
    '2180ff212180c006800f04d0012008b0f0bc08bc1847002eaad10298f7e7'),
    calls=(54, 124), literals=((10, 0),))
_PROTECT = BodySpec.thumb_body(bytes.fromhex(
    '09214906884201d27f2100e03f2160220280020c131c0b400380ac230380914301807b2101807047'))


def find_boot_status_nor(image: bytes, ram_base: int, ram_size: int) -> dict | None:
    """Admit only the closed erase/poll/four-byte-program boot caller."""
    if (not isinstance(image, bytes) or type(ram_base) is not int
            or type(ram_size) is not int or ram_base < 0 or ram_size <= 0
            or ram_base + ram_size > 0x100000000):
        return None
    facts = facts_for(image)
    profiles = []
    # shortcut: only the caller's 64 KiB boot sector is owned; expand when
    # source-linked consumers establish another sector or full part geometry.
    base, size = 0x7F0000, 0x10000
    if len(image) < base + size or facts.view.read(base, size) is None:
        return None
    for caller in _CALLER.find(facts):
        targets = caller.targets
        erase = _ERASE.match(facts, targets[8])
        poll = _POLL.match(facts, targets[22])
        program = _PROGRAM.match(facts, targets[38])
        if erase is None or poll is None or program is None:
            continue
        protect = _PROTECT.match(facts, erase.targets[52])
        if (protect is None or any(target != protect.entry
                for target in program.targets.values())):
            continue
        state = erase.values[2]
        if (poll.values[0] != state or program.values[10] != state
                or state & 3 or not ram_base <= state <= ram_base + ram_size - 16
                or not ram_base <= caller.values[30] + 20 <= ram_base + ram_size - 4
                or not 0x03000000 <= caller.values[14] < 0x03010000):
            continue
        spans = []
        for body in (caller, erase, poll, program, protect):
            spans.append((body.entry, body.entry + body.size))
            spans.extend((pool, pool + 4) for pool in body.pools)
        if any(not 0 <= lo < hi <= len(image)
               or lo < base + size and base < hi for lo, hi in spans):
            continue
        profiles.append(dict(address=base, size=size,
            state=state, caller=caller.entry, erase=erase.entry, poll=poll.entry,
            program=program.entry, protect=protect.entry, source_spans=spans))
    return profiles[0] if len(profiles) == 1 else None


def loaded_source_matches(profile: dict, original: bytes, loaded: bytes) -> bool:
    """Admission never covers missing media or changed command consumers."""
    end = profile['address'] + profile['size']
    return (len(original) >= end and len(loaded) >= end
            and all(original[lo:hi] == loaded[lo:hi]
                    for lo, hi in profile['source_spans']))
