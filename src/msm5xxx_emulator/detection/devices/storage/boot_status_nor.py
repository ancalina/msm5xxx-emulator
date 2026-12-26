"""Source-linked primary boot-sector transactions on the protected x16 bus."""
from __future__ import annotations

from capstone import arm as a
from msm5xxx_emulator.detection.contracts import BodySpec
from msm5xxx_emulator.detection.facts import CodeAddress, facts_for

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

# Shared x16 status leaf: command 70h, test DQ7, clear status, return the
# DQ5 error result. The base is proved by the repeating caller below.
_STATUS_LEAF = BodySpec(0x2c, (
    (2, 0x6890, 0xffff), (4, 0x6811, 0xffff),
    (6, 0x0040, 0xffff), (8, 0x1840, 0xffff),
    (10, 0x2170, 0xffff), (12, 0x8001, 0xffff),
    (14, 0x8801, 0xffff), (16, 0x0a0b, 0xffff),
    (18, 0xd300, 0xff00), (20, 0x2350, 0xffff),
    (22, 0x8003, 0xffff), (24, 0x23ff, 0xffff),
    (26, 0x8003, 0xffff), (28, 0x2000, 0xffff),
    (30, 0x7110, 0xffff), (32, 0x0988, 0xffff),
    (34, 0xd200, 0xff00), (36, 0x2000, 0xffff),
    (38, 0x4770, 0xffff), (40, 0x2001, 0xffff),
    (42, 0x4770, 0xffff),
), literals=((0, 2),))


# R7 preserves the sector argument. The erase routine stores the halfword
# index at descriptor+8, then adds twice that index to the descriptor base.
_SECTOR_ERASE = BodySpec(0x32, (
    (0, 0xb500, 0xff00), (4, 0x1c07, 0xffff),
    (0x28, 0x0878, 0xffff), (0x2a, 0x60a0, 0xffff),
    (0x2c, 0x6821, 0xffff), (0x2e, 0x0040, 0xffff),
    (0x30, 0x1840, 0xffff),
), literals=((2, 4),))
_SECTOR_ARGUMENT = BodySpec(10, (
    (0, 0x2700, 0xff00), (2, 0x043f, 0xffff), (4, 0x1c38, 0xffff),
), calls=(6,))


def _unlock(facts, erase, base):
    """Follow the address/index/complement sequence to the erase command."""
    start = erase.entry + erase.size

    def matches(pc, *operations):
        for offset, operation in enumerate(operations):
            ins = facts.decode(CodeAddress(pc + 2 * offset))
            if ins is None or f'{ins.mnemonic} {ins.op_str}' != operation:
                return False
        return True

    if matches(start, 'movs r1, #0x60', 'strh r1, [r0]', 'lsrs r1, r0, #0x10',
               'lsls r2, r1, #0x1a', 'lsrs r2, r2, #0x1a', 'strh r2, [r0]',
               'movs r2, #0xac', 'strh r2, [r0]', 'movs r2, #0x3f',
               'mvns r1, r1', 'ands r1, r2', 'strh r1, [r0]',
               'movs r1, #0x7b', 'strh r1, [r0]',
               'movs r1, #0x20', 'strh r1, [r0]', 'movs r1, #0xd0', 'strh r1, [r0]'):
        return 0x3f, [(start, start + 36)]
    call = facts.decode(CodeAddress(start + 2))
    if (not matches(start, 'adds r7, r0, #0') or call is None or call.id != a.ARM_INS_BL
            or not matches(start + 6, 'movs r0, #0x20', 'strh r0, [r7]',
                           'movs r0, #0xd0', 'strh r0, [r7]')):
        return None
    helper = pc = call.operands[0].imm
    mask = 0x7f
    # Some helpers select a narrower index above the first 8 MiB bank.
    if matches(pc, 'movs r3, #1', 'lsls r3, r3, #0x17', 'cmp r0, r3',
               f'blo #{pc + 12:#x}', 'movs r1, #0x3f', f'b #{pc + 14:#x}'):
        mask = 0x3f if base >= 1 << 23 else 0x7f
        pc += 12
    if matches(pc, 'movs r1, #0x7f', 'movs r2, #0x60', 'strh r2, [r0]',
               'lsrs r2, r0, #0x10', 'adds r3, r2, #0', 'ands r3, r1',
               'strh r3, [r0]', 'movs r3, #0xac', 'strh r3, [r0]',
               'bics r1, r2', 'strh r1, [r0]', 'movs r1, #0x7b',
               'strh r1, [r0]', 'bx lr'):
        return mask, [(start, start + 14), (helper, pc + 28)]
    return None


def _read_status_profiles(facts, ram_base, ram_size, primary_size):
    for leaf in _STATUS_LEAF.find(facts, limit=primary_size):
        entry, descriptor = leaf.entry, leaf.values[0]
        if (descriptor & 3 or not ram_base <= descriptor <= ram_base + ram_size - 12
                or any(facts.decode(CodeAddress(entry + off)).operands[0].imm != entry + 40
                       for off in (18, 34))):
            continue
        for call_at, target in facts.call_candidates('thumb'):
            if target != entry:
                continue
            compare = facts.decode(CodeAddress(call_at + 4))
            branch = facts.decode(CodeAddress(call_at + 6))
            if (compare is None or compare.id != a.ARM_INS_CMP or compare.op_str != 'r0, #0'
                    or branch is None or branch.id != a.ARM_INS_B or branch.cc != a.ARM_CC_NE):
                continue
            # The retry edge either repeats the poll or services a pair of
            # byte strobes immediately before it.
            retry = branch.operands[0].imm
            if retry == call_at:
                caller = call_at - 10
            elif retry == call_at - 4:
                pulse = facts.decode(CodeAddress(call_at - 4))
                clear = facts.decode(CodeAddress(call_at - 2))
                if (pulse is None or clear is None or
                        pulse.id != a.ARM_INS_STRB or clear.id != a.ARM_INS_STRB or
                        pulse.operands[1].mem.base != clear.operands[1].mem.base):
                    continue
                caller = call_at - 20
            else:
                continue
            argument = _SECTOR_ARGUMENT.match(facts, caller, primary_size)
            if argument is None:
                continue
            base = facts.decode(CodeAddress(caller)).operands[1].imm << 16
            erase = _SECTOR_ERASE.match(facts, argument.targets[6], primary_size)
            if (not base or base + 0x10000 > primary_size or erase is None
                    or erase.values[2] != descriptor):
                continue
            unlock = _unlock(facts, erase, base)
            if unlock is None:
                continue
            mask, spans = unlock
            spans.append((caller, call_at + 8))
            for body in (erase, leaf):
                spans.append((body.entry, body.entry + body.size))
                spans.extend((pool, pool + 4) for pool in body.pools)
            if any(not 0 <= lo < hi <= primary_size or
                   lo < base + 0x10000 and base < hi for lo, hi in spans):
                continue
            yield dict(address=base, size=0x10000, index_mask=mask, state=descriptor,
                       caller=caller, poll=entry, erase=erase.entry, source_spans=spans)


def find_boot_status_nor(image: bytes, ram_base: int, ram_size: int,
                         primary_size: int | None = None) -> dict | None:
    """Admit a single source-linked boot erase and status transaction."""
    if (not isinstance(image, bytes) or type(ram_base) is not int
            or type(ram_size) is not int or ram_base < 0 or ram_size <= 0
            or ram_base + ram_size > 0x100000000):
        return None
    facts = facts_for(image)
    if primary_size is not None:
        if type(primary_size) is not int or primary_size <= 0:
            return None
        source_profiles = list(_read_status_profiles(
            facts, ram_base, ram_size, min(len(image), primary_size)))
        if len(source_profiles) == 1:
            return source_profiles[0]
        if source_profiles:
            return None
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
