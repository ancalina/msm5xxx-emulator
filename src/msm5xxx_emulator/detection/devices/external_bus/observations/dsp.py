"""Closed QDSP address translator, bounds and reset-control descriptor."""
import struct
from msm5xxx_emulator.detection.facts import facts_for
from msm5xxx_emulator.detection.fact_bodies import thumb_body
from msm5xxx_emulator.detection.signatures import find_all


def find_dsp_memory(image):
    facts = facts_for(image)
    hits = []
    for entry in find_all(image, bytes.fromhex('4a000028')):
        body = thumb_body(facts, entry, 0x32, call_offsets=(), literal_offsets=(4,))
        bound = thumb_body(facts, entry + 0x32, 0x22, call_offsets=(), literal_offsets=(10,))
        if (body is None or bound is None or
                body.sha256 != '717bfdbd04110f7b6a5e0b2c09897790316feb2b2cafce4e1448a5ad75561f76' or
                bound.sha256 != 'a6a2b7805c8d5831eb24f14e16656fae1d34df5020506ed99d2d9790c129d6e8'):
            continue
        descriptor = body.literals[0][2]
        if bound.literals[0][2] != descriptor or not 0 <= descriptor <= len(image) - 0x38:
            continue
        fields = struct.unpack_from('<14I', image, descriptor)
        if fields[:8] != (0, 0x08000000, 0, 0x200000, 0x400000, 0x800000, 0xc00000, 0x08ffffff):
            continue
        control = fields[11]
        if not control & 1 or image[control & ~1:(control & ~1) + 16] != bytes.fromhex('23218905012800d100e0042008607047'):
            continue
        evidence = [{'span': [entry, 0x54]}, {'span': [descriptor, 0x38]}, {'span': [control & ~1, 16]}]
        evidence.extend({'span': [literal[3], 4]} for literal in body.literals + bound.literals)
        hits.append({'base': fields[1], 'size': fields[7] - fields[1] + 1, 'evidence': evidence})
    return hits[0] if len(hits) == 1 else None
