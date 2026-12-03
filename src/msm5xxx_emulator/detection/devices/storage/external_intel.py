"""Closed external filesystem NOR initialization and ordered descriptor table."""
import struct
from ...contracts import _normalized_thumb_sha256
from ...facts import facts_for, source_prefix
from ...fact_bodies import thumb_body
from ...signatures import find_all

_INIT = ('986d280972881b69b0b204ec0635ab41878a7c1bd19fa78b41454df67e9c78f5', (18, 26, 40, 50, 62, 70, 80))
_RAM = ('d3d0fa9265052b7a2c20ae14725d40a301b3e16cd50c7ca866fa53a6258ef9f2', ())
_PROBES = (
    (0xfe, ('fc63152c4fe5ff82d557b17e523058d0cce4bcc2190f5f12659cf03085d2beab', (4, 12, 180, 190, 194, 220, 224, 242)), 0x2a, 0x00400000),
    (0x11a, ('532e514636cccdc0e6d61895e6f4416437881f5c6855ba6dd9d8778a172d46c5', (4, 12, 16, 54, 208, 218, 222, 248, 252, 270)), 0x3a, 0x12000000),
)
_READ = ('3ec85a1e428aad6d96e5d9281f53ca27151631e2d70eadeb52856f47f76dfb58', (44,))


def find_external_intel(image):
    if len(image) != 0x1000000:
        return None
    facts = facts_for(image)
    hits = []
    for init in find_all(source_prefix(image, 0x800000), bytes.fromhex('70b50026')):
        if _normalized_thumb_sha256(image, init, 0x5c) != _INIT:
            continue
        ram = facts.thumb_call_target(init + 0x12)
        probe = facts.thumb_call_target(init + 0x1a)
        root = facts.thumb_literal_value(init + 4, 4)
        if (ram is None or probe is None or _normalized_thumb_sha256(image, ram, 0x34) != _RAM or
                facts.thumb_literal_value(ram, 1) != 0x2e or facts.thumb_literal_value(ram + 6, 1) != root):
            continue
        for length, shape, table_offset, query in _PROBES:
            if _normalized_thumb_sha256(image, probe, length) != shape:
                continue
            table = facts.thumb_literal_value(probe + table_offset, 4)
            if table is None:
                continue
            # Resolve the actual ordered table through the supplied RW copy.
            sources = {copy.source + table - copy.target for copy in facts.scatter_candidates()
                       if copy.target == 0x14000000 and copy.target <= table <= copy.target + copy.size - 12}
            for at in sources:
                first, second, end = struct.unpack_from('<3I', image, at)
                if end or not 0 < first <= 0x800000 - 0x1b8 or not 0 < second <= 0x800000 - 0x1b8:
                    continue
                count = struct.unpack_from('<I', image, first + 4)[0]
                if count != 96:
                    continue
                sectors = struct.unpack_from('<96I', image, first + 8)
                if set(sectors) != {0x10000}:
                    continue
                meta = first + 8 + count * 4
                ident, reserved, kind, begin, words, *callbacks = struct.unpack_from('<12I', image, meta)
                if (ident not in (0x00b100b0, 0x00b000b0) or reserved or kind != 1 or begin or words * 2 != sum(sectors) or
                        any(not pointer & 1 or pointer >= 0x800000 for pointer in callbacks) or
                        _normalized_thumb_sha256(image, callbacks[1] & ~1, 0x34) != _READ):
                    continue
                program = callbacks[2] & ~1
                body = thumb_body(facts, program, 0xd2, call_offsets=(), literal_offsets=(0, 0x14, 0x26))
                if (body is None or body.sha256 != 'baa1eade84ec804018ddcb73e7c574d30a53933e103923f06aca92f0c43efc96' or
                        tuple(value for _, _, value, _ in body.literals) != (root + 4, root, root + 8)):
                    continue
                hits.append(dict(init=init, ram_probe=ram, probe=probe, root=root, table=table,
                                 descriptor=first, program=program, base=0x12000000, size=sum(sectors), sector=sectors[0],
                                 bank_size=0x800000, seed_offset=0x800000,
                                 query=query, id0=ident & 0xffff, id1=ident >> 16))
    return hits[0] if len(hits) == 1 else None


def prepare(config, original, loaded, state_dir, temporary, pflash_unit):
    """Materialize a separate persistent NV device; never modify supplied ROM."""
    if (config.load_address != 0 or pflash_unit or config.secondary_flash_address is not None or
            config.upper_flash_address is not None or config.nand_image is not None):
        return '', ()
    original, loaded = source_prefix(original, config.flash_size), source_prefix(loaded, config.flash_size)
    profile = find_external_intel(original)
    if profile is None or find_external_intel(loaded) != profile:
        return '', ()
    state = (state_dir if state_dir is not None else temporary) / 'external-intel.raw'
    if state.exists():
        if state.stat().st_size != profile['bank_size']:
            raise ValueError('persistent external Intel NOR size mismatch')
    else:
        # The dump supplies two 8 MiB banks. The external bank contains the
        # 6 MiB filesystem plus resource data addressed above 0x12600000.
        state.write_bytes(original[profile['seed_offset']:profile['seed_offset'] + profile['bank_size']])
    value = ':'.join(f'{profile[key]:x}' for key in ('base', 'bank_size', 'sector', 'query', 'id0', 'id1'))
    config.detection_notes.append('source-qualified external Intel NOR; supplied upper bank retained in independent persistent backing')
    return ',external-intel-nv=' + value, ('-drive', f'file={state},if=pflash,format=raw,unit=0')
