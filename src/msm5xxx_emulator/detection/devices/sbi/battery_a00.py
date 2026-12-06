"""Closed PMIC ADC and indicator consumers for the queued A00 SBI path."""
import struct

from ...contracts import _normalized_thumb_sha256
from ...facts import facts_for
from ...signatures import find_all
from .a00 import find_a00_bridge, _LAYOUTS as _BRIDGES

# Only complete verified instruction bodies qualify. Relocated calls and
# PC-relative literal displacements are normalized, never firmware identity.
# shortcut: other ADC-to-icon consumers wait for a traced conversion.

_SCALES = (('10e092cfe979afb7afcf3245c83ec779ff03a0f11cfd4b8e8b682b3f6d2fbb25', (6, 34, 68)), ('79a367c2f442b1e3c02c6387d6b3f971cd4632a4257be66341a378fcd4eef255', (6, 34, 68)), ('d0a6510d1b0239c67fc53e39e0cabf8a558bb802dfc3be488b609084dd2ea810', (6, 34, 68)))
_READERS = (('42ad37ce33bb425b4e9e0a8d85f24e558716ea0220b491d5096b485a403f3802', (50, 88)), ('6058c964fb8ab12fb52116385a87b016f6c8d0bfb12fa21630f75ff1c953146b', (50, 88)), ('79e27e556d4fbf0736fb87afac7fef6c7bda865faa31e4cd2c80cafc0f58cad3', (50, 88)), ('ec638b7d0ce9114333d153bd183914497f33e089454f3ae94948b3527ebaaa73', (50, 88)))
_ENGINES = (('b5a712240d9fa3cfbed2bff1a9ba14391b86a02a1200cf9c99542aec354d5719', (18, 38, 54, 70, 80, 126, 158, 186, 196, 206, 214)), ('e2ca74fc30209c0f36a2501cf9c390e2332e85480ca39a0819e168ebff6e662d', (18, 38, 54, 70, 80, 126, 158, 186, 196, 206, 214)))
# Prefix, body size/shape, proven scaled empty/full bounds, optional table initializer.
_BARS = (
    ('f8b5bc4d', 464, ('fba5d526d0ee0e3a5ffe47eecdccd26eab0c79daf7e8c0afa7e1b362c1eda0ef', (14, 22, 46, 54, 68, 90, 104, 138, 174, 198, 224, 390, 438, 448)), 172, 202, None),
    ('f8b5bb4d', 446, ('10212d455e3fdde40e83e7a416047b19042017cbe5ccb71b53b20ae9e4497415', (14, 22, 48, 56, 70, 92, 106, 138, 174, 198, 224, 390, 422, 432)), 172, 202, None),
    ('f8b5be4d', 458, ('2c0070fbed4448b4d2ec1fce4a1b169b62f5ded22d1a53ee536d491277572fa3', (14, 22, 48, 56, 70, 92, 102, 134, 170, 192, 216, 384, 432, 442)), 172, 202, None),
    ('f8b5b44d', 438, ('79a0344f737173a51c6b85443e8f65ab88945b150b8faf25f04098a6cd01a2bf', (14, 22, 46, 54, 68, 90, 100, 132, 168, 190, 214, 382, 414, 424)), 172, 202, None),
    ('f8b5b64d', 446, ('192f4445794539fddb7924c94bd9f0b0ee364a51d84782b91c55b0d480e5020d', (14, 22, 46, 54, 68, 90, 104, 138, 174, 198, 224, 390, 422, 432)), 172, 202, None),
    ('f8b5bd4d', 464, ('5f63ff2c57024f982cfcd9c3197efc03ff216527e92e700077c64983d3cafb69', (14, 22, 46, 54, 68, 90, 104, 138, 174, 198, 224, 390, 438, 448)), 172, 202, None),
    ('f8b5b74d', 444, ('8eef4585a4c587e18eb01ebc90a6dbbbc1200ec1559532690e452722378d0c59', (14, 22, 46, 54, 68, 90, 104, 136, 172, 196, 222, 388, 420, 430)), 170, 202, None),
    ('f8b55f4c', 556, ('664121d8f7548ff272de2639c613799dbf51461ee93f8675171dd78dc9d18f18', (14, 22, 42, 50, 64, 86, 96, 130, 180, 206, 234, 480, 532, 540)), 172, 202, None),
    ('f8b52238', 514, ('83c4e6dd1e8aea661d9bf905c75799549539599612b70197d2686c022071556d', (20, 48, 68, 98, 368, 386, 418, 430, 486, 504)), 177, 203, None),
    ('feb50020', 686, ('52f3c0c3daca205e32744a8b24df915b4ba14329f2d7ab0fe31bda3d844ccc05', (42, 186, 206, 234, 424, 442, 464, 476, 532, 632, 676)), 168, 203, None),
    ('f8b5a438', 520, ('fc7fc392e0e7b7108588c3c5701f383e7368a2d3dc5aa2afce33fe7ddbe93c93', (20, 48, 68, 98, 278, 298, 332, 344, 492, 514)), 181, 209, None),
    ('f8b5a438', 520, ('de2b6b4092907610b70b4f82b2e1adf4c6d4d10c94ff0281d4d30fa6887840eb', (20, 48, 68, 98, 278, 298, 332, 344, 492, 514)), 181, 209, None),
    ('feb5c74c', 884, ('ff930801fd3d6912b256f95c44c0916e20db31bbe2b77e21e4da568270f212a1', (28, 52, 60, 72, 92, 118, 202, 212, 228, 242, 254, 266, 406, 480, 502, 528, 660, 770, 852, 874)), 165, 216, (146, ('a4c7c80d966971184641d7706e80b85020db4a35e076d2efd47d70849b619ed9', ()))),
)


def _resolve(image, entry):
    spans = []
    for _ in range(3):
        if entry is None or entry < 0 or entry & 1 or entry + 2 > len(image):
            return None, ()
        if image[entry:entry + 12] == bytes.fromhex('7847c04600c09fe51cff2fe1'):
            length = 16
        elif image[entry:entry + 8] == bytes.fromhex('00c09fe51cff2fe1'):
            length = 12
        else:
            return entry, tuple(spans)
        if entry & 3 or entry + length > len(image):
            return None, ()
        pointer = struct.unpack_from('<I', image, entry + length - 4)[0]
        if not pointer & 1:
            return None, ()
        spans.append((entry, entry + length))
        entry = pointer & ~1
    return None, ()


def find_profile(image, ram_base, ram_size):
    facts = facts_for(image)
    bridge = find_a00_bridge(image)
    if bridge is None:
        return None
    bridge_bodies = []
    for layout in _BRIDGES:
        bodies = ((bridge, layout[2], layout[3]),
                  (bridge - layout[4], layout[5], layout[6]),
                  (bridge + layout[7], layout[8], layout[9]))
        if all(_normalized_thumb_sha256(image, entry, size) == shape
               for entry, size, shape in bodies):
            bridge_bodies = [(entry, size) for entry, size, _ in bodies]
    if not bridge_bodies:
        return None
    matches = []
    for scale in find_all(image, bytes.fromhex('98b569461520')):
        if scale & 1 or _normalized_thumb_sha256(image, scale, 90) not in _SCALES:
            continue
        reader, aliases = _resolve(image, facts.thumb_call_target(scale + 34))
        if reader is None or _normalized_thumb_sha256(image, reader, 102) not in _READERS:
            continue
        engine, engine_aliases = _resolve(image, facts.thumb_call_target(reader + 50))
        if engine is None or _normalized_thumb_sha256(image, engine, 228) not in _ENGINES:
            continue
        context = facts.thumb_literal_value(scale + 14, 4)
        minimum = facts.thumb_literal_value(scale + 44, 1)
        descriptor = facts.thumb_literal_value(reader + 18, 2)
        if any(value is None for value in (context, minimum, descriptor)):
            continue
        descriptor += 6  # The complete getter passes logical ADC channel 1.
        if not all(ram_base <= address <= ram_base + ram_size - size
                   for address, size in ((context, 4), (minimum, 2), (descriptor, 6))):
            continue
        for prefix, size, shape, low, full, initializer in _BARS:
            for bar in find_all(image, bytes.fromhex(prefix)):
                if bar & 1 or _normalized_thumb_sha256(image, bar, size) != shape:
                    continue
                targets = [facts.thumb_call_target(bar + offset) for offset in shape[1]]
                if any(target is None or not 0 <= target < len(image) for target in targets):
                    continue
                resolved = [_resolve(image, target) for target in targets]
                if not any(target == scale for target, _ in resolved):
                    continue
                bodies = [(scale, 90), (reader, 102), (engine, 228), (bar, size)] + bridge_bodies
                extra = list(aliases + engine_aliases)
                extra.extend(span for _, spans in resolved for span in spans)
                if initializer:
                    init_size, init_shape = initializer
                    inits = {target for target, _ in resolved if target is not None and
                             _normalized_thumb_sha256(image, target, init_size) == init_shape}
                    if len(inits) != 1:
                        continue
                    init = inits.pop()
                    if facts.thumb_literal_value(init, 2) != facts.thumb_literal_value(bar + 2, 4):
                        continue
                    bodies.append((init, init_size))
                pools = set()
                valid = True
                for entry, length in bodies:
                    signature = _normalized_thumb_sha256(image, entry, length)
                    if signature is None or any((target := facts.thumb_call_target(entry + offset)) is None or
                                                not 0 <= target < len(image) for offset in signature[1]):
                        valid = False
                        break
                    for offset in range(0, length - 1, 2):
                        word = struct.unpack_from('<H', image, entry + offset)[0]
                        if word & 0xf800 == 0x4800:
                            pools.add(((entry + offset + 4) & ~3) + (word & 255) * 4)
                if not valid or not all(0 <= pool <= len(image) - 4 for pool in pools):
                    continue
                matches.append(dict(bus='a00', selector=0, minimum=minimum, span=context + 2,
                                    kind=descriptor, channel=descriptor + 1, mode=descriptor + 3,
                                    scaled_low=low, scaled_full=full, entry=bar,
                                    code_intervals=tuple((entry, entry + length) for entry, length in bodies) + tuple(extra),
                                    literal_intervals=tuple((pool, pool + 4) for pool in sorted(pools))))
    if matches:
        return matches[0] if len(matches) == 1 else None
    from .battery_cached import find_profile as find_cached_profile
    return find_cached_profile(image, ram_base, ram_size, bridge, bridge_bodies)
