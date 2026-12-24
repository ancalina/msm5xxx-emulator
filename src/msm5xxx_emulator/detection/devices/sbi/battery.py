"""Source-qualified battery bar curves; values remain owned by guest calibration."""
import hashlib
import struct

from ...facts import facts_for, CodeAddress
from ...contracts import _normalized_thumb_sha256
from ...signatures import find_all
from .adc import find_board_adc_reader, board_adc_reader_read_offset_at, find_dc0_board_adc_profile

# Complete bar-update bodies. Only BL relocations and PC-relative literal
# displacements are normalized; no firmware identity or model selection.
# shortcut: only verified three-bar and DC0 eleven-step consumers are admitted,
# extend when another ADC-to-icon path is traced.
# size, code SHA256, BL sites, literal sites, empty expression, bar1, bar2, full margin, inclusive threshold adjustment
_LAYOUTS = (
    (202, 'c59e6d19e72e4228c9460a885a12216df74c1f416b66a45e37dfd99a076c70e1',
     (6, 72, 86, 168, 192), (14, 16, 36, 90, 110, 148), (36, -1, 4832), 90, 110, 7, 0),
    (210, '122c0fa5f6250a545cf4f1c500b7c17f4d479ffbd6e54daacb5da73f9ebcce79',
     (6, 62, 72, 172, 198), (12, 26, 40, 76, 90, 112, 132, 140, 186, 202), (26, 40, 14), 76, 90, 7, 0),
    (212, '824de503ad7d55796a81d8909f51571bf894ede057da2e3d2ad183a86f8e2e6a',
     (6, 64, 74, 174, 200), (12, 26, 78, 92, 114, 134, 142, 188, 204), (26, -1, 4839), 78, 92, 10, 0),
    (210, '61828e9c7a8d02dd86832eb76053225f0d43026ccdf3ff4513fe6a5fbb0fd7d0',
     (6, 62, 72, 172, 198), (12, 26, 40, 76, 90, 112, 132, 140, 186, 202), (26, 40, 2), 76, 90, 13, 0),
    (202, '98b50a43c635d388bbb16b191bb68f8b84e3a675a5a08cb2cf5c80ce3bcac1d8',
     (6, 64, 78, 168, 192), (12, 24, 36, 42, 82, 90), (24, 42, 3), 82, 90, 10, 0),
    (214, 'c6799cf7c1563eec6d58f2328bdbcc5b5d5c1b3b53ccf107add8f3fb4f245ccc',
     (6, 64, 76, 86, 96, 180, 204), (12, 22, 30, 100, 114), (30, -1, 4780), 100, 114, 7, 0),
    (212, '164b3da430655c1aadcc1f687ab6f1680cb568a2e79757b5aa5f15e00139c9fe',
     (6, 64, 74, 174, 200), (12, 26, 78, 92, 114, 134, 142, 188, 204), (26, -1, 4838), 78, 92, 7, 0),
    (198, '654ba9c7691ec95ba2687168ebdeedf88b59fb94f05fb3f2b755175b141688e5',
     (6, 62, 72, 164, 188), (12, 26, 40, 76, 90), (26, 40, 14), 76, 90, 7, 0),
    (202, '88a33aa6a1289e09bc0e316644b31b34af60dab3b587f5aa68772ffaa6c0ba18',
     (6, 72, 86, 168, 192), (14, 16, 36, 90, 110, 148), (36, -1, 5323), 90, 110, 7, 0),
    (264, '8b1a5f6af3a3d74f70fe39d28d49a39dcf81b7eea5208baa36137d09517c458b',
     (6, 66, 230, 254), (14, 20, 22, 28, 88, 92, 162), (28, -1, 4780), 92, 88, 12, 0),
    (204, 'd860a062bec0db9b3dd34bb0e769a801c7567a75edb05395e1f1ea35170cf7a5',
     (6, 66, 80, 170, 194), (12, 24, 36, 84, 92), (24, -1, 5569), 84, 92, 10, 0),
    (202, 'eedb27496ea302685961066c8e0d8476ec1ba51ef633976d9e2c98f1a0e7e6e8',
     (6, 64, 78, 168, 192), (12, 24, 36, 42, 82, 90), (24, 42, 5), 82, 90, 10, 0),
    (202, '86355e9083aaed647370a40bb0b521058c88c16fe119eb459c0e92860158ea95',
     (6, 64, 78, 168, 192), (12, 24, 36, 42, 82, 90), (24, 42, 1), 82, 90, 10, 0),
    (200, '2486645724e2238602dede09fbbd7e2930a784ff0f8eed5fa512107ca6ab8645',
     (6, 70, 84, 166, 190), (14, 16, 36, 50, 88, 108, 146), (36, 50, 13), 88, 108, 7, 0),
    (202, 'e55bf654a2981274e02a62a04b77ad5ce20df980fe6efd105cebaecd8f2ade56',
     (6, 64, 78, 168, 192), (12, 24, 36, 42, 82, 90), (24, 42, 9), 82, 90, 10, 0),
    (252, '00c99e5356a6fde655e96fbc22e85d575e1e353b399b273887bb78191d35cc1a',
     (6, 40, 76, 120, 134, 218, 242), (14, 16, 86, 100, 138, 150), (86, 100, 0), 138, 150, 10, 0),
    (202, 'e9ef38c17a70701b7b88f40cbd8139a50ac948537d9ccec9b5d77bf1213c6a62',
     (6, 72, 86, 168, 192), (14, 16, 36, 90, 110, 148), (36, -1, 10957), 90, 110, 15, 0),
    (210, 'ca2b5d09166ee9af8ef4e89d2bd5e7dff641b49133fa1f3fdf3aca28e0e2f4c6',
     (6, 62, 72, 172, 198), (12, 26, 40, 76, 90, 112, 132, 140, 186, 202), (26, 40, 7), 76, 90, 10, 0),
    (210, '64c0cceb55649b11a2a56cc2494608e544eecc7a87d024282164005846fb9e5f',
     (6, 62, 72, 172, 198), (12, 26, 40, 76, 90, 112, 132, 140, 186, 202), (26, 40, 6), 76, 90, 13, 0),
    (202, 'fafa5347fd81062b77eb29122fccc7626810a9ba91cc918447cc3861ed6f1022',
     (6, 72, 86, 168, 192), (14, 16, 36, 90, 110, 148), (36, -1, 4680), 90, 110, 7, 0),
    (262, '32b9dc0c57184dfb02c18bb0f423c4f0c481525e6d7c45ea09dd89664a7dc182',
     (6, 82, 96, 228, 252), (12, 24, 42, 70, 100, 102, 114, 118, 132, 138, 142, 170), (42, -1, 4995), 102, 114, 10, 0),
    (200, 'f272df52ef657a7e2a69d7a78845c7f7f3992eb532a3d5b6cf15fb6ff6e0869a',
     (6, 168, 186), (14, 16, 22, 28, 44, 78, 80, 106, 154), (28, -1, 5327), 44, 14, 24, -1),
    (200, 'a30af987b13c8d870fb0ed1f3670e0730968be3972ce90557dfea7fab74c7b4b',
     (6, 168, 186), (14, 16, 22, 28, 44, 78, 80, 106, 154), (28, -1, 5327), 44, 14, 24, -1),
    (246, '22faf04f6b427728c1cb67486a83594de2d925d397eff80fcbe35694ce569c91',
     (6, 18, 80, 94, 212, 236), (14, 38, 50, 98, 114, 190), (38, -1, 7265), 98, 114, 8, 0),
    (230, '9557452e84d56b95f7ca23d2ecb313afd19b63f929e202b79a16cb30348a3cf1',
     (6, 70, 84, 190, 220), (14, 16, 36, 50, 88, 94), (36, 50, 13), 88, 94, 7, 0),
    (206, '59209321595ce586e2d037ca0b099387d2e214aa1d8c3996500427b08e123204',
     (6, 70, 84, 166, 196), (14, 16, 36, 50, 88, 108, 146), (36, 50, 12), 88, 108, 7, 0),
    (212, '299ff9aa2c9e5d3ace736e6fef1e044dd8296db834072b9638f466e04da945b4',
     (6, 166, 174, 198), (14, 16, 20, 26, 28, 42, 76, 78, 104, 152), (26, 14, 12), 42, 16, 8, -1),
)

_CORRECTED_BARS = (
    'f272df52ef657a7e2a69d7a78845c7f7f3992eb532a3d5b6cf15fb6ff6e0869a',
    'a30af987b13c8d870fb0ed1f3670e0730968be3972ce90557dfea7fab74c7b4b',
)
_RING_BARS = (
    '88a33aa6a1289e09bc0e316644b31b34af60dab3b587f5aa68772ffaa6c0ba18',
    'fafa5347fd81062b77eb29122fccc7626810a9ba91cc918447cc3861ed6f1022',
)


def _producer_source(image, facts, ram_base, ram_size, ring):
    # Both complete producers publish the icon's event 0x13. The ring filter
    # bounds each sample by ADC-10..ADC+10; the other caches its load correction.
    if ring:
        anchor, before, size = bytes.fromhex('0026fd1d1935'), 4, 266
        expected = '3b799b1f50ebc85175c7a569299552992953cd5c00868d99c3bd5905dec6e87a'
        calls, literals = (16, 48, 230, 256), (2, 26, 40, 56, 80, 104, 152, 204)
    else:
        anchor, before, size = bytes.fromhex('0020f71d1937'), 6, 544
        expected = '7b836e06b7e4ab3bb1701455b071b0535f543e20245285b8122617c6832388e1'
        calls = (68, 76, 100, 128, 136, 160, 174, 240, 268, 278, 286, 294, 370, 374, 482, 504, 534)
        literals = (2, 4, 148, 150, 164, 178, 202, 222, 272, 304, 392, 408, 422, 508)
    matches = []
    for position in find_all(image, anchor):
        entry = position - before
        if entry < 0 or entry & 1 or entry + size > len(image):
            continue
        body = bytearray(image[entry:entry + size])
        values = {}
        for offset in literals:
            word = struct.unpack_from('<H', body, offset)[0]
            if word & 0xf800 != 0x4800:
                break
            values[offset] = facts.thumb_literal_value(entry + offset, word >> 8 & 7)
            body[offset] = 0
        else:
            if any((target := facts.thumb_call_target(entry + offset)) is None or
                   not 0 <= target < len(image) for offset in calls):
                continue
            for offset in calls:
                body[offset:offset + 4] = bytes(4)
            if hashlib.sha256(body).hexdigest() != expected or any(v is None for v in values.values()):
                continue
            if ring:
                spans = ((values[2], 0x50), (values[26], 8), (values[80], 20))
                # The sampler rejects ADC <90. Byte-wrapped differences can add
                # ten, so input <=245 keeps every ring entry inside a byte.
                metadata = {'adc_margin': (10, 10), 'raw_bounds': (90, 245)}
            else:
                spans = ((values[272] + 12, 8),)
                metadata = {'correction': values[272] + 12, 'correction_limit': 42}
            if not all(ram_base <= address <= ram_base + ram_size - length for address, length in spans):
                continue
            pools = {((entry + offset + 4) & ~3) + image[entry + offset] * 4 for offset in literals}
            if not all(pool + 4 <= len(image) for pool in pools):
                continue
            matches.append((metadata, (entry, entry + size), tuple((p, p + 4) for p in sorted(pools))))
    return matches[0] if len(matches) == 1 else None


def validate_level(level):
    if type(level) is not int or not -1 <= level <= 100:
        raise ValueError("battery level must be -1 (default) or 0 through 100")
    return level


def raw_for_level(level, empty, bar1, bar2, margin, adc_margin=(0, 0), raw_bounds=(0, 255)):
    """Linear capacity default between the guest's empty and proven full bars.

    The firmware owns voltage calibration and bar selection. Full clears its
    rising hysteresis; empty falls below its low-battery comparison.
    """
    validate_level(level)
    if level == -1:
        return 0xc2
    if (not isinstance(adc_margin, (tuple, list)) or len(adc_margin) != 2 or
            not isinstance(raw_bounds, (tuple, list)) or len(raw_bounds) != 2 or
            any(type(v) is not int for v in (*adc_margin, *raw_bounds)) or
            not all(0 <= v <= 255 for v in (*adc_margin, *raw_bounds)) or
            any(type(v) is not int for v in (empty, bar1, bar2, margin)) or
            not 1 <= empty <= bar1 <= bar2 < 255 - margin or not 0 <= margin <= 32):
        raise ValueError("battery calibration is not ready")
    low, high = empty - 1 - adc_margin[0], bar2 + margin + 1 + adc_margin[1]
    if not raw_bounds[0] <= low < high <= raw_bounds[1]:
        raise ValueError("battery calibration is not ready")
    return low + ((high - low) * level + 50) // 100


def a00_raw_for_level(level, minimum, span, low, full):
    """Linear default between the consumer's proven empty/full scaled bounds."""
    validate_level(level)
    if level == -1:
        return 194
    if (any(type(value) is not int for value in (minimum, span, low, full)) or
            not 0 <= minimum < 255 or not 1 <= span <= 65535 or not 0 <= low < full <= 255):
        raise ValueError("battery calibration is not ready")
    empty = minimum + low * span // 255
    charged = minimum + (full * span + 254) // 255
    if not 0 <= empty < charged <= 255:
        raise ValueError("battery calibration is not ready")
    return empty + ((charged - empty) * level + 50) // 100


def dc0_raw_for_level(level, minimum, span, correction):
    """Invert the guest's scaled ADC and eleven-step indicator, including load bias."""
    validate_level(level)
    if level == -1:
        return 255
    if (any(type(v) is not int for v in (minimum, span, correction)) or
            not 0 <= minimum < 255 or not 1 <= span <= 65535 or not 0 <= correction <= 255):
        raise ValueError("battery calibration is not ready")
    target = (11 * level + 50) // 100
    candidates, warning = [], []
    for raw in range(256):
        scaled = 0 if raw <= minimum else min(255, (raw - minimum) * 255 // span)
        voltage = min(255, scaled + correction) if scaled > 200 else scaled
        bars = max(0, min(11, 11 - (255 - voltage) // 4 if voltage >= 237
                          else 7 - (237 - voltage) // 2))
        if bars == target:
            candidates.append(raw)
            if 200 < voltage < 222:
                warning.append(raw)
    if target == 0:
        # Empty requests the guest's warning path, rather than its normal empty band.
        candidates = warning or [raw for raw in candidates
                                 if (0 if raw <= minimum else (raw - minimum) * 255 // span) <= 200]
    # shortcut: unattainable steps wait for calibration/load changes; extend only
    # when another source-proven policy provides a safe inverse for those steps.
    if not candidates:
        raise ValueError("battery calibration is not ready")
    return max(candidates)


def _dc0_battery_profile(image, ram_base, ram_size):
    source = find_dc0_board_adc_profile(image)
    if not source or not source.get('accepted'):
        return None
    facts = facts_for(image)
    scale, filter_ = source['scale_offset'], source['filter_offset']
    mode = facts.thumb_call_target(filter_ + 0x12)
    average = facts.thumb_call_target(filter_ + 0x74)
    shapes = ((mode, 20, ('8d882629e99cc91bb936b2ba0531b95b53fb20935dff5ea16063251492e6bea0', ())),
              (average, 144, ('33f07258afe6abae8bc02ab6497fd33f00a56b716133e54fc77bdcb6c28fd7d5', (40, 48, 78, 92, 134))))
    if any(entry is None or _normalized_thumb_sha256(image, entry, size) != shape
           for entry, size, shape in shapes):
        return None
    root = facts.thumb_literal_value(filter_ + 2, 6)
    calibration = facts.thumb_literal_value(scale + 0xe, 7)
    active = facts.thumb_literal_value(mode, 1)
    if root is None or calibration is None or active is None or facts.thumb_literal_value(average + 2, 6) != root:
        return None
    spans = ((root, 0x2d), (calibration, 7), (active, 1))
    if not all(ram_base <= address <= ram_base + ram_size - size for address, size in spans):
        return None
    send = facts.thumb_call_target(source['service_offset'] + 0x5c)
    bodies = ((scale, 76), (source['raw_getter_offset'], 28), (source['service_offset'], 190),
              (source['receive_offset'], 174), (send, 116), (filter_, 436), (mode, 20), (average, 144))
    pools = set()
    for entry, size in bodies:
        function = facts.function(CodeAddress(entry, 'thumb'), budget=1024, symbolic_registers={})
        if not function.complete or any(not 0 <= target.address < len(image) for _, target in function.calls):
            return None
        pools.update(literal.pool for literal in function.literals)
    if not all(0 <= pool <= len(image) - 4 for pool in pools):
        return None
    return dict(bus='dc0', selector=2, default_raw=255, minimum=calibration + 2,
                span=calibration + 4, enabled=root + 0xe, correction=root + 0x28,
                correction_active=active, entry=filter_,
                code_intervals=tuple((entry, entry + size) for entry, size in bodies),
                literal_intervals=tuple((pool, pool + 4) for pool in sorted(pools)))


def find_battery_profile(image, ram_base, ram_size):
    reader = find_board_adc_reader(image)
    if reader is None:
        from .battery_a00 import find_profile
        return _dc0_battery_profile(image, ram_base, ram_size) or find_profile(image, ram_base, ram_size)
    read_offset = board_adc_reader_read_offset_at(image, reader)
    reader_size = {0x7e: 0x98, 0x7c: 0x9c, 0x88: 0xa8, 0x78: 0x94, 0x80: 0x9c, 0x98: 0xb4}[read_offset]
    # The closed reader signatures bind channel 2 (or the direct 0x40 mux).
    selector = image[reader + 0x2e] if read_offset in (0x7c, 0x88) else 0x40
    matches = []
    facts = facts_for(image)
    for entry in find_all(image, bytes.fromhex('f8b569461320')):
        if entry & 1:
            continue
        for size, expected, calls, literals, empty, bar1, bar2, margin, adjustment in _LAYOUTS:
            if entry + size > len(image):
                continue
            body = bytearray(image[entry:entry + size])
            values = {}
            for offset in literals:
                word = struct.unpack_from('<H', body, offset)[0]
                if word & 0xf800 != 0x4800:
                    break
                values[offset] = facts.thumb_literal_value(entry + offset, word >> 8 & 7)
                body[offset] = 0
            else:
                targets = [facts.thumb_call_target(entry + offset) for offset in calls]
                if any(target is None or not 0 <= target < len(image) for target in targets):
                    continue
                for offset in calls:
                    body[offset:offset + 4] = bytes(4)
                if hashlib.sha256(body).hexdigest() != expected or any(v is None for v in values.values()):
                    continue
                base, add, delta = empty
                addresses = (values[base] + (values[add] if add >= 0 else 0) + delta,
                             values[bar1], values[bar2])
                if (len(set(addresses)) != 3 or
                        not all(ram_base <= address < ram_base + ram_size for address in addresses)):
                    continue
                pools = {((entry + offset + 4) & ~3) + image[entry + offset] * 4
                         for offset in literals}
                needs_producer = expected in _CORRECTED_BARS or expected in _RING_BARS
                producer = _producer_source(image, facts, ram_base, ram_size, expected in _RING_BARS) if needs_producer else None
                if needs_producer and producer is None:
                    continue
                profile = {'entry': entry, 'empty': addresses[0], 'bar1': addresses[1],
                                'bar2': addresses[2], 'margin': margin, 'selector': selector,
                                'bar_adjustment': adjustment,
                                'code_intervals': ((entry, entry + size), (reader, reader + reader_size)),
                                'literal_intervals': tuple((pool, pool + 4) for pool in sorted(pools))}
                if producer is not None:
                    metadata, code, literals_ = producer
                    profile.update(metadata)
                    profile['code_intervals'] += (code,)
                    profile['literal_intervals'] += literals_
                matches.append(profile)
    if matches:
        return matches[0] if len(matches) == 1 else None
    from .battery_flags import find_profile
    return find_profile(image, facts, ram_base, ram_size, reader, reader_size, selector)


def cached_raw_for_level(level, table, ready, load, activity, activity_mode,
                         activity_state, increment_blocked, increment_flags, cuts):
    """Invert the guest's six-row correction; interpolate its empty/full icon cuts."""
    validate_level(level)
    if level == -1:
        return 194
    # shortcut: saturated cuts stay pending, extend after live calibration proves a valid ADC range.
    values = (ready, load, activity, activity_mode, activity_state, increment_blocked)
    if (not isinstance(table, (tuple, list)) or len(table) != 30 or
            any(type(v) is not int or not 0 <= v <= 255 for v in (*table, *values)) or
            ready != 1 or type(increment_flags) is not int or not 0 <= increment_flags <= 65535 or
            not isinstance(cuts, (tuple, list)) or len(cuts) != 2 or
            any(type(v) is not int for v in cuts) or not 255 >= cuts[0] > cuts[1] >= 0 or
            not 122 < table[2] <= table[1] <= table[0] < 255 or table[4] >= table[2]):
        raise ValueError("battery calibration is not ready")
    low, full = table[2] - 1, table[0]
    target = low + ((full - low) * level + 50) // 100
    band = 0 if load >= cuts[0] else 1 if load >= cuts[1] else 2
    active = activity_mode == 2 or activity_state != 0 or activity == 1
    row = (5 if active else 2) - band
    curve = table[row * 5:row * 5 + 5]
    increment = not increment_blocked and bool(increment_flags & 2)
    candidates = []
    for raw in range(122, 255):  # 255 is the descriptor's invalid-sample sentinel.
        sample = min(255, raw + increment)
        column = next((i for i, cut in enumerate(curve) if cut - 1 <= sample), 4)
        quantity = max(0, min(255, sample + table[column] - curve[column]))
        candidates.append((quantity, raw))
    if not all(any(quantity == endpoint for quantity, _ in candidates) for endpoint in (low, full)):
        raise ValueError("battery calibration is not ready")
    return min(candidates, key=lambda pair: (abs(pair[0] - target), pair[1]))[1]
