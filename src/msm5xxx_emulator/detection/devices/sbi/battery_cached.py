"""Closed cached ADC producer and six-row battery indicator conversion."""
from ...contracts import _normalized_thumb_sha256
from ...facts import facts_for
from ...signatures import find_all

# Whole verified bodies, with BL destinations normalized. Inline pool variants
# retain their source bytes; they are code signatures, never image identities.
_BODIES = {
    'producer': (2354, (('10743ee7f4d2a69705c2e9b3931300aef91de55e90c10daf8eb0a8373928894a', (34, 66, 78, 96, 112, 124, 148, 160, 176, 194, 198, 218, 244, 266, 304, 308, 312, 316, 320, 324, 328, 332, 368, 372, 398, 404, 508, 586, 694, 718, 786, 790, 820, 836, 850, 866, 882, 908, 950, 960, 982, 998, 1002, 1014, 1020, 1024, 1038, 1044, 1066, 1072, 1078, 1088, 1092, 1102, 1114, 1152, 1156, 1204, 1212, 1252, 1292, 1326, 1336, 1354, 1368, 1382, 1400, 1420, 1436, 1448, 1456, 1464, 1478, 1492, 1506, 1546, 1554, 1594, 1610, 1618, 1646, 1652, 1666, 1682, 1716, 1726, 1760, 1770, 1782, 1788, 1838, 1844, 1892, 1908, 1926, 1930, 1950, 1974, 1992, 2008, 2018, 2042, 2052, 2062, 2086, 2148, 2152, 2162, 2166, 2186, 2218, 2252, 2270, 2296, 2306, 2316, 2334, 2348)), ('0dca0cf794c4218a590e643e145bae4cd7fe33613f6ade80145d89598e6c5b3a', (34, 66, 78, 96, 112, 124, 148, 160, 176, 194, 198, 218, 244, 266, 304, 308, 312, 316, 320, 324, 328, 332, 368, 372, 398, 404, 508, 586, 694, 718, 786, 790, 820, 836, 850, 866, 882, 908, 950, 960, 982, 998, 1002, 1014, 1020, 1024, 1038, 1044, 1066, 1072, 1078, 1088, 1092, 1102, 1114, 1152, 1156, 1204, 1212, 1252, 1292, 1326, 1336, 1354, 1368, 1382, 1400, 1420, 1436, 1448, 1456, 1464, 1478, 1492, 1506, 1546, 1554, 1594, 1610, 1618, 1646, 1652, 1666, 1682, 1716, 1726, 1760, 1770, 1782, 1788, 1838, 1844, 1892, 1908, 1926, 1930, 1950, 1974, 1992, 2008, 2018, 2042, 2052, 2062, 2086, 2148, 2152, 2162, 2166, 2186, 2218, 2252, 2270, 2296, 2306, 2316, 2334, 2348)))),
    'correction': (182, (('390ccb6da5ef2539e43f9e5314f950730226accb6184f6ad22d9c5a6da6e4907', (10, 18, 26, 46)), ('73e39a4a8e5b21c9230ea489edab788633819bce9a57ec6dd4b9ebe33df921ab', (10, 18, 26, 46)))),
    'calibrate': (174, (('92b89ee6096c0280327180336401108fdddb540f6fe0b811673e9d82d1ba9244', (156,)),)),
    'policy': (250, (('ef84a189a9e6fe9d18e3dbf905b3ffa5c5fd561c1ef24165ef1ac9975690f11a', (2, 20, 30, 58, 100, 224, 244)),)),
    'cached': (38, (('4a756e8eaf65b2202d68d66820ce4c8bc2bcb82fb096a8c9b9ad6f35c06ad5d9', (6,)),)),
    'update': (80, (('bbd6201ce073d7f0244057cc4d55026448fba787b578d941daebdaed1d7750db', (12, 20, 28, 56, 60)),)),
    'enabled': (26, (('566ecbbdc351950ef2d883a47d46d54e18d8ac64453c29326fe4bda548087432', (2,)),)),
    'reader': (156, (('d1bb336c835ec8b536345540e1e6cf3cf0cba9dce8ddcaf2911b226eefff3451', (50, 84, 96, 120, 132, 142)),)),
    'adc': (228, (('702adcf84929e23716bf405942edb1a6549c3b18fa145d8219dfffaf06f6eefb', (18, 38, 54, 70, 80, 126, 158, 186, 196, 206, 214)),)),
    'pmic': (28, (('86c9c2021811b424c3bca7f7a6196f73671b3177806e17095a89b2db18e81a4b', (10,)),)),
    'transfer': (256, (('70ba3782095a54e0f5952fad67801d95a0c6d3a7dc0d979b1e389723d2a0fe84', (8, 14, 48, 64, 78, 136, 150, 212, 226, 240, 250)),)),
    'mode_test': (24, (('f44c951c74ada5c3e1de70a4dce14692390b21e65e9723071e1b0cda5326e544', (4,)),)),
    'mode': (8, (('f442dfe5b659cd7831b51211fe3ae1d713d15ca4303be93c1e27367f80bcf66d', ()),)),
    'state': (18, (('148cd498c800910a4168f73b9d7a2dd7e8f8dbe125eea4d8182c56fcfa9334a2', ()),)),
    'state_two': (18, (('b69c89ba73df14fe031de4434ead61871b96c3c2c2c617f45d0e40351b0924e6', ()),)),
    'quantity': (6, (('ee3b524b21b3c894174d455998137108497080fecf0e5ff06be77cc0fb3fd903', ()),)),
    'average': (6, (('ee5832cef36fcb5263d6bfb37f009ce7b235fff5df095ba5ce6b50d0b697f79c', ()),)),
    'load': (6, (('a1e6198d16e4cc5e720e2ec897c0fe558bfc62afd6b762a97e9278670e2098f9', ()),)),
    'auxiliary': (8, (('580e60b99e7a1ee91d1af59ea8a0e87cc9c09d9291ba04ac6c9e8569e6c2b3b3', ()),)),
}


def find_profile(image, ram_base, ram_size, bridge, bridge_bodies):
    from .battery_a00 import _resolve
    facts = facts_for(image)
    matches = []
    for producer in find_all(image, bytes.fromhex('f0b589b0ff2005900020')):
        bodies = list(bridge_bodies)
        aliases = []

        def body(entry, name):
            size, shapes = _BODIES[name]
            if (entry is None or entry & 1 or entry < 0 or entry + size > len(image) or
                    _normalized_thumb_sha256(image, entry, size) not in shapes):
                raise ValueError
            bodies.append((entry, size))
            return entry

        def call(entry, offset, name):
            target, spans = _resolve(image, facts.thumb_call_target(entry + offset))
            aliases.extend(spans)
            return body(target, name)

        def literal(entry, offset):
            word = int.from_bytes(image[entry + offset:entry + offset + 2], 'little')
            value = facts.thumb_literal_value(entry + offset, word >> 8 & 7)
            if value is None:
                raise ValueError
            return value

        try:
            body(producer, 'producer')
            update = call(producer, 368, 'update')
            enabled = call(producer, 372, 'enabled')
            cached = call(enabled, 2, 'cached')
            if call(producer, 1838, 'cached') != cached or literal(update, 2) != literal(cached, 14):
                continue
            reader = call(update, 28, 'reader')
            adc = call(reader, 50, 'adc')
            pmic = call(adc, 158, 'pmic')
            transfer = call(pmic, 10, 'transfer')
            if facts.thumb_call_target(transfer + 136) != bridge:
                continue
            correction = call(producer, 508, 'correction')
            calibrate = body(correction + _BODIES['correction'][0], 'calibrate')
            mode_test = call(correction, 10, 'mode_test')
            mode = call(mode_test, 4, 'mode')
            state = call(correction, 18, 'state')
            state_two = call(correction, 26, 'state_two')
            load = call(correction, 46, 'load')
            auxiliary = call(calibrate, 156, 'auxiliary')
            context = literal(load, 0)
            table = literal(calibrate, 4)
            if (literal(auxiliary, 0) != context or literal(producer, 336) != context or
                    literal(correction, 84) + 0x28 != table or
                    literal(state, 0) != literal(state_two, 0)):
                continue
            policies = []
            for anchor in find_all(image, bytes.fromhex('142806d0')):
                policy = anchor - 6
                if policy < 0 or _normalized_thumb_sha256(image, policy, 250) not in _BODIES['policy'][1]:
                    continue
                if literal(policy, 10) != table:
                    continue
                quantity = call(policy, 30, 'quantity')
                average = call(policy, 100, 'average')
                if literal(quantity, 0) == context == literal(average, 0):
                    policies.append(body(policy, 'policy'))
            if len(policies) != 1:
                continue
            cuts_address = literal(correction, 50)
            if not 0 <= cuts_address <= len(image) - 2:
                continue
            cuts = tuple(image[cuts_address:cuts_address + 2])
            if not 255 >= cuts[0] > cuts[1] >= 0:
                continue
            profile = dict(bus='a00', selector=0, table=table, ready=table - 0x26,
                           kind=literal(reader, 18), channel=literal(reader, 18) + 1,
                           mode=literal(reader, 18) + 3, load=context + 2,
                           activity=literal(correction, 34) + 12,
                           activity_mode=literal(mode, 0) - 0x13,
                           activity_state=literal(state, 0) + 0xac,
                           increment_blocked=literal(producer, 10) + 0x21,
                           increment_flags=literal(producer, 472), band_cuts=cuts,
                           entry=policies[0])
            widths = {key: 1 for key in ('ready', 'kind', 'channel', 'mode', 'load', 'activity',
                                        'activity_mode', 'activity_state', 'increment_blocked')}
            widths.update(table=30, increment_flags=2)
            if any(not ram_base <= profile[key] <= ram_base + ram_size - width
                   for key, width in widths.items()):
                continue
            pools = {(cuts_address, cuts_address + 2)}
            for entry, size in bodies:
                for offset in range(0, size - 1, 2):
                    word = int.from_bytes(image[entry + offset:entry + offset + 2], 'little')
                    if word & 0xf800 == 0x4800:
                        pool = ((entry + offset + 4) & ~3) + (word & 255) * 4
                        if not 0 <= pool <= len(image) - 4:
                            raise ValueError
                        pools.add((pool, pool + 4))
            profile['code_intervals'] = tuple((entry, entry + size) for entry, size in bodies) + tuple(aliases)
            profile['literal_intervals'] = tuple(sorted(pools))
            matches.append(profile)
        except ValueError:
            continue
    return matches[0] if len(matches) == 1 else None
