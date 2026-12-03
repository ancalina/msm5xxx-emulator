"""Source-qualified queued A00 SBI bridge used by the PMIC driver."""
from ...contracts import _normalized_thumb_sha256
from ...facts import facts_for
from ...signatures import find_all

# Closed transfer bodies, with only BL destinations normalized. No image identity.
_LAYOUTS = (
    (bytes.fromhex('6422c0690f210902'), 4, 0x74,
     ('1438fd094e90b4d2e89d81b4a38fcf53a9b13a3a5121f27c3c199b005c005f0a', (0x42, 0x4a)),
     0x7a, 0x7a,
     ('6c0fb19c79c7af65bb3ac73168906323532e1560dc55f9c50372f9e7e1ee1b5d', (0x18, 0x1c, 0x38, 0x3c, 0x56, 0x5a, 0x70)),
     0x1aa, 0x6a,
     ('a59d5247dfe63a36894aad06bdabba96ac83be2842310cab7ca4719f103a2a34', (8, 14, 26, 38, 72, 88, 98)),
     0x58, (0x18, 0x20), 0x3e),
    (bytes.fromhex('012000046422'), 4, 0x62,
     ('01a30c44622d2e4a290b62bd16e1713341feae1e2fab2a32b96a054bbe1e3ff6', (0x30, 0x38)),
     0x6c, 0x6c,
     ('c7a8424a43eabeb67cddeb7388d7b1e6f43bce4507609a3138c53540ca1b42ca', (6, 10, 42, 46, 72, 76, 98)),
     0x118, 0x56,
     ('eb087c890fee15c83ecb71168d7e813002607472908ae271c2821dd3fc3c62c3', (8, 14, 48, 64, 74)),
     0x40, (2, 0xe), 0x26),
)


def find_a00_bridge(image: bytes) -> int | None:
    """Close initialization, queued writer and W1C/start/completion polling."""
    hits = []
    facts = facts_for(image)
    for anchor, back, size, shape, init_back, init_size, init_shape, writer_delta, writer_size, writer_shape, wait_call, literals, writer_literal in _LAYOUTS:
        for match in find_all(image, anchor):
            wait = match - back
            init, writer = wait - init_back, wait + writer_delta
            bodies = ((wait, size, shape), (init, init_size, init_shape), (writer, writer_size, writer_shape))
            if any(_normalized_thumb_sha256(image, start, length) != expected for start, length, expected in bodies):
                continue
            if any(facts.thumb_call_target(start + offset) is None or not 0 <= facts.thumb_call_target(start + offset) < len(image)
                   for start, _, expected in bodies for offset in expected[1]):
                continue
            if (facts.thumb_call_target(writer + wait_call) != wait or
                    any(facts.thumb_literal_value(wait + offset, 7 if offset == literals[0] else 0) != 0x03000a00 for offset in literals) or
                    facts.thumb_literal_value(writer + writer_literal, 5) != 0x03000a00):
                continue
            hits.append(wait)
    return hits[0] if len(hits) == 1 else None
