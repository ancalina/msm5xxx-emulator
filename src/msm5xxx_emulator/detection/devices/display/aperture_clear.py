"""Boot geometry from a command/data LCD controller clear at the LCD aperture.

The firmware selects the bus LCD controller by forming its base 0x02000000 with
``movs r2,#1; lsls r2,#0x19`` and clears the panel with a nested counted loop
that writes RGB565 halfwords to the data port at base+2
(``strh r3,[r2,#2]``). The inner loop runs the panel width, the outer loop its
height; the two ``cmp`` immediates are the only bytes of the body that vary, so
the width and height are read from them rather than assumed.
"""
from __future__ import annotations

# Thumb body of the nested clear loop:
#   movs r2,#1; lsls r2,r2,#0x19   -> r2 = 0x02000000 (LCD aperture base)
#   movs r3,#0; movs r0,#0
#   strh r3,[r2,#2]                -> data port = base + 2, RGB565 halfword
#   adds r0,#1; cmp r0,#(W-1); ble <inner>
#   adds r1,#1; cmp r1,#(H-1); ble <outer>
# Bytes at _W_OFFSET and _H_OFFSET are width-1 and height-1; the fixed bytes
# pin the controller base, the data port and the two back branches.
_PREFIX = bytes.fromhex("012252060023002053800130")  # ... through adds r0,#1
_MID = bytes.fromhex("28fbdd0131")                    # cmp r0 ; ble ; adds r1,#1
_TAIL = bytes.fromhex("29f7dd")                        # cmp r1 ; ble
_W_OFFSET = len(_PREFIX)                               # 12
_H_OFFSET = len(_PREFIX) + 1 + len(_MID)               # 18
_LEN = len(_PREFIX) + 1 + len(_MID) + 1 + len(_TAIL)   # 22


def find_aperture_clear_geometry(image: bytes):
    """Return (width, height) for the aperture clear loop, or None.

    Bounds-checked and never raises on unrelated or truncated input; an
    ambiguous match (two conflicting geometries) also returns None.
    """
    if not isinstance(image, (bytes, bytearray)):
        return None
    found = set()
    start = image.find(_PREFIX)
    while start != -1:
        end = start + _LEN
        if not (start & 1) and end <= len(image):
            mid = image[start + _W_OFFSET + 1:start + _W_OFFSET + 1 + len(_MID)]
            tail = image[end - len(_TAIL):end]
            if mid == _MID and tail == _TAIL:
                width = image[start + _W_OFFSET] + 1
                height = image[start + _H_OFFSET] + 1
                found.add((width, height))
        start = image.find(_PREFIX, start + 1)
    if len(found) == 1:
        return next(iter(found))
    return None
