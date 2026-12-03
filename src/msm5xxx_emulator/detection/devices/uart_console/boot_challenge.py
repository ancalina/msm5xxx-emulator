"""Reset-linked serial challenge using the UART ISR and receive timeout."""
from __future__ import annotations
import hashlib

SIGNATURE = 'boot-uart-register-file-v1'
# shortcut: this closed reset/challenge/init/TX/RX class only; extend after a traced sibling.
_SPANS = (
    (0x0, 0x4, 'c64a5178d7dd9fe8d4fad3124c53c2bc5ac7b218539627865e68675469d1d4c2'),
    (0x1b80, 0x1db8, '719c79c9223e13c3cb842ffae680cd63ab55c0700239a817d7595aa659f41cdc'),
    (0x1e7c, 0x1f58, '16646c7f8f9fd82d2152fa4fe51164e81dfb34c4a16d74834d420a1fa402861c'),
    (0x2500, 0x2530, '39af3b9112460e7cb823c5173cdabad605b26e483fd55ff89eac28f2e2e0482c'),
    (0x3368, 0x3380, '33a730602d2188e10a6f46b41e579eb23c7f5a87df430ef284c889ada9706d0b'),
    (0x20c4, 0x213c, '4e93215a1e655feae989589f68224ba1ee978ded38aa82cfe48f741ffc317474'),
)


def find_boot_uart_profile(image):
    if not isinstance(image, (bytes, bytearray)) or any(
            end > len(image) or hashlib.sha256(image[start:end]).hexdigest() != digest
            for start, end, digest in _SPANS):
        return None
    return dict(signature=SIGNATURE, base=0x03000f0c, primary_entry=0x1b80,
                code_intervals=[[start, end] for start, end, _ in _SPANS])
