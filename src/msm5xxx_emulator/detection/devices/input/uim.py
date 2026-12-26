"""The removable card shares the second UART's data line."""
import struct

from msm5xxx_emulator.core.board_inputs import BoardStatusInput
from msm5xxx_emulator.detection.chip_layout import _thumb_literal_roots


def find_uim_input(image: bytes, layout, present: bool) -> BoardStatusInput | None:
    if getattr(getattr(layout, 'uart_secondary', None), 'base', None) != 0x03000e8c:
        return None
    # shortcut: recognize the Thumb descriptor driver for this pair of pins.
    # Extend when reset and power wiring are established for another board.
    for pc, port, _ in _thumb_literal_roots(image, 0x03000ec0, minimum_size=68):
        ops = struct.unpack_from('<34H', image, pc)
        # MR2 = eight bits, even parity, two stops, via the clock register base.
        data = ops[1] >> 8 & 7
        if not (ops[1] & 0xf8ff == 0x203e and data != port and
                ops[2] == 0x3830 | port << 8 and ops[3] == 0x7000 | port << 3 | data):
            continue
        # Two halfword shadow updates on the same descriptor, each written
        # through its output pointer. Power off (set bit 6), reset low (clear 9).
        for j in range(4, 13):
            base = ops[j] >> 8 & 7
            power = ops[j + 1] >> 8 & 7
            value = ops[j + 2] & 7
            ptr = ops[j + 6] & 7
            if (ops[j] & 0xf800 != 0x4800 or ops[j + 1] & 0xf8ff != 0x2040 or
                    len({base, power, value, ptr}) != 4 or
                    ops[j + 2:j + 8] != (
                        0x8b80 | base << 3 | value, 0x4300 | power << 3 | value,
                        0x8380 | base << 3 | value, 0x8b80 | base << 3 | value,
                        0x6900 | base << 3 | ptr, 0x8000 | ptr << 3 | value)):
                continue
            k = j + 14
            reset = ops[k + 1] >> 8 & 7
            if reset not in (base, value) and ops[k:k + 8] == (
                    0x8980 | base << 3 | value, 0x2001 | reset << 8,
                    9 << 6 | reset << 3 | reset, 0x4380 | reset << 3 | value,
                    0x8180 | base << 3 | value, 0x8980 | base << 3 | value,
                    0x6800 | base << 3 | ptr, 0x8000 | ptr << 3 | value):
                # No separate detect switch. The first presence sample is RX_READY.
                return BoardStatusInput(0x03000e94, 1, int(present), 'uim',
                                        'UART card reset and active-low power', 1)
    return None
