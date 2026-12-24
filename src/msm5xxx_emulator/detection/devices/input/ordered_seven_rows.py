"""Polled seven-row, five-column keypad scan that steps through a row order list on three GPIO ports."""
from __future__ import annotations

import struct

from msm5xxx_emulator.detection.fact_bodies import match_thumb_shape
from msm5xxx_emulator.detection.facts import facts_for
from .descriptor import _descriptor_mmio_provenance
from .transport_projection.contacts import qemu_halfword_wire_property

GRAMMAR = "halfword-five-column-rows-v1"
_SENSE = 0x0300072c
_SENSES = (0x1e, 0x1d, 0x1b, 0x17, 0x0f)
# Scan rows 0-4 pull bits 0-4 of the third port low, row 5 bit 4 of the first, row 6 bit 6 of the second.
_PORTS = ((0x03000720, 0x10, (5,)), (0x03000724, 0x40, (6,)), (0x03000728, 0x1f, (0, 1, 2, 3, 4)))
# Host key bit to event, from menu, list and volume behavior of this driver:
# menu, up, left, OK, right, volume down, down, volume up.
_NAVIGATION = {0: 0x09, 1: 0x84, 4: 0x86, 5: 0x8f, 6: 0x87, 8: 0x8d, 9: 0x85, 10: 0x8c}
# lsrs r0, r0, #27; strb r0, [r7, #2], inside the row loop's sense read.
_ANCHOR, _ANCHOR_AT = bytes.fromhex('c006c00eb870'), 0x1fa
# Size, digest, calls and literal loads of the scan up to its key filter, and of the helper that drives every row low.
_SCAN = (0x236, 'e41e920611b4f82413950b6d6d1c0b710b49bfc8b22f2b486ee2c2988ef739ec',
         (0x10, 0x1e, 0x54, 0x62, 0x88, 0x8c, 0xa2, 0xa6, 0xc4, 0xfc, 0x100, 0x116, 0x11a, 0x138, 0x160, 0x164,
          0x17a, 0x17e, 0x196, 0x1be, 0x1c2, 0x1d8, 0x1dc, 0x1f2, 0x232),
         (0x00, 0x0e, 0x16, 0x22, 0x36, 0x52, 0x208, 0x210))
_ALL_LOW = (0x58, 'e7166e228071cbc69281f57c3850d81c87ac1c9bec6ce3347d1b808dc2d280b8',
            (0x02, 0x1a, 0x1e, 0x34, 0x38, 0x4e), (0x06,))


def _scanner(image, entry):
    scan = match_thumb_shape(image, entry, _SCAN)
    if scan is None:
        return None
    calls, literals, pools = scan
    low = match_thumb_shape(image, calls[0x1e], _ALL_LOW)
    descriptor, order = literals[0x22], literals[0x52]
    if (low is None or low[1][0x06] != descriptor or calls[0x232] != calls[0x1e]
            or {literals[0x208], literals[0x210]} != {order} or not 0x43 <= order <= len(image) - 7
            or image[order:order + 7] != bytes(range(7))
            or bytes(image[order - 0x20 + sense] for sense in _SENSES) != bytes(range(5))):
        return None
    row = _descriptor_mmio_provenance(image, descriptor)
    if row is None or row['kind'] != 'validated-scatter':
        return None
    pins = {offset: struct.unpack_from('<I', image, row['source'] + offset)[0] for offset in (0, 0x10, 0x20, 0x34)}
    if tuple(pins.values()) != (*(port for port, _, _ in _PORTS), _SENSE):
        return None
    table = order - 0x43
    # The contact model numbers rows by port and bit, so list the events in that order.
    wires = [scan_row for _, _, rows in _PORTS for scan_row in rows]
    events = [image[table + column * 7 + scan_row] for column in range(5) for scan_row in wires]
    if any(events.count(key) != 1 for key in (*b'123456789*0#', *_NAVIGATION.values())):
        return None
    return {'grammar': GRAMMAR, 'rows': 7, 'columns': 5, 'descriptor': descriptor,
            'presence_site': entry + 0x26, 'sense_site': entry + 0x1f8, 'sense_address': _SENSE,
            'row_ports': [port for port, _, _ in _PORTS], 'row_masks': [mask for _, mask, _ in _PORTS],
            'row_wire_order': list(range(7)), 'event_codes': events, 'navigation_events': dict(_NAVIGATION),
            'no_key': 0x1f, 'single_key_column_sense': list(_SENSES),
            'dependencies': sorted({(entry, _SCAN[0]), (calls[0x1e], _ALL_LOW[0]), (table, 0x4a),
                                    (row['source'], 0x38),
                                    *((start, end - start) for start, end in (*pools, *low[2]))})}


def ordered_seven_row_property(image, config):
    """Return the row wiring and key events of the only matching scanner."""
    if config.load_address != 0:
        return None, None
    image, found, at = bytes(image), [], -1
    while (at := image.find(_ANCHOR, at + 1)) >= 0:
        if not at & 1 and at >= _ANCHOR_AT and (profile := _scanner(image, at - _ANCHOR_AT)) is not None:
            found.append(profile)
    status = config.board_status_input
    if len(found) != 1 or status is not None and any(
            status.address == port and status.mask & mask for port, mask, _ in _PORTS):
        return None, None
    profile = found[0]
    if any(not 0 <= start <= min(len(image), config.flash_size) - size for start, size in profile['dependencies']):
        return None, None
    value = qemu_halfword_wire_property(profile['row_ports'], profile['row_masks'], five_columns=True)
    return f"{value},matrix-halfword-third-port={_PORTS[2][0]:x}:{_PORTS[2][1]:x}", profile
