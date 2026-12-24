"""Flip level and END contact evidence, built from synthetic call and literal targets."""
from types import SimpleNamespace
import unittest
from msm5xxx_emulator.detection.devices.input.block import machine_properties
from unittest import mock
from msm5xxx_emulator.core.config import BoardStatusInput
from msm5xxx_emulator.detection.devices.input import flip_contacts as contacts, transport_projection
from msm5xxx_emulator.detection.devices.input.descriptor_contacts import _LINE_CHECK, line_end_contact, navigation_events
from msm5xxx_emulator.detection.devices.input.descriptor_contacts import name_end_contact

from test_external_devices import _thumb_bl, ldr_literal, put16, put32

POLL, INIT, SINK, OTHER = 0x100, 0x300, 0x800, 0x900
PORT, STATE = 0x03000680, 0x01001000


def _place(image, at, pattern, calls, literals):
    image[at:at + len(pattern)] = pattern
    for offset, target in calls.items():
        put16(image, at + offset, *_thumb_bl(at + offset, target))
    for number, (offset, (register, value)) in enumerate(literals.items()):
        pool = (at + len(pattern) + 11 & ~3) + number * 4
        put16(image, at + offset, ldr_literal(register, at + offset, pool))
        put32(image, pool, value)


def _flip(*, boot_port=PORT, boot_sink=SINK):
    image = bytearray(0x1000)
    _place(image, POLL, contacts._POLL[:-2], {0x26: OTHER, 0x48: SINK},
           {0: (1, PORT), 0x16: (1, STATE), 0x22: (1, STATE), 0x3E: (1, STATE)})
    put16(image, POLL + 0x4E, *_thumb_bl(POLL + 0x4E, SINK))
    _place(image, INIT, contacts._INIT, {0x22: boot_sink}, {0: (4, boot_port), 0x10: (7, STATE)})
    return image


def _fold(*, port=PORT, called=True):
    image = bytearray(0x1000)
    for offset, code, literals in contacts._FOLD:
        image[POLL + offset:POLL + offset + len(code)] = code
        for site, register in literals:
            pool = 0x300 + offset + site * 2 & ~3
            put16(image, POLL + offset + site, ldr_literal(register, POLL + offset + site, pool))
            put32(image, pool, port if (offset, site) == (0, 2) else STATE)
    image[POLL + 0x184:POLL + 0x184 + len(contacts._FOLD_POST)] = contacts._FOLD_POST
    put16(image, POLL + 0x186, *_thumb_bl(POLL + 0x186, SINK))
    if called:
        put16(image, OTHER, *_thumb_bl(OTHER, POLL))
    return image


def _island(*, boot_sink=SINK, boot_state=STATE):
    image = bytearray(0x1000)
    _place(image, POLL, contacts._ISLAND_POLL, {0x24: OTHER, 0x42: SINK, 0x48: SINK, 0x4E: SINK},
           {0: (1, PORT), 0x18: (0, STATE), 0x20: (0, STATE), 0x38: (0, STATE)})
    _place(image, INIT, contacts._ISLAND_INIT, {0x20: boot_sink, 0x26: boot_sink}, {0x0E: (7, boot_state)})
    return image


def _end(*, release_sink=SINK):
    image = bytearray(0x1000)
    _place(image, POLL, contacts._END, {0x0E: OTHER}, {2: (5, STATE), 0x0A: (0, STATE), 0x14: (4, 0x03000690)})
    _place(image, POLL + 0xC4, contacts._JOIN, {0x1A: release_sink, 0x3A: SINK}, {})
    return image



def _descriptor(*, port=0x03000720, latest=STATE):
    image = bytearray(0x1000)
    _place(image, POLL, contacts._DESCRIPTOR_POLL, {0x26: OTHER},
           {0: (1, 0x01000020), 0x10: (1, STATE), 0x20: (1, latest)})
    put32(image, 0xC24, port)
    return image


LINKER = SimpleNamespace(data_source=0xC00, data_target=0x01000000, data_size=0x100)



def _descriptor_flip(*, sink=SINK, port=0x03000720, roles=True, state=False):
    image = bytearray(0x1000)
    if state:
        _place(image, INIT, contacts._DESCRIPTOR_STATE_INIT, {0x1A: SINK, 0x20: SINK, 0x30: SINK, 0x36: sink},
               {0: (0, 0x01000100), 0x0A: (5, STATE), 0x12: (4, OTHER | 1)})
    else:
        _place(image, INIT, contacts._DESCRIPTOR_INIT, {0x0E: SINK, 0x14: sink}, {0: (0, 0x01000100)})
    for offset, value in ((0, 0xC00), (4, 0x01000000), (8, 0x200), (12, 0x01000200), (16, 0x100)):
        put32(image, 0x40 + offset, value)
    for offset, value in {0: 0x03000720, 4: port, 8: 0x0300072C, 0x10: 0x03000724, 0x18: 0x03000730,
                          0x20: 0x03000728, 0x28: 0x03000734, 0x34: 0x0300072C if roles else 0}.items():
        put32(image, 0xD00 + offset, value)
    return image



class FlipContactTests(unittest.TestCase):
    def test_descriptor_flip_port_comes_from_the_initialised_table(self):
        config = SimpleNamespace(linker=LINKER, board_status_input=None)
        image = bytes(_descriptor())
        self.assertEqual(contacts.find_descriptor_flip(image, config), BoardStatusInput(0x03000720, 0x10, 0x10))
        self.assertIn('board-status-input=3000720:10:10', machine_properties(image, config))
        config.board_status_input = BoardStatusInput(0x03000720, 4, 4)
        self.assertEqual(machine_properties(image, config), [])

    def test_descriptor_flip_rejects_unlinked_sources(self):
        config = SimpleNamespace(linker=LINKER)
        for image in (_descriptor(port=0x01000720), _descriptor(latest=STATE + 4), bytearray(0x1000)):
            self.assertIsNone(contacts.find_descriptor_flip(bytes(image), config))
        for linker in (None, SimpleNamespace(data_source=0xC00, data_target=0x01000000, data_size=0x20)):
            self.assertIsNone(contacts.find_descriptor_flip(bytes(_descriptor()), SimpleNamespace(linker=linker)))

    def test_flip_level_is_open_when_boot_and_poll_agree(self):
        self.assertEqual(contacts.find_flip_status(bytes(_flip())), BoardStatusInput(PORT + 8, 2, 2))

    def test_flip_level_needs_both_linked_readers(self):
        for image in (_flip(boot_port=PORT + 0x10), _flip(boot_sink=OTHER), bytearray(0x1000)):
            self.assertIsNone(contacts.find_flip_status(bytes(image)))
        for at in (POLL + 6, POLL + 0x32, INIT + 6):
            image = _flip()
            image[at] ^= 1
            self.assertIsNone(contacts.find_flip_status(bytes(image)))
        twice = _flip()
        twice[0xA00:0xA80] = twice[INIT:INIT + 0x80]
        put16(twice, 0xA22, *_thumb_bl(0xA22, SINK))
        self.assertIsNone(contacts.find_flip_status(bytes(twice)))


    def test_fold_poll_is_open_when_set(self):
        self.assertEqual(contacts.find_fold_poll(bytes(_fold())), BoardStatusInput(PORT, 8, 8))

    def test_fold_poll_needs_the_whole_called_scanner(self):
        for image in (_fold(port=STATE), _fold(called=False), _fold()[:POLL + 0xd0], bytearray(0x1000)):
            self.assertIsNone(contacts.find_fold_poll(bytes(image)))
        # Mask, set state, clear state, closed event and posting call.
        for at in (6, 0x16, 0x2e, 0x116, 0x184):
            image = _fold()
            image[POLL + at] ^= 1
            self.assertIsNone(contacts.find_fold_poll(bytes(image)))


    def test_island_poll_reports_the_same_contact(self):
        self.assertEqual(contacts.find_flip_status(bytes(_island())), BoardStatusInput(PORT + 8, 2, 2))
        images = [_island(boot_sink=OTHER), _island(boot_state=STATE + 4), _island()[:INIT + 0x20]]
        for at in (POLL + 6, POLL + 0x32, INIT + 4):
            images.append(_island())
            images[-1][at] ^= 1
        for image in images:
            self.assertIsNone(contacts.find_flip_status(bytes(image)))

    def test_descriptor_flip_is_bit_zero_of_the_named_port(self):
        self.assertEqual(contacts.find_flip_status(bytes(_descriptor_flip())), BoardStatusInput(0x03000720, 1, 1))
        self.assertEqual(contacts.find_flip_status(bytes(_descriptor_flip(port=0x03000724))),
                         BoardStatusInput(0x03000724, 1, 1))
        image = _descriptor_flip()
        image[INIT + 0x0C] = 6  # posts another event
        for rejected in (image, _descriptor_flip(sink=OTHER), _descriptor_flip(port=0x03000100),
                         _descriptor_flip(roles=False), _descriptor_flip()[:0xD20]):
            self.assertIsNone(contacts.find_flip_status(bytes(rejected)))

    def test_descriptor_flip_accepts_the_stored_state_form(self):
        self.assertEqual(contacts.find_flip_status(bytes(_descriptor_flip(state=True))),
                         BoardStatusInput(0x03000720, 1, 1))
        image = _descriptor_flip(state=True)
        image[INIT + 0x18] = 7  # posts another event
        for rejected in (image, _descriptor_flip(state=True, sink=OTHER), _descriptor_flip(state=True, roles=False),
                         _descriptor_flip(state=True)[:INIT + 0x30]):
            self.assertIsNone(contacts.find_flip_status(bytes(rejected)))

    def test_end_contact_shares_the_matrix_filter(self):
        profile = {'sense_address': 0x03000694, 'presence_site': POLL + 0x42}
        contact = contacts.end_key_contact(bytes(_end()), profile)['sideband_input']
        self.assertEqual((contact['register'], contact['mask'], contact['polarity'], contact['event']),
                         (0x03000694, 16, 'active-low', 0x51))
        changed = _end()
        changed[POLL + 0x18] = 8
        for image in (_end(release_sink=OTHER), changed):
            self.assertIsNone(contacts.end_key_contact(bytes(image), profile))
        self.assertIsNone(contacts.end_key_contact(bytes(_end()), {**profile, 'sense_address': 0x0300072C}))

    def test_second_event_set_names_its_navigation_keys(self):
        events = [0x84, 0x85, 0x86, 0x8c, 0x83, 0x50, *b"369#", 0x52, 0x88, *b"2580", 0x0a, 0x8b,
                  *b"147*", 0x09, 0x87, 0x89, 0, 0, 0, 0x8a, 0x94]
        names = {0: 0x09, 1: 0x83, 4: 0x85, 5: 0x8b, 6: 0x86, 8: 0x8a, 9: 0x84, 10: 0x89}
        self.assertEqual(navigation_events(events), names)
        self.assertEqual(navigation_events(events + [0x83]), {})
        self.assertEqual(navigation_events(events[1:]), {})

    def test_split_port_matrix_yields_only_to_a_status_on_its_own_ports(self):
        source = dict(row_ports=[0x03000728, 0x03000724], row_masks=[0x1f, 0x4000],
                      row_wire_order=[4, 0, 1, 2, 3, 5], single_key_column_sense=[30, 29, 27, 23, 15])
        with mock.patch.object(transport_projection, 'find_split_port_low5_matrix_scanner', return_value=source):
            matrix = [transport_projection.qemu_split_port_matrix_property(
                b'', SimpleNamespace(board_status_input=status and BoardStatusInput(status, 1, 1)), source)
                for status in (None, 0x03000720, 0x03000724, 0x03000728, 0x0300072c)]
        self.assertIn('matrix-halfword-five-wires=', matrix[0])
        self.assertEqual(matrix[1:], [matrix[0], None, None, None])

    def test_end_contact_fills_only_its_own_cell(self):
        profile = {'rows': 6, 'event_codes': [0] * 30}
        self.assertIs(name_end_contact(profile), profile)
        events = name_end_contact(dict(profile, end_contact=(1, 4)))['event_codes']
        self.assertEqual([i for i, event in enumerate(events) if event], [25])
        self.assertEqual(events[25], 0x51)

    def test_line_check_names_the_lowest_unraised_row(self):
        order, ports = [2, 3, 4, 5, 1, 0], [0x03000724, 0x03000728]
        events = [1] * 24 + [137, 0, 0, 0, 138, 148]

        def cell(*, change=None, literal=0x01000100, ports=ports, events=events, order=order):
            image = bytearray(0x1000)
            _place(image, POLL, _LINE_CHECK, dict.fromkeys((0x12, 0x2A, 0x2E, 0x44, 0x48, 0x5C), SINK),
                   {0: (0, 0x01000100), 0x16: (4, 0x01000100), 0x60: (4, literal)})
            if change is not None:
                image[POLL + change] ^= 1
            return line_end_contact(bytes(image), POLL + 6, 0x01000100, ports, order, events)

        self.assertEqual(cell(), (1, 4))
        for rejected in ({'events': events[:-1]}, {'change': 8}, {'change': 0x6A}, {'literal': 0x01000200}, {'ports': ports[::-1]},
                         {'events': [1] * 30}, {'events': [1] * 24 + [0] * 6}, {'order': [0, 1, 2, 3, 4, 5]}):
            with self.subTest(rejected):
                self.assertIsNone(cell(**rejected))
        self.assertIsNone(line_end_contact(b'', 6, 0x01000100, ports, order, events))


if __name__ == '__main__':
    unittest.main()
