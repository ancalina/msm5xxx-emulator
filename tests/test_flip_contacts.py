"""Flip level and END contact evidence, built from synthetic call and literal targets."""
import unittest
from types import SimpleNamespace

from msm5xxx_emulator.core.config import BoardStatusInput
from msm5xxx_emulator.detection.devices.input import flip_contacts as contacts
from msm5xxx_emulator.detection.devices.input.block import machine_properties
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


if __name__ == '__main__':
    unittest.main()
