"""Companion processor link, panel evidence and pixel decoding, synthetic data."""
from __future__ import annotations

import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from msm5xxx_emulator.detection.devices.display import companion_writer as writer
from msm5xxx_emulator.detection.devices.display.source_writers import machine_plan, machine_properties
from msm5xxx_emulator.detection.fact_bodies import thumb_body
from msm5xxx_emulator.detection.facts import facts_for
from msm5xxx_emulator.devices.display.companion_indexed import _PALETTE, CompanionIndexed
from msm5xxx_emulator.devices.display.source_plan import apply_source_plan
from test_external_devices import _thumb_bl, ldr_literal, put16, put32

BASE, COMMAND, DATA = 0x02800000, 0x0280001C, 0x0280003A
GPIO = 0x03000660
REGISTER = 0x03000120
PRESENT, OPEN, CLOSE, BACKDROP, WRITE = 0x100, 0x200, 0x240, 0x280, 0x2C0
SENDER, RECEIVER, PIXELS = 0x1000, 0x2000, 0x3000


def _image(*, status=GPIO, transfer=0x80, closer=CLOSE, write=WRITE):
    """Build placeholder driver bodies that carry only the fields the detector reads."""
    image = bytearray(b'\xc0\x46' * 0x2000)
    put16(image, PRESENT, *_thumb_bl(PRESENT, OPEN), 0x2100 | transfer, 0x0049, 0x6938,
          *_thumb_bl(PRESENT + 10, PIXELS), *_thumb_bl(PRESENT + 14, closer))
    for at, code in ((OPEN, writer._OPEN), (CLOSE, writer._CLOSE)):
        image[at:at + len(code)] = code
        put16(image, at + len(code), *_thumb_bl(at + len(code), SENDER), 0xBD0E)
    put16(image, BACKDROP, 0x7D08, 0x2800, 0xD100, 0x7D39, ldr_literal(0, BACKDROP + 8, BACKDROP + 0x10),
          *_thumb_bl(BACKDROP + 10, write))
    put32(image, BACKDROP + 0x10, REGISTER)
    for at, code in ((WRITE, writer._WRITE), (WRITE + 26, writer._WRITE_VALUE)):
        image[at:at + len(code)] = code
    put16(image, WRITE + 36, *_thumb_bl(WRITE + 36, SENDER))
    image[RECEIVER:RECEIVER + len(writer._RECEIVE)] = writer._RECEIVE
    for entry, base_at, loads in ((SENDER, 0x54, {0x38: (0, GPIO)}),
                                  (RECEIVER, 0x3C, {0x34: (0, status), 0x160: (4, GPIO)}),
                                  (PIXELS, None, {0x2E: (2, GPIO), 0x98: (3, GPIO),
                                                  0x42: (5, BASE + 0x20), 0xA0: (3, BASE + 0x20)})):
        if base_at is not None:
            put16(image, entry + base_at, 0x2105, 0x05C9)
        for number, (offset, (register, value)) in enumerate(loads.items()):
            pool = entry + 0x200 + number * 4
            put16(image, entry + offset, ldr_literal(register, entry + offset, pool))
            put32(image, pool, value)
    put16(image, PIXELS + 0xB2, 0x2E10)
    put16(image, PIXELS + 0xC0, 0x2A10)
    return bytes(image)


def _shapes(image):
    """Describe the placeholder bodies the way the driver bodies are described."""
    result = {}
    for name, entry in (('_SENDER_SHAPE', SENDER), ('_RECEIVER_SHAPE', RECEIVER), ('_PIXEL_SHAPE', PIXELS)):
        size = getattr(writer, name)[0]
        body = thumb_body(facts_for(image), entry, size, limit=len(image))
        result[name] = (size, body.sha256, tuple(at for at, _ in body.calls),
                        tuple(at for at, _, _, _ in body.literals))
    return result


def _config(**changes):
    values = dict(image_kind='firmware', load_address=0, image_offset=0, entry=0, missing_overlays=[],
                  ram_bootstrap_profile=None, display_geometry_source='auto-default', width=176, height=220)
    return SimpleNamespace(**{**values, **changes})


def _frame(text):
    return [(COMMAND, value << 8) for value in (2, *text.encode(), 3)]


class CompanionLinkTests(unittest.TestCase):
    def test_framing_replies_and_reset_line(self):
        root = Path(__file__).resolve().parents[1]
        core = root / 'native/qemu/msm5xxx-companion-link.c'
        with tempfile.TemporaryDirectory(prefix='msm5xxx-companion-test-') as tmp:
            binary = Path(tmp) / 'companion-link-core'
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic',
                            '-fsanitize=undefined', '-fno-sanitize-recover=undefined', '-O1',
                            '-I', str(core.parent), str(core), str(root / 'tests/fixtures/companion-link-core.c'),
                            '-o', str(binary)], check=True, capture_output=True, text=True, timeout=60)
            result = subprocess.run([str(binary)], check=True, capture_output=True, text=True, timeout=60)
            self.assertIn('PASS:', result.stdout)


class CompanionEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.image = _image()
        shapes = patch.multiple(writer, **_shapes(self.image))
        shapes.start()
        self.addCleanup(shapes.stop)

    def test_linked_driver_selects_panel_and_link(self):
        plan = machine_plan(self.image, self.image, _config())
        capability, = plan.capabilities
        self.assertEqual(dict(capability.parameters)['companion'], (32, 16, BASE, COMMAND, DATA, REGISTER))
        self.assertEqual(machine_properties(plan), ',companion-link=300066c:2800000')
        decoder = SimpleNamespace()
        apply_source_plan(decoder, plan)
        self.assertIsInstance(decoder._lcd_b0_source_page, CompanionIndexed)

    def test_unlinked_or_inconsistent_driver_is_rejected(self):
        for changes in ({'status': GPIO + 0x20}, {'transfer': 0x40}, {'closer': OPEN}, {'write': OPEN}):
            with self.subTest(changes):
                self.assertIsNone(writer.find_companion_panel(_image(**changes)))
        for at in (SENDER + 0x80, RECEIVER + 0x80, PIXELS + 0x80):
            changed = bytearray(self.image)
            struct.pack_into('<H', changed, at, 0x2000)
            self.assertIsNone(writer.find_companion_panel(bytes(changed)))
        self.assertIsNone(writer.find_companion_panel(b''))

    def test_loaded_image_and_explicit_geometry_must_agree(self):
        changed = bytearray(self.image)
        changed[PIXELS + 0x80] ^= 1
        self.assertFalse(machine_plan(self.image, bytes(changed), _config()).capabilities)
        self.assertFalse(machine_plan(self.image, self.image,
                                      _config(display_geometry_source='manual')).capabilities)


class CompanionPixelTests(unittest.TestCase):
    def setUp(self):
        self.panel = CompanionIndexed(4, 2, BASE, COMMAND, DATA, REGISTER)

    def _send(self, *writes):
        return [frame for address, value in writes
                if (frame := self.panel.write(address, 2, value)[1]) is not None]

    def _indexes(self, frame):
        return [_PALETTE.index(frame[at:at + 3]) for at in range(0, len(frame), 3)]

    def test_open_transfer_publishes_low_nibble_first(self):
        frame, = self._send(*_frame('0102050103'), *((DATA, value) for value in (0xF0, 0x32, 0, 0xFF)),
                            *_frame('010303'))
        self.assertEqual(self._indexes(frame), [0, 15, 2, 3, 0, 0, 15, 15])

    def test_index_zero_shows_the_backdrop_register(self):
        pixels = [*_frame('0102050100'), *[(DATA, 0x80)] * 4]
        self.assertEqual(self._send(*_frame('000509200100030200')), [])
        first, second = self._send(*pixels, *_frame('000509200100030500'))
        self.assertEqual(self._indexes(first), [2, 8] * 4)
        self.assertEqual(self._indexes(second), [5, 8] * 4)
        for text in ('000509200100030500', '000509240100030700', '0005092001000307', '00050920010003xx00'):
            self.assertEqual(self._send(*_frame(text)), [])

    def test_pixels_need_a_display_transfer_and_reopen_restarts(self):
        pixels = [(DATA, 0xFF)] * 4
        self.assertEqual(self._send(*pixels), [])
        self.assertEqual(self._send(*_frame('0102050200'), *pixels), [])
        frame, = self._send(*_frame('0102050100'), *pixels[:3], *_frame('0102050100'), *[(DATA, 0)] * 4)
        self.assertEqual(set(frame), {0})
        self.assertEqual(self._send(*pixels), [])
        self.assertEqual(self.panel.write(0x02000000, 2, 0), (False, None))


if __name__ == '__main__':
    unittest.main()
