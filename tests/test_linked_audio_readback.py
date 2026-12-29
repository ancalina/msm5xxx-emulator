"""Synthetic checks for linked byte-port MA3 readback recognition."""
from __future__ import annotations

import struct
import unittest
from unittest.mock import patch
from types import SimpleNamespace

from msm5xxx_emulator.detection.devices.audio.rules.linked_readback import (
    _leaf,
    find_linked_ma3_readback,
)
from msm5xxx_emulator.detection.devices.audio.selection import (
    boot_transport_selection,
    register_transport_eligible,
)
from msm5xxx_emulator.detection.devices.audio.transport_projection import (
    qemu_audio_aperture,
)
from msm5xxx_emulator.detection.devices.audio.rules.ma3 import _find_ma3_readback_candidate


def _code(*words: int) -> bytes:
    return struct.pack("<" + "H" * len(words), *words)


def _bl(source: int, target: int) -> tuple[int, int]:
    displacement = target - (source + 4)
    if displacement & 1 or not -(1 << 22) <= displacement < (1 << 22):
        raise ValueError("Thumb BL target out of range")
    imm = displacement & 0x7FFFFF
    first = 0xF000 | (imm >> 12 & 0x7FF)
    second = 0xF800 | (imm >> 1 & 0x7FF)
    return first, second


def _put_bl(image: bytearray, source: int, target: int) -> None:
    struct.pack_into("<HH", image, source, *_bl(source, target))


def _base_setup() -> tuple[int, ...]:
    # MOVS r1,#0xb0; LSLS r1,r1,#18 => 0x02c00000.
    return (0x21B0, 0x0489)


def _leaf(kind: str, offset: int = 0, tail: tuple[int, ...] = ()) -> bytes:
    access = (0x7008 if kind == "write" else 0x7808) + (offset << 6)
    return _code(*_base_setup(), *tail, access, 0x4770)


def _synthetic_profile_image() -> bytes:
    image = bytearray(b"\xc0\x46" * 0x500)
    verifier = 0x100
    reader = 0x200
    poller_a, poller_b = 0x400, 0x480
    write_0, write_2, read_2, status = 0x600, 0x620, 0x640, 0x660
    # Exact three-range verifier grammar with linked calls at all three loops.
    code = [0x46C0] * 45
    def put(off: int, word: int) -> None:
        code[off // 2] = word

    for off, word in ((0, 0x2490), (2, 0x2700), (4, 0x43FD), (6, 0x19E0), (8, 0x2102),
                      (14, 0x0600 | 24 << 6), (16, 0x0800 | 24 << 6), (18, 0x2860),
                      (22, 0x3701), (24, 0x2F10), (28, 0x24A0), (30, 0x2700),
                      (32, 0x19E0), (34, 0x2102), (40, 0x0600 | 24 << 6),
                      (42, 0x0800 | 24 << 6), (44, 0x283C), (48, 0x3701),
                      (50, 0x2F10), (54, 0x24FF), (56, 0x344B), (58, 0x2700),
                      (60, 0x19E0), (62, 0x2102), (68, 0x0600 | 24 << 6),
                      (70, 0x0800 | 24 << 6), (72, 0x2840), (84, 0x3701),
                      (86, 0x2F08)):
        put(off, word)
    # Branch offsets are encoded by the verifier recognizer as well as decoded
    # by the source scan; assign them from their required destinations.
    def branch(at: int, condition: int, destination: int) -> int:
        delta = destination - (at + 4)
        if delta & 1 or not -256 <= delta <= 254:
            raise ValueError("short branch out of range")
        return 0xD000 | condition << 8 | (delta // 2 & 0xFF)

    put(20, branch(verifier + 20, 1, verifier + 76))
    put(26, branch(verifier + 26, 3, verifier + 6))
    put(46, branch(verifier + 46, 1, verifier + 76))
    put(52, branch(verifier + 52, 3, verifier + 32))
    put(74, branch(verifier + 74, 0, verifier + 84))
    put(88, branch(verifier + 88, 3, verifier + 60))
    struct.pack_into("<" + "H" * len(code), image, verifier, *code)
    reader_code = [0xB5F8, 0x1C07, 0x1C0D, 0x2003] + [0x46C0] * (0xC8 // 2 - 4)
    reader_code[0x0C // 2] = 0x2F80
    reader_code[0x14 // 2] = 0x2301
    reader_code[0x16 // 2] = 0x039B
    reader_code[0x18 // 2] = 0x429F
    struct.pack_into("<" + "H" * len(reader_code), image, reader, *reader_code)
    for source, target in ((verifier + 10, reader), (verifier + 36, reader), (verifier + 64, reader)):
        _put_bl(image, source, target)
    for source, target in ((reader + 8, write_0), (reader + 0x20, poller_a),
                           (reader + 0x30, poller_b), (reader + 0x84, write_2),
                           (reader + 0xC4, read_2), (poller_a, status), (poller_b, status)):
        _put_bl(image, source, target)
    for entry, code_bytes in ((write_0, _leaf("write")), (write_2, _leaf("write", 2)),
                              (read_2, _leaf("read", 2)), (status, _leaf("read"))):
        image[entry:entry + len(code_bytes)] = code_bytes
    return bytes(image)


class SharedWindowReadbackTests(unittest.TestCase):
    def test_port_function_may_do_work_before_its_access(self) -> None:
        find = _find_ma3_readback_candidate
        base = _code(*_base_setup())
        # The same functions on the 0x02840000 window, entered 4, 12 and 14 bytes before their access.
        for lead, status in ((0, "accepted"), (4, "accepted"), (5, "rejected")):
            image = _synthetic_profile_image().replace(base, _code(0x21A1, 0x0489))
            moved = bytearray(image)
            for entry in (0x600, 0x620, 0x640, 0x660):
                moved[entry:entry + 0x1C] = _code(*[0x46C0] * lead) + image[entry:entry + 0x1C - 2 * lead]
            with self.subTest(lead=lead):
                self.assertEqual(find(bytes(moved))["static_status"], status)


class LinkedReadbackLeafTests(unittest.TestCase):
    def test_byte_writer_and_unsigned_reader_are_closed(self) -> None:
        image = bytearray(0x80)
        image[0x20:0x20 + len(_leaf("write"))] = _leaf("write")
        image[0x30:0x30 + len(_leaf("read", 2))] = _leaf("read", 2)
        writer = _leaf_facts(bytes(image), 0x20)
        reader = _leaf_facts(bytes(image), 0x30)
        self.assertEqual((writer["kind"], writer["address"]), ("write", 0x02C00000))
        self.assertEqual((reader["kind"], reader["address"]), ("read", 0x02C00002))
        self.assertEqual(writer["site"], 0x24)
        self.assertEqual(reader["site"], 0x34)

    def test_writer_must_forward_argument_and_reader_must_return_loaded_byte(self) -> None:
        self.assertIsNone(_leaf_facts(_leaf("write", tail=(0x2000,)), 0))
        overwritten = _code(*_base_setup(), 0x7808, 0x2000, 0x4770)
        self.assertIsNone(_leaf_facts(overwritten, 0))

    def test_byte_width_unconditional_thumb16_and_no_calls_are_required(self) -> None:
        halfword = _code(*_base_setup(), 0x8848, 0x4770)
        conditional = _code(0xD000, *_base_setup(), 0x7808, 0x4770)
        thumb2 = _code(0xF240, 0x01B0, 0x0489, 0x7808, 0x4770)
        called = _code(*_base_setup(), 0xF000, 0xF800, 0x7808, 0x4770)
        for image in (halfword, conditional, thumb2, called):
            self.assertIsNone(_leaf_facts(image, 0))


class LinkedReadbackRecognitionTests(unittest.TestCase):
    def test_accessors_may_call_only_a_proven_noop(self) -> None:
        image = bytearray(_synthetic_profile_image())
        noop = 0x800
        struct.pack_into('<H', image, noop, 0x4770)
        for entry, kind, port in ((0x600, 'write', 0), (0x620, 'write', 2),
                (0x640, 'read', 2), (0x660, 'read', 0)):
            if kind == 'write':
                code = _code(*_base_setup(), 0xb500, 0x7008 | port << 6,
                    0, 0, 0xbc08, 0x4718)
            else:
                code = _code(*_base_setup(), 0xb580, 0x780f | port << 6,
                    0, 0, 0x1c38, 0xbc80, 0xbc08, 0x4718)
            image[entry:entry + len(code)] = code
            _put_bl(image, entry + 8, noop)
        profile = find_linked_ma3_readback(bytes(image))
        self.assertIsNotNone(profile)
        self.assertIn((noop, 2), profile['nor_dependencies'])
        struct.pack_into('<H', image, noop, 0x2000)
        self.assertIsNone(find_linked_ma3_readback(bytes(image)))

    def _delayed_image(self, delay=0x800, status_delay=None):
        """Accessors that wait in one helper; the reader reports a failed wait before its last read."""
        image = bytearray(_synthetic_profile_image())
        image[delay:delay + 4] = _code(0x3801, 0x4770)
        for entry, kind, port in ((0x600, 'write', 0), (0x620, 'write', 2), (0x640, 'read', 2), (0x660, 'read', 0)):
            code = (_code(*_base_setup(), 0xb500, 0x7008 | port << 6, 0, 0, 0xbc08, 0x4718) if kind == 'write' else
                    _code(*_base_setup(), 0xb580, 0x780f | port << 6, 0, 0, 0x1c38, 0xbc80, 0xbc08, 0x4718))
            image[entry:entry + len(code)] = code
            _put_bl(image, entry + 8, status_delay if status_delay and entry == 0x660 else delay)
        image[0x2c4:0x2c8] = _code(0x46c0, 0x46c0)
        _put_bl(image, 0x2b8, 0x900)
        _put_bl(image, 0x2d8, 0x640)
        return image

    def test_accessors_may_share_one_delay_and_report_a_failed_wait(self) -> None:
        profile = find_linked_ma3_readback(bytes(self._delayed_image()))
        self.assertIsNotNone(profile)
        self.assertEqual(profile['sites'], {'write_0': [0x606], 'write_2': [0x626], 'read_2': [0x646], 'read_0': [0x666]})
        self.assertIn((0x200, 0xdc), profile['nor_dependencies'])

    def test_delay_must_be_shared_and_touch_no_port(self) -> None:
        image = self._delayed_image(status_delay=0x840)
        image[0x840:0x844] = _code(0x3801, 0x4770)
        self.assertIsNone(find_linked_ma3_readback(bytes(image)))
        image = self._delayed_image()
        image[0x800:0x808] = _leaf('read')
        self.assertIsNone(find_linked_ma3_readback(bytes(image)))
        self.assertIsNone(find_linked_ma3_readback(bytes(self._delayed_image()[:0x2d8])))

    def _narrowed_image(self, widen=(6, 0x24, 0x44)):
        """The same readback chain with the register number narrowed to 16 bits before every read."""
        image = bytearray(_synthetic_profile_image())
        image[0x100:0x15a] = b"\xc0\x46" * 45
        read = (0x19E0, 0x0400, 0x0C00, 0x2102, 0, 0, 0x0600, 0x0E00)
        code = (0x2490, 0x2700, 0x43FD, *read, 0x2860, 0xD11E, 0x3701, 0x2F10, 0xD3F2,
                0x24A0, 0x2700, *read, 0x283C, 0xD10F, 0x3701, 0x2F10, 0xD3F2,
                0x24FF, 0x344B, 0x2700, *read, 0x2840, 0xD003, 0x1C28, 0xBCB0, 0xBC08, 0x4718,
                0x3701, 0x2F08, 0xD3EE)
        image[0x100:0x100 + 2 * len(code)] = _code(*code)
        for at in widen:
            _put_bl(image, 0x108 + at, 0x200)
        # MOVS r0, #9; LSLS r0, r0, #22 and a data port 0x80 above it.
        for entry, access in ((0x600, 0x7008), (0x660, 0x7808)):
            image[entry:entry + 8] = _code(0x2109, 0x0589, access, 0x4770)
        for entry, access in ((0x620, 0x7008), (0x640, 0x7808)):
            image[entry:entry + 12] = _code(0x4901, access, 0x4770, 0x46C0, 0x0080, 0x0240)
        return image

    def test_narrowed_register_numbers_and_a_wide_port_spacing_are_accepted(self) -> None:
        profile = find_linked_ma3_readback(bytes(self._narrowed_image()))
        self.assertIsNotNone(profile)
        self.assertEqual((profile['base'], profile['data_offset']), (0x02400000, 0x80))
        self.assertIn((0x100, 0x66), profile['nor_dependencies'])
        self.assertEqual(qemu_audio_aperture(profile), 'audio-aperture=2400000:80:ma3')

    def test_narrowed_verifier_leaves_a_phone_with_working_tones_alone(self) -> None:
        with patch('msm5xxx_emulator.detection.devices.audio.tone.find_tone_generator',
                   return_value={'static_status': 'accepted'}):
            self.assertIsNone(find_linked_ma3_readback(bytes(self._narrowed_image())))

    def test_narrowed_verifier_must_be_whole_and_use_one_reader(self) -> None:
        for at, value in ((0x100, 0x91), (0x110, 0x61), (0x118, 0x1D), (0x162, 0x07), (0x164, 0xED)):
            image = self._narrowed_image()
            image[at] = value
            with self.subTest(hex(at)):
                self.assertIsNone(find_linked_ma3_readback(bytes(image)))
        image = self._narrowed_image()
        _put_bl(image, 0x12c, 0x300)
        self.assertIsNone(find_linked_ma3_readback(bytes(image)))
        self.assertIsNone(find_linked_ma3_readback(bytes(self._narrowed_image()[:0x164])))

    def test_data_stride_comes_from_matching_read_and_write_accessors(self) -> None:
        image = bytearray(_synthetic_profile_image())
        image[0x620:0x628] = _leaf('write', 4)
        image[0x640:0x648] = _leaf('read', 4)
        profile = find_linked_ma3_readback(bytes(image))
        self.assertIsNotNone(profile)
        self.assertEqual(profile['data_offset'], 4)
        self.assertEqual(profile['sites']['write_4'], [0x624])
        self.assertEqual(profile['sites']['read_4'], [0x644])
        self.assertEqual(qemu_audio_aperture(profile), 'audio-aperture=2c00000:4:ma3')
        config = SimpleNamespace(load_address=0, flash_size=len(image),
            ram_base=0x01000000, ram_size=0x800000)
        self.assertTrue(register_transport_eligible(profile, config, False, False))
        image[0x640:0x648] = _leaf('read', 2)
        self.assertIsNone(find_linked_ma3_readback(bytes(image)))

    def test_three_range_verifier_links_four_byte_accessors(self) -> None:
        image = _synthetic_profile_image()
        profile = find_linked_ma3_readback(image)
        self.assertIsNotNone(profile)
        self.assertEqual(profile["source_class"], "linked-byte-port-readback-v1")
        self.assertEqual(profile["base"], 0x02C00000)
        self.assertEqual(profile["register_readback"], [[0x90, 0xA0, 0x60], [0xA0, 0xB0, 0x3C], [0x14A, 0x152, 0x40]])
        self.assertEqual(profile["sites"], {"write_0": [0x604], "write_2": [0x624], "read_2": [0x644], "read_0": [0x664]})

    def _inline_image(self, *, select=0x7020, data=0x7125, read=0x7920, poll=0x7808, second=0x480):
        """A register reader that drives both ports itself between two status polls."""
        image = bytearray(_synthetic_profile_image())
        image[0x200:0x2e0] = b"\xc0\x46" * 0x70
        # PUSH; MOVS r4, #0xb0; LSLS r4, r4, #18; BL; STRB; BL; STRB; BL; LDRB; POP
        code = (0xb5f0, 0x24b0, 0x04a4, 0, 0, select, 0, 0, data, 0, 0, read, 0xbdf0)
        image[0x200:0x200 + 2 * len(code)] = _code(*code)
        for at, target in ((0x206, 0x400), (0x20c, second), (0x212, 0x400)):
            _put_bl(image, at, target)
        for at in (0x400, 0x480):
            image[at:at + 8] = _code(*_base_setup(), poll, 0x4770)
        return bytes(image)

    def test_reader_may_drive_the_ports_itself(self) -> None:
        profile = find_linked_ma3_readback(self._inline_image())
        self.assertIsNotNone(profile)
        self.assertEqual((profile['base'], profile['data_offset']), (0x02C00000, 4))
        self.assertEqual(profile['sites'], {'write_0': [0x20a], 'write_4': [0x210], 'read_4': [0x216], 'read_0': [0x404, 0x484]})
        self.assertEqual(qemu_audio_aperture(profile), 'audio-aperture=2c00000:4:ma3')

    def test_inline_reader_needs_one_byte_read_between_two_polls(self) -> None:
        for changes in ({'select': 0x46c0}, {'data': 0x8085}, {'read': 0x7820}, {'read': 0x7a20}, {'poll': 0x7008},
                        {'poll': 0x7848}, {'second': 0x400}):
            with self.subTest(changes):
                self.assertIsNone(find_linked_ma3_readback(self._inline_image(**changes)))
        self.assertIsNone(find_linked_ma3_readback(self._inline_image()[:0x402]))

    def test_linkage_and_accessor_mutations_fail_closed(self) -> None:
        image = bytearray(_synthetic_profile_image())
        # Repoint one register reader accessor call at a distinct helper.
        _put_bl(image, 0x200 + 0x84, 0x300)
        self.assertIsNone(find_linked_ma3_readback(bytes(image)))
        image = bytearray(_synthetic_profile_image())
        # Make the byte-data leaf a halfword read.
        struct.pack_into("<H", image, 0x640 + 4, 0x8848)
        self.assertIsNone(find_linked_ma3_readback(bytes(image)))


def _leaf_facts(image: bytes, entry: int):
    from msm5xxx_emulator.detection.devices.audio.rules.linked_readback import _leaf as leaf

    return leaf(image, entry)


class LinkedReadbackProjectionTests(unittest.TestCase):
    def test_linked_profile_is_admitted_and_projected(self) -> None:
        profile = {
            "family": "ma3", "grammar": "ma3-readback-v1", "static_status": "accepted",
            "source_class": "linked-byte-port-readback-v1", "base": 0x02C00000,
            "data_offset": 2, "verifier_entry": 0x100, "register_reader": 0x200,
            "register_readback": [[0x90, 0xA0, 0x60], [0xA0, 0xB0, 0x3C], [0x14A, 0x152, 0x40]],
            "sites": {"write_0": [0x210], "write_2": [0x220], "read_2": [0x230], "read_0": [0x240]},
            "nor_dependencies": [(0x100, 0x90), (0x200, 0xC8)],
            "ram_dependencies": [(0x01000100, 1)],
        }
        config = SimpleNamespace(
            load_address=0, flash_size=0x00400000,
            ram_base=0x01000000, ram_size=0x00800000,
        )
        self.assertTrue(register_transport_eligible(profile, config, False, False))
        projected = qemu_audio_aperture(profile)
        self.assertEqual(projected, "audio-aperture=2c00000:2:ma3")
        selection = boot_transport_selection(
            b"", profile, config, ma3_indexed_ram_profile=False,
            upper_nor_present=False, experimental_audio_refill=False,
        )
        self.assertEqual(selection["branch"], "register")
        self.assertIn("audio-aperture=2c00000:2:ma3", selection["properties"])
        self.assertNotIn("audio-sites=", selection["properties"])

    def test_linked_profile_rejects_unmapped_source_dependencies(self) -> None:
        profile = {
            "family": "ma3", "grammar": "ma3-readback-v1", "static_status": "accepted",
            "source_class": "linked-byte-port-readback-v1", "base": 0x02C00000,
            "data_offset": 2, "verifier_entry": 0x100, "register_reader": 0x200,
            "register_readback": [[0x90, 0xA0, 0x60], [0xA0, 0xB0, 0x3C], [0x14A, 0x152, 0x40]],
            "sites": {"write_0": [0x210], "write_2": [0x220], "read_2": [0x230], "read_0": [0x240]},
            "nor_dependencies": [(0x100, 0x90), (0x200, 0xC8)],
            "ram_dependencies": [(0x01000100, 1)],
        }
        bad_nor = SimpleNamespace(load_address=0, flash_size=0x100, ram_base=0x01000000, ram_size=0x00800000)
        bad_ram = SimpleNamespace(load_address=0, flash_size=0x00400000, ram_base=0x01200000, ram_size=0x00100000)
        self.assertFalse(register_transport_eligible(profile, bad_nor, False, False))
        self.assertFalse(register_transport_eligible(profile, bad_ram, False, False))
        self.assertFalse(register_transport_eligible(profile, SimpleNamespace(**{**vars(bad_nor), "flash_size": 0x00400000}), False, True))


if __name__ == "__main__":
    unittest.main()
