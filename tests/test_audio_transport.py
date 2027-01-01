"""Yamaha transport detector and write-stream checks."""
from __future__ import annotations
import msm5xxx_emulator.detection.plan as boot_plan

from corpus import snippet, firmware_path

import struct
import threading
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import numpy as np

from msm5xxx_emulator.detection.registry import device_domain
_marker_families = device_domain('audio.rules')._marker_families
_synthesized_base_accesses = device_domain('audio.rules')._synthesized_base_accesses
from msm5xxx_emulator.detection.registry import device_domain
find_audio_transport = device_domain('audio.rules').find_audio_transport
find_ma3_indexed_candidate = device_domain('audio.rules').find_ma3_indexed_candidate
find_ma3_fifo_candidate = device_domain('audio.rules').find_ma3_fifo_candidate
find_ma3_readback_candidate = device_domain('audio.rules').find_ma3_readback_candidate
find_ma5_readback_candidate = device_domain('audio.rules').find_ma5_readback_candidate
from msm5xxx_emulator.detection.arm import thumb_bl_target
from msm5xxx_emulator.detection.layout_queries import find_linker_layout
from msm5xxx_emulator.devices.audio import AudioMixin
from msm5xxx_emulator.devices.audio_lle import AudioTransport
from msm5xxx_emulator.qemu.transport import qemu_audio_aperture
from msm5xxx_emulator.detection.devices.audio.selection import boot_transport_selection, ma2_eligible


def _access(image: bytearray, offset: int, base: int,
            port: int, kind: str) -> None:
    immediate, shift = next(
        (immediate, shift)
        for immediate in range(1, 256)
        for shift in range(1, 32)
        if immediate << shift == base
    )
    setup = (0x2000 | immediate, shift << 6)
    opcode = 0x7000 if kind == "write" else 0x7800
    struct.pack_into("<3H", image, offset, *setup, opcode | port << 6 | 1)


def _thumb_bl(source: int, target: int) -> bytes:
    displacement = (target - source - 4) & 0x7FFFFF
    return struct.pack(
        "<2H",
        0xF000 | displacement >> 12 & 0x7FF,
        0xF800 | displacement >> 1 & 0x7FF,
    )


def _ma5_readback_image(relocation: int = 0) -> bytes:
    # Original instruction fixture, relocated as a linked producer graph.
    spans = (
        (0x25ad08, 0x100, snippet("test_audio_transport", "ma5_readback_span_01").hex()),
        (0x259f8c, 0x200, snippet("test_audio_transport", "ma5_readback_span_02").hex()),
        (0x25b344, 0x400, snippet("test_audio_transport", "ma5_readback_span_03").hex()),
        (0x25b798, 0x500, snippet("test_audio_transport", "ma5_readback_span_04").hex()),
        (0x25b83c, 0x600, snippet("test_audio_transport", "ma5_readback_span_05").hex()),
        (0x25b6f0, 0x700, '80b5071cf8f5f2fd04490020486015204005077080bc08bc18470000941c4e01'),
        (0x25b710, 0x720, '00b5f8f5e3fd04490120486015204005007808bc18470000941c4e01'),
        (0x25b72c, 0x73c, '80b5071cf8f5d4fd04490020486015204005877080bc08bc18470000941c4e01'),
        (0x25b74c, 0x75c, 'b0b5041c0f1c0ed0f8f5c2fd0020074915256d05486004e020780134a870f8f5b7fd013ff8d2b0bc08bc1847941c4e01'),
        (0x25b77c, 0x78c, '00b5f8f5adfd04490120486015204005807808bc18470000941c4e01'),
    )
    addresses = {original: target + relocation for original, target, _ in spans}
    addresses.update({0x542DC: 0x1800 + relocation,
                      0x25ACBC: 0x1802 + relocation,
                      0x25B6EC: 0x1804 + relocation,
                      0xB6120: 0x1806 + relocation})
    image = bytearray(b"\xff" * (0x2000 + relocation))
    for original, target, encoded in spans:
        target += relocation
        code = bytearray.fromhex(encoded)
        for offset in range(0, len(code) - 3, 2):
            destination = thumb_bl_target(code, offset)
            if destination is not None:
                code[offset:offset + 4] = _thumb_bl(
                    target + offset, addresses[original + destination])
        image[target:target + len(code)] = code
    return bytes(image)


def _ma5_literal_readback_image(relocation: int = 0) -> bytes:
    spans = (
        (0x138a10, 0x100, snippet("test_audio_transport", "ma5_literal_readback_span_01").hex()),
        (0x137c88, 0x200, snippet("test_audio_transport", "ma5_literal_readback_span_02").hex()),
        (0x139050, 0x400, snippet("test_audio_transport", "ma5_literal_readback_span_03").hex()),
        (0x139174, 0x500, snippet("test_audio_transport", "ma5_literal_readback_span_04").hex()),
        (0x1391e8, 0x600, snippet("test_audio_transport", "ma5_literal_readback_span_05").hex()),
        (0x1390b2, 0x702, snippet("test_audio_transport", "ma5_literal_readback_span_06").hex()),
        (0x1390dc, 0x72c, snippet("test_audio_transport", "ma5_literal_readback_span_07").hex()),
        (0x139104, 0x754, snippet("test_audio_transport", "ma5_literal_readback_span_08").hex()),
        (0x139130, 0x780, snippet("test_audio_transport", "ma5_literal_readback_span_09").hex()),
        (0x13915c, 0x7ac, snippet("test_audio_transport", "ma5_literal_readback_span_10").hex()),
    )
    addresses = {original: target + relocation for original, target, _ in spans}
    addresses.update({0x139090: 0x1800 + relocation, 0x1389C4: 0x1802 + relocation})
    image = bytearray(b"\xff" * (0x2000 + relocation))
    for original, target, encoded in spans:
        target += relocation
        code = bytearray.fromhex(encoded)
        for offset in range(0, len(code) - 3, 2):
            destination = thumb_bl_target(code, offset)
            if destination is not None:
                code[offset:offset + 4] = _thumb_bl(
                    target + offset, addresses[original + destination])
        image[target:target + len(code)] = code
    image[0x1800 + relocation:0x1802 + relocation] = b"\x70\x47"
    return bytes(image)


def _sequence_image(shift: int = 0) -> tuple[bytearray, dict[str, int]]:
    spans = {
        'timer': (0xb00, (156,),
            snippet("test_audio_transport", "sequence_timer").hex()),
        'timer-stop': (0xbb0, (70,),
            snippet("test_audio_transport", "sequence_timer_stop").hex()),
        'sequence': (0x100, (76,),
            snippet("test_audio_transport", "sequence_sequence").hex()),
        'sender': (0x200, (8, 16, 36, 54, 72, 88, 104),
            snippet("test_audio_transport", "sequence_sender").hex()),
        'init': (0x400, (2, 8, 14, 20, 26, 32),
            snippet("test_audio_transport", "sequence_init").hex()),
        'alternate-init': (0x45e, (2, 8, 14, 20, 26, 32),
            snippet("test_audio_transport", "sequence_alternate_init").hex()),
        'reset': (0x43c, (2, 8, 12, 18),
            '042001f0f4fd802001f003fe83f67efb002001f0fefd'),
        'empty': (0x8ee, (4, 14, 26, 38, 50, 62, 78, 94, 120, 130, 142, 154, 166, 178, 188, 198),
            snippet("test_audio_transport", "sequence_empty").hex()),
        'ready': (0xa00, (14, 24, 36, 48, 60, 72, 84, 94),
            snippet("test_audio_transport", "sequence_ready").hex()),
        'wrapper': (0x600, (8, 24, 44, 60),
            snippet("test_audio_transport", "sequence_wrapper").hex()),
    }
    image = bytearray(b"\xff" * (0xe00 + shift))
    targets = {
        "timer": [0x200], "timer-stop": [0x200],
        "sequence": [0x200],
        "sender": [0x600, 0xa00, 0x624, 0xa00, 0x600, 0x624, 0x600],
        "init": [0x600, 0x624] * 3,
        "alternate-init": [0x600, 0x624] * 3,
        "reset": [0x600, 0x624, 0x800, 0x624],
        "empty": [0x610] * 16, "ready": [0x610] * 8,
        "wrapper": [0x800] * 4,
    }
    for role, (offset, calls, hex_code) in spans.items():
        code = bytes.fromhex(hex_code)
        start = offset + shift
        image[start:start + len(code)] = code
        for call, target in zip(calls, targets[role]):
            image[start + call:start + call + 4] = _thumb_bl(start + call, target + shift)
    image[0x49a + shift:0x4b0 + shift] = image[0x43c + shift:0x452 + shift]
    for call, target in zip((2, 8, 12, 18), targets["reset"]):
        start = 0x49a + shift + call
        image[start:start + 4] = _thumb_bl(start, target + shift)
    image[0x800 + shift:0x802 + shift] = b"\x70\x47"
    struct.pack_into("<I", image, 0x200 + shift + 112, 0x1000100)
    struct.pack_into("<I", image, 0x100 + shift + 88, 0x1000200)
    struct.pack_into("<I", image, 0xbac + shift, 0x1000200)
    struct.pack_into("<I", image, 0xbfc + shift, 0x1000200)
    struct.pack_into("<I", image, 0xa00 + shift + 140, 0x1000300)
    return image, {role: offset + shift for role, (offset, _, _) in spans.items()}


def _sequence_clear_image(shift: int = 0) -> tuple[bytearray, dict[str, int]]:
    image, roles = _sequence_image(shift)
    clear = 0xd00 + shift
    code = snippet("test_audio_transport", "sequence_clear")
    image[clear:clear + 108] = code
    for offset, target in zip((4, 10, 14, 20, 28, 78),
                              (roles["wrapper"], roles["wrapper"] + 0x24,
                               0x800 + shift, roles["wrapper"] + 0x24,
                               roles["sender"], roles["wrapper"])):
        image[clear + offset:clear + offset + 4] = _thumb_bl(clear + offset, target)
    payload = 0x1000116
    struct.pack_into("<I", image, clear + 108, payload)
    source = len(image)
    image.extend(b"\xff" * 0x200)
    table = 0x300 + shift
    struct.pack_into("<5I", image, table, source, 0x1000000, 0x200,
                     0x1000200, 0x1000)
    image[source + 0x116:source + 0x119] = b"\x60\x82\x84"
    return image, {**roles, "clear": clear, "copy": table, "payload_rom": source + 0x116}


class AudioTransportTests(unittest.TestCase):
    def test_banked_ma2_admission_uses_transport_not_boot_wait(self):
        config = SimpleNamespace(load_address=0, flash_size=0x100000,
            ram_base=0x01000000, ram_size=0x800000, ma2_silent_boot_address=None)
        for base in (0x02080000, 0x02a00000):
            with self.subTest(base=base):
                image = bytearray(0x800)
                image[0x700:0x709] = b'ma2main.c'
                for at, port, kind in ((0x100, 0, 'write'), (0x110, 2, 'write'),
                        (0x120, 0, 'write'), (0x130, 2, 'write'),
                        (0x140, 0, 'write'), (0x150, 2, 'read')):
                    _access(image, at, base, port, kind)
                audio = find_audio_transport(bytes(image))
                self.assertEqual(audio['source_class'], 'banked-register-port-v1')
                selection = boot_transport_selection(bytes(image), audio, config,
                    ma3_indexed_ram_profile=False, upper_nor_present=False,
                    experimental_audio_refill=False)
                self.assertTrue(selection['stream'])
                self.assertIn(f'audio-aperture={base:x}:2:ma2', selection['properties'])
                self.assertFalse(ma2_eligible(audio, config, upper_nor_present=True))
                for field, value in (('static_status', 'rejected'), ('data_offset', 4),
                        ('base', config.ram_base), ('base', 0)):
                    self.assertFalse(ma2_eligible(dict(audio, **{field: value}), config))
                self.assertIsNone(qemu_audio_aperture(dict(audio, base=0x02200000)))
                incomplete = dict(audio['sites'], write_0=audio['sites']['write_0'][:1])
                self.assertIsNone(qemu_audio_aperture(dict(audio, sites=incomplete)))

    def test_ma2_callback_irq_profile(self):
        image = firmware_path("x4000.bin").read_bytes()
        audio = find_audio_transport(image)
        route = audio["irq_controller_candidate"]
        self.assertEqual(route["profile"], "byte-count-halfword-mask-v1")
        self.assertEqual(route["callback_linkage"]["state_address"], 0x01269660)
        self.assertIn(0x159f2c, audio["sites"]["write_0"])
        altered = bytearray(image)
        altered[0x159f18] ^= 1
        self.assertNotEqual(find_audio_transport(bytes(altered)).get(
            "irq_controller_candidate", {}).get("profile"),
            "byte-count-halfword-mask-v1")

    def test_packet_index_restore_tracks_the_loaded_data_pointer(self):
        from msm5xxx_emulator.detection.devices.audio.rules.ma3_fifo import _packet_sites
        for start in (0x20, 0x100):
            image = bytearray(start + 20)
            base = 0x02800000
            # Load the data pointer, store a byte, subtract the stride to
            # restore the index, then overwrite the pointer before a decoy.
            struct.pack_into('<6H', image, start, 0x4a03, 0x7011, 0x3a80, 0x7010, 0x2200, 0x7010)
            struct.pack_into('<I', image, start + 16, base + 128)
            sites = _packet_sites(bytes(image), start, start + 12, base, base + 128)
            self.assertEqual(sites['write_128'], [start + 2])
            self.assertEqual(sites['write_0'], [start + 6])

    def test_callback_ma3_readback_fifo_owner_graph_is_closed(self):
        image = firmware_path("LG-KP6200.bin").read_bytes()
        candidate = find_ma3_fifo_candidate(image)
        self.assertEqual(candidate["static_status"], "accepted")
        self.assertEqual(candidate["grammar"], "ma3-callback-readback-fifo-v1")
        self.assertEqual(candidate["base"], 0x02C00000)
        self.assertEqual(candidate["data_offset"], 4)
        self.assertEqual(candidate["verifier_entry"], 0xE316E)
        self.assertEqual(candidate["register_reader"], 0xE230C)
        self.assertEqual(candidate["fifo_writers"], [0xE22A4])
        self.assertEqual({name: len(sites)
                          for name, sites in candidate["sites"].items()},
                         {"write_0": 63, "write_4": 67,
                          "read_0": 6, "read_4": 1})
        transport = find_audio_transport(image)
        self.assertEqual(transport, candidate)
        serialized = qemu_audio_aperture(transport, image)
        self.assertEqual(serialized, "audio-aperture=2c00000:4:ma3")
        altered = dict(transport)
        altered["sites"] = dict(transport["sites"])
        altered["sites"]["write_4"] = list(altered["sites"]["write_4"])
        altered["sites"]["write_4"][0] ^= 2
        self.assertIsNone(qemu_audio_aperture(altered, image))

    def test_callback_ma3_profile_fails_closed_on_link_and_owner_changes(self):
        image = bytearray(firmware_path("LG-KP6200.bin").read_bytes())
        self.assertEqual(find_ma3_fifo_candidate(image)["static_status"],
                         "accepted")

        changed = bytearray(image)
        changed[0xE3178] ^= 1
        self.assertNotEqual(find_ma3_fifo_candidate(changed)["static_status"],
                            "accepted")

        changed = bytearray(image)
        changed[0xE22C6] = 0x00
        self.assertNotEqual(find_ma3_fifo_candidate(changed)["static_status"],
                            "accepted")

        changed = bytearray(image)
        changed[0x8F4C:0x8F50] = b"\x00\x00\x00\x00"
        self.assertNotEqual(find_ma3_fifo_candidate(changed)["static_status"],
                            "accepted")

    def test_packetized_ma3_owner_graph_and_transport(self):
        image = firmware_path("LG-SV130.bin").read_bytes()
        candidate = find_ma3_fifo_candidate(image)
        self.assertEqual(candidate["static_status"], "accepted")
        self.assertEqual(candidate["grammar"], "ma3-readback-fifo-v1")
        self.assertEqual(candidate["base"], 0x02800000)
        self.assertEqual(candidate["data_offset"], 0x80)
        self.assertEqual(candidate["verifier_entry"], 0x1767BE)
        self.assertEqual(candidate["register_reader"], 0x175924)
        self.assertEqual(candidate["sites"]["read_128"], [0x175810, 0x1759D4])
        self.assertNotIn(0xAAA4, candidate["sites"]["write_0"])
        self.assertIn(0x1758a0, candidate["sites"]["write_0"])
        self.assertIn(0x1765bc, candidate["sites"]["write_0"])

        transport = find_audio_transport(image)
        self.assertEqual(transport, candidate)
        serialized = qemu_audio_aperture(transport, image)
        self.assertEqual(serialized, "audio-aperture=2800000:80:ma3")

    def test_packetized_ma3_profile_fails_closed_on_linkage_changes(self):
        image = bytearray(firmware_path("LG-SV130.bin").read_bytes())
        self.assertEqual(find_ma3_fifo_candidate(image)["static_status"],
                         "accepted")

        bad = bytearray(image)
        bad[0x1767D0] ^= 1
        self.assertNotEqual(find_ma3_fifo_candidate(bad)["static_status"],
                            "accepted")

        bad = bytearray(image)
        bad[0x175982] ^= 1
        self.assertNotEqual(find_ma3_fifo_candidate(bad)["static_status"],
                            "accepted")

        bad = bytearray(image)
        bad[0x176845] ^= 0x08
        self.assertNotEqual(find_ma3_fifo_candidate(bad)["static_status"],
                            "accepted")
        self.assertNotEqual(find_audio_transport(bad)["static_status"],
                            "accepted")

    def test_optional_clear_contract_relocated_and_byte_dependencies(self):
        for shift in (0, 0x2000):
            image, roles = _sequence_clear_image(shift)
            found = find_audio_transport(bytes(image))
            self.assertEqual(found["static_status"], "accepted")
            self.assertEqual(found["control_clear_status"], "accepted")
            self.assertIsNone(found["control_clear_reject_reason"])
            self.assertEqual(found["control_clear_producer"], roles["clear"])
            self.assertEqual(found["control_clear_payload"], 0x1000116)
            self.assertEqual(found["ram_dependencies"][-3:],
                             [[0x1000116 + i, 1] for i in range(3)])
            self.assertIn([roles["payload_rom"], 3], found["nor_dependencies"])
            self.assertIn([roles["copy"], 20], found["nor_dependencies"])

    def test_optional_clear_failures_preserve_existing_sequence(self):
        image, roles = _sequence_clear_image()
        mutations = {}
        for offset in (4, 10, 14, 20, 28, 78):
            bad = bytearray(image)
            site = roles["clear"] + offset
            bad[site:site + 4] = _thumb_bl(site, roles["timer"])
            mutations[f"other-in-image-target-{offset}"] = bad
            bad = bytearray(image)
            bad[site:site + 4] = b"\xc0\x46" * 2
            mutations[f"erased-bl-{offset}"] = bad
        for offset in (8, 18, 24):
            bad = bytearray(image)
            bad[roles["clear"] + offset] ^= 1
            mutations[f"opcode-{offset}"] = bad
        bad = bytearray(image)
        struct.pack_into("<I", bad, roles["clear"] + 108, 0x1000117)
        mutations["wrong-shared-state"] = bad
        bad = bytearray(image)
        bad[roles["payload_rom"] + 2] ^= 1
        mutations["wrong-payload"] = bad
        for field, value in ((0, len(image)), (8, 0x118), (12, 0x1000300)):
            bad = bytearray(image)
            struct.pack_into("<I", bad, roles["copy"] + field, value)
            mutations[f"invalid-copy-{field}"] = bad
        bad = bytearray(image)
        # Two valid covering copies are ambiguous, even if one payload matches.
        struct.pack_into("<5I", bad, 0x2a0, roles["payload_rom"] - 0x11a,
                         0x1000000, 0x200, 0x1000200, 0x1000)
        mutations["ambiguous-covering-copy"] = bad
        bad = bytearray(image)
        duplicate = 0xc20
        bad[duplicate:duplicate + 112] = image[roles["clear"]:roles["clear"] + 112]
        for offset, target in zip((4, 10, 14, 20, 28, 78),
                                  (0x600, 0x624, 0x800, 0x624, 0x200, 0x600)):
            bad[duplicate + offset:duplicate + offset + 4] = _thumb_bl(duplicate + offset, target)
        mutations["duplicate-clear"] = bad
        mutations["truncated-clear-literal"] = image[:roles["clear"] + 110]
        absent, _ = _sequence_image()
        mutations["absent-clear"] = absent
        for label, bad in mutations.items():
            with self.subTest(label=label):
                found = find_audio_transport(bytes(bad))
                self.assertEqual(found["static_status"], "accepted")
                self.assertEqual(found["grammar"], "repeated-bit-sequence-v1")
                self.assertEqual(found["control_clear_status"], "unavailable")
                self.assertTrue(found["control_clear_reject_reason"])
                self.assertNotIn("control_clear_producer", found)
                self.assertNotIn("control_clear_payload", found)
                self.assertEqual(found["ram_dependencies"],
                                 [[0x1000100, 8], [0x1000200, 40], [0x1000300, 1]])

    def test_optional_clear_copy_selection_preserves_default(self):
        image, roles = _sequence_clear_image()
        struct.pack_into("<5I", image, 0x2a0, 0x100, 0x13feffc, 0x34,
                         0x13ff030, 0x978)
        default = find_linker_layout(bytes(image))
        self.assertEqual(default.table_offset, 0x2a0)
        self.assertEqual(default.data_target, 0x13feffc)
        selected = find_linker_layout(bytes(image), required_span=(0x1000116, 3))
        self.assertEqual(selected.table_offset, roles["copy"])
        self.assertEqual(find_audio_transport(bytes(image))["control_clear_status"], "accepted")
        for span in ([], (), (1,), (1, 2, 3), (True, 3), (-1, 3),
                     (0x1000116, 0), (0xffffffff, 3), (0x1000200, 1)):
            with self.subTest(span=span):
                self.assertIsNone(find_linker_layout(bytes(image), required_span=span))
        duplicate = bytearray(image)
        duplicate[0x2c0:0x2d4] = image[roles["copy"]:roles["copy"] + 20]
        self.assertIsNone(find_linker_layout(bytes(duplicate), required_span=(0x1000116, 3)))
        self.assertEqual(find_audio_transport(bytes(duplicate))["static_status"], "accepted")
        self.assertEqual(find_audio_transport(bytes(duplicate))["control_clear_status"], "unavailable")

    def test_sequence_class_requires_same_image_producer_reset_and_consumers(self):
        for shift in (0, 0x2000):
            image, roles = _sequence_image(shift)
            detected = find_audio_transport(bytes(image))
            self.assertEqual(detected["grammar"], "repeated-bit-sequence-v1")
            self.assertEqual(detected["static_status"], "accepted")
            self.assertEqual(detected["begin"], roles["wrapper"] + 6)
            self.assertEqual(detected["sequence_producer"], roles["sequence"])
            self.assertEqual(detected["timer_producer"], roles["timer"])
            self.assertEqual(detected["timer_stop_producer"], roles["timer-stop"])
            self.assertIn([roles["ready"] + 140, 4], detected["nor_dependencies"])
            self.assertEqual(detected["ram_dependencies"],
                             [[0x1000100, 8], [0x1000200, 40], [0x1000300, 1]])
            for role, literal in (("timer", 172), ("timer-stop", 76)):
                bad = bytearray(image)
                struct.pack_into("<I", bad, roles[role] + literal, 0x1000300)
                self.assertNotEqual(find_audio_transport(bytes(bad))["static_status"], "accepted")
            self.assertTrue(detected["requires_runtime_reset"])
            self.assertEqual(detected["renderer_status"], "unavailable")
            for role in roles:
                with self.subTest(shift=shift, damaged=role):
                    bad = bytearray(image)
                    bad[roles[role]] ^= 1
                    self.assertNotEqual(find_audio_transport(bytes(bad))["static_status"], "accepted")
            for site in (roles["timer"] + 156, roles["timer-stop"] + 70,
                         roles["sequence"] + 76, roles["sender"] + 16,
                         roles["ready"] + 14, roles["empty"] + 4,
                         roles["init"] + 2, 0x49a + shift + 12):
                bad = bytearray(image)
                bad[site:site + 4] = _thumb_bl(site, 0xb00 + shift)
                self.assertNotEqual(find_audio_transport(bytes(bad))["static_status"], "accepted")
            bad = bytearray(image)
            bad[0x800 + shift] ^= 1
            self.assertNotEqual(find_audio_transport(bytes(bad))["static_status"], "accepted")
            bad = bytearray(image)
            duplicate = 0xd00 + shift
            bad[duplicate:duplicate + 86] = image[roles["sequence"]:roles["sequence"] + 86]
            bad[duplicate + 76:duplicate + 80] = _thumb_bl(duplicate + 76, roles["sender"])
            self.assertNotEqual(find_audio_transport(bytes(bad))["static_status"], "accepted")
            self.assertNotEqual(find_audio_transport(bytes(image[:roles["ready"] + 136]))["static_status"], "accepted")

    def test_sequence_literal_owners_require_word_alignment(self):
        image, _ = _sequence_image(2)
        self.assertNotEqual(find_audio_transport(bytes(image))["static_status"], "accepted")

    def test_sequence_metadata_integrates_with_firmware_detector(self):
        import tempfile
        from pathlib import Path
        from msm5xxx_emulator.detection.registry import device_domain
        detect = boot_plan.detect
        image, _ = _sequence_image()
        with tempfile.TemporaryDirectory() as directory:
            firmware = Path(directory) / "protocol.bin"
            firmware.write_bytes(image)
            config = detect(firmware)
        self.assertEqual(config.audio_transport["static_status"], "accepted")
        self.assertEqual(config.audio_transport["grammar"], "repeated-bit-sequence-v1")
        self.assertEqual(config.audio_transport["block_write_offsets"], [])


    def test_marker_scan_keeps_chunk_boundary_matches(self) -> None:
        image = bytearray(b"\xff" * 128)
        image[62:71] = b"Ma2main.c"
        with patch("msm5xxx_emulator.detection.devices.audio.rules._MARKER_CHUNK", 64):
            self.assertEqual(_marker_families(bytes(image)), ["ma2"])

    def test_unaccepted_transport_skips_hot_path_pc_read(self) -> None:
        class Registers:
            def reg_read(self, register: int) -> int:
                raise AssertionError("unaccepted transport must not read PC")

        owner = AudioMixin()
        owner.audio_transport = AudioTransport(None)
        self.assertFalse(
            owner._audio_transport_owns_write(
                Registers(), 0x02000000, 1
            )
        )

    def test_static_classes_require_complete_unique_grammar(self) -> None:
        ma2 = bytearray(b"\xff" * 0x800)
        ma2[0x700:0x709] = b"Ma2main.c"
        for offset, port, kind in (
            (0x20, 0, "write"), (0x40, 2, "write"),
            (0x60, 1, "write"), (0x80, 0, "write"),
            (0xA0, 2, "write"), (0xC0, 1, "write"),
            (0xE0, 0, "write"), (0x100, 2, "read"),
        ):
            _access(ma2, offset, 0x02080000, port, kind)
        detected = find_audio_transport(bytes(ma2))
        self.assertEqual(
            (detected["family"], detected["grammar"], detected["base"],
             detected["data_offset"]),
            ("ma2", "ma2-command-v1", 0x02080000, 2),
        )
        _access(ma2, 0x120, 0x02880000, 0, "write")
        self.assertEqual(
            find_audio_transport(bytes(ma2))["static_status"], "accepted"
        )

        no_port1 = bytearray(b"\xff" * 0x800)
        no_port1[0x700:0x709] = b"Ma2main.c"
        for offset, port, kind in (
            (0x20, 0, "write"), (0x40, 2, "write"), (0x80, 0, "write"),
            (0xA0, 2, "write"), (0xE0, 0, "write"), (0x100, 2, "read"),
        ):
            _access(no_port1, offset, 0x02080000, port, kind)
        detected = find_audio_transport(bytes(no_port1))
        self.assertEqual(
            (detected["grammar"], detected["static_status"], sorted(detected["sites"])),
            ("ma2-command-v1", "accepted", ["read_2", "write_0", "write_2"]),
        )

        ma5 = bytearray(b"\xff" * 0x800)
        ma5[0x700:0x707] = b"MA5_SMW"
        for offset, port, kind in (
            (0x20, 0, "write"), (0x40, 0, "read"),
            (0x60, 4, "write"), (0x80, 4, "write"),
            (0xA0, 4, "read"),
        ):
            _access(ma5, offset, 0x02C00000, port, kind)
        _access(ma5, 0x500, 0x02C00000, 0, "write")
        _access(ma5, 0x520, 0x02C00000, 4, "write")
        detected = find_audio_transport(bytes(ma5))
        self.assertEqual(
            (detected["family"], detected["grammar"], detected["base"],
             detected["data_offset"]),
            ("ma5", "indexed-rw-v1", 0x02C00000, 4),
        )
        self.assertEqual(detected["aperture_write_sites"], {
                "write_0": [0x24, 0x504],
                "write_4": [0x64, 0x84, 0x524],
        })
        ma5[0x710:0x719] = b"Ma2main.c"
        self.assertEqual(
            find_audio_transport(bytes(ma5))["reject_reason"],
            "marker-ambiguous",
        )

    def test_wide_index_data_location_requires_linked_owners(self) -> None:
        from capstone import arm as a
        from msm5xxx_emulator.detection.facts import CodeAddress, SymbolicValue
        from msm5xxx_emulator.detection.devices.audio.transport_projection import qemu_audio_aperture

        base = 0x02400000
        sites = (0x104, 0x124, 0x144, 0x164, 0x184, 0x1A4)
        image = bytearray(b"\xff" * 0x500)
        for site, port, kind in zip(
                sites, (0, 4, 0, 4, 0, 4),
                ("write", "write", "write", "write", "write", "read")):
            _access(image, site - 4, base, port, kind)

        def owner(entry, instructions, accesses=(), symbolic=(), calls=(), back_edges=()):
            return SimpleNamespace(
                entry=CodeAddress(entry),
                instructions=tuple(CodeAddress(at.address if isinstance(at, CodeAddress)
                                                else at) for at in instructions),
                accesses=tuple(accesses), symbolic_accesses=tuple(symbolic),
                calls=tuple(calls), back_edges=tuple(back_edges), literals=(),
                complete=True, unresolved=(), truncated=False,
            )

        def access(at, address, operation):
            return SimpleNamespace(instruction=CodeAddress(at), address=address,
                                   operation=operation, width=1)

        def symbolic(at, value):
            return SimpleNamespace(instruction=CodeAddress(at), value=value)

        entries = (0xF8, 0x138, 0x178, 0x1B0, 0x1D0, 0x1F0)
        for entry in entries:
            struct.pack_into("<H", image, entry, 0xB500)
        shadow = 0x01001000
        arg0, arg1 = SymbolicValue.arg(0), SymbolicValue.arg(1)
        writer = owner(entries[0], (entries[0], sites[0], sites[1]),
            (access(sites[0], base, "write"), access(sites[1], base + 4, "write"),
             access(0x128, shadow, "write")),
            (symbolic(sites[0], arg0), symbolic(sites[1], arg1)))
        block = owner(entries[1], (entries[1], sites[2], sites[3]),
            (access(sites[2], base, "write"), access(sites[3], base + 4, "write"),
             access(0x168, shadow, "write")),
            (symbolic(sites[2], arg0),), back_edges=((0x16A, sites[3]),))
        reader = owner(entries[2], (entries[2], sites[4], sites[5]),
            (access(sites[4], base, "write"), access(sites[5], base + 4, "read"),
             access(0x1A8, shadow, "write")), (symbolic(sites[4], arg0),))
        page_call = CodeAddress(0x1B2)
        page = owner(entries[3], (entries[3], page_call),
            (access(0x1B4, shadow - 1, "write"),),
            calls=((page_call, writer.entry),))
        status8_calls = (CodeAddress(0x1D2), CodeAddress(0x1D4), CodeAddress(0x1D6))
        status8 = owner(entries[4], (entries[4], *status8_calls), calls=tuple(zip(
            status8_calls, (page.entry, reader.entry, reader.entry))))
        status11_calls = (CodeAddress(0x1F2), CodeAddress(0x1F4), CodeAddress(0x1F6))
        status11 = owner(entries[5], (entries[5], *status11_calls), calls=tuple(zip(
            status11_calls, (page.entry, reader.entry, reader.entry))))
        owners = {item.entry.address: item for item in
                  (writer, block, reader, page, status8, status11)}
        const = SymbolicValue.const
        bit = SymbolicValue("op", "lsr", (
            SymbolicValue("op", "lsl", (arg0, const(31))), const(31)))
        values = {
            (entries[3], page_call.address, a.ARM_REG_R0): const(15),
            (entries[3], page_call.address, a.ARM_REG_R1): bit,
        }
        for calls, entry, first in ((status8_calls, entries[4], 8),
                                    (status11_calls, entries[5], 11)):
            for call, value in zip(calls, (0, first, first + 1)):
                values[(entry, call.address, a.ARM_REG_R0)] = const(value)
        reader_data = SymbolicValue("load", site=CodeAddress(sites[5]), width=1)

        class Facts:
            valid_reader = True

            def function(self, entry, **kwargs):
                return owners.get(entry.address)

            def register_value(self, function, use, register):
                if function is reader and not self.valid_reader:
                    return None
                return values.get((function.entry.address, use.address, register),
                                  reader_data if function is reader and register == a.ARM_REG_R0
                                  and use == reader.instructions[-1] else None)

            def decode(self, site):
                return SimpleNamespace(size=2)

        facts = Facts()
        with patch("msm5xxx_emulator.detection.facts.facts_for", return_value=facts):
            detected = find_audio_transport(bytes(image))
            self.assertEqual(
                (detected["static_status"], detected["source_class"],
                 detected["base"], detected["data_offset"]),
                ("accepted", "linked-bank-port-v1", base, 4),
            )
            marked = bytearray(image)
            marked[0x400:0x409] = b"ma2main.c"
            detected = find_audio_transport(bytes(marked))
            self.assertEqual(
                (detected["static_status"], detected["source_class"],
                 detected["base"], detected["data_offset"]),
                ("accepted", "linked-bank-port-v1", base, 4),
            )
            marked[0x410:0x419] = b"ma3main.c"
            self.assertEqual(find_audio_transport(bytes(marked))["reject_reason"],
                             "marker-ambiguous")
            config = SimpleNamespace(
                load_address=0, flash_size=0x00800000,
                ram_base=0x01000000, ram_size=0x01000000,
                tone_generator=None,
            )
            self.assertEqual(qemu_audio_aperture(detected),
                             "audio-aperture=2400000:4:ma2")
            self.assertTrue(ma2_eligible(detected, config))
            self.assertFalse(ma2_eligible(detected, config, upper_nor_present=True))
            facts.valid_reader = False
            self.assertNotEqual(find_audio_transport(bytes(image))["static_status"],
                                "accepted")

    def test_experimental_ma5_readback_requires_closed_relocated_graph(self) -> None:
        for relocation in (0, 0x100, 0x1000):
            with self.subTest(relocation=relocation):
                image = _ma5_readback_image(relocation)
                profile = find_ma5_readback_candidate(image)
                self.assertEqual(profile["static_status"], "candidate")
                self.assertEqual((profile["base"], profile["data_offset"]),
                                 (0x02A00000, 2))
                for target in (0x1800, 0x1802, 0x1804, 0x1806):
                    self.assertIn([target + relocation, 2], profile["nor_dependencies"])
                self.assertEqual(profile["ram_dependencies"],
                                 [[0x1010C88, 4], [0x14E1C94, 8]])
                self.assertEqual(profile["sites"], {
                    "write_0": [0x712 + relocation],
                    "read_0": [0x730 + relocation],
                    "write_2": [0x74E + relocation, 0x778 + relocation],
                    "read_2": [0x79C + relocation],
                })
                detected = find_audio_transport(image)
                self.assertEqual(detected["static_status"], "candidate")
                self.assertEqual(detected["protocol_status"], "temporary-evidence-gated")
                self.assertEqual(detected["base"], 0x02A00000)
        image = _ma5_readback_image()
        for offset in (0x116, 0x22A, 0x412, 0x730, 0x778, 0x71C):
            with self.subTest(mutation=hex(offset)):
                changed = bytearray(image)
                changed[offset] ^= 1
                self.assertEqual(find_ma5_readback_candidate(bytes(changed))["static_status"],
                                 "rejected")
        changed = bytearray(image)
        changed[0x10A:0x10E] = _thumb_bl(0x10A, 0x204)
        self.assertEqual(find_ma5_readback_candidate(bytes(changed))["static_status"], "rejected")
        rebased = bytearray(image)
        for offset in (0x70E, 0x72C, 0x74A, 0x76C, 0x798):
            rebased[offset] = 0x14
        self.assertEqual(find_ma5_readback_candidate(bytes(rebased))["base"], 0x02800000)
        duplicate = bytearray(image + _ma5_readback_image())
        second = _ma5_readback_image(len(image))
        duplicate[len(image):] = second[len(image):]
        self.assertEqual(find_ma5_readback_candidate(bytes(duplicate))["reject_reason"],
                         "structural-ambiguous")

    def test_ma5_literal_data_class_keeps_exact_roles_and_bounds(self) -> None:
        for relocation in (0, 0x100, 0x1000):
            with self.subTest(relocation=relocation):
                image = _ma5_literal_readback_image(relocation)
                profile = find_ma5_readback_candidate(image)
                self.assertEqual(profile["static_status"], "candidate")
                self.assertEqual((profile["base"], profile["data_offset"]),
                                 (0x02400000, 128))
                self.assertEqual(profile["sites"], {
                    "write_0": [0x71C + relocation],
                    "read_0": [0x748 + relocation],
                    "write_128": [0x76C + relocation, 0x7B8 + relocation],
                    "read_128": [0x79A + relocation],
                })
                self.assertEqual(profile["ram_dependencies"],
                                 [[0x18212D0, 4], [0x1B66DB8, 4], [0x1827D32, 1]])
                self.assertNotIn("poll_state", profile["structural_evidence"])
                self.assertIn([0x1800 + relocation, 2], profile["nor_dependencies"])
                detected = find_audio_transport(image)
                self.assertEqual(detected["static_status"], "candidate")
                self.assertEqual(detected["protocol_status"], "temporary-evidence-gated")
        image = _ma5_literal_readback_image()
        for offset in (0x116, 0x506, 0x60A, 0x71C, 0x748, 0x76C,
                       0x7B8, 0x703, 0x724, 0x77C, 0x1800):
            with self.subTest(mutation=hex(offset)):
                changed = bytearray(image)
                changed[offset] ^= 1
                self.assertEqual(find_ma5_readback_candidate(bytes(changed))["static_status"],
                                 "rejected")
        for end in (0x1800, 0x7C2, 0x410):
            self.assertEqual(find_ma5_readback_candidate(image[:end])["static_status"], "rejected")
        changed = bytearray(image)
        for offset in (0x77C, 0x7A8, 0x7C0):
            struct.pack_into("<I", changed, offset, 0x02400004)
        self.assertEqual(find_ma5_readback_candidate(bytes(changed))["static_status"], "rejected")
        # Consistent physical rebase preserves the protocol and data delta.
        changed = bytearray(image)
        changed[0x718] = changed[0x744] = 10
        for offset in (0x77C, 0x7A8, 0x7C0):
            struct.pack_into("<I", changed, offset, 0x02800080)
        self.assertEqual(find_ma5_readback_candidate(bytes(changed))["base"], 0x02800000)
        combined = bytearray(image + _ma5_readback_image())
        second = _ma5_readback_image(len(image))
        combined[len(image):] = second[len(image):]
        self.assertEqual(find_ma5_readback_candidate(bytes(combined))["reject_reason"],
                         "structural-ambiguous")

    def test_synthesized_base_stops_at_register_overwrite(self) -> None:
        image = bytearray(b"\xff" * 0x80)
        _access(image, 0x20, 0x02400000, 0, "write")
        for instruction, expected in (
            (0x4800, [0x24]),  # LDR r0, [PC] replaces the MMIO base.
            (0x4A00, [0x24, 0x28]),  # LDR r2, [PC] preserves r0.
            (0x7800, [0x24, 0x26]),  # LDRB r0, [r0] uses then replaces it.
        ):
            with self.subTest(instruction=hex(instruction)):
                struct.pack_into("<2H", image, 0x26, instruction, 0x7001)
                self.assertEqual(
                    [site["offset"] for site in
                     _synthesized_base_accesses(bytes(image))],
                    expected,
                )

    def test_repeated_status_requires_closed_accumulator_and_keeps_native_fallback(self) -> None:
        for immediate in (0x41, 0x49):
            with self.subTest(base=immediate << 19):
                image = bytearray(b"\xff" * 0x800)
                for entry, prefix in (
                    (0x400, "4121c90400b50870"),
                    (0x410, "4120c00480b50778"),
                    (0x424, "4121c90400b58870"),
                    (0x434, "4120c00480b58778"),
                ):
                    code = bytearray.fromhex(prefix)
                    code[0] = immediate
                    image[entry:entry + 8] = code
                    image[entry + 8:entry + 12] = _thumb_bl(entry + 8, 0x700)
                first = 0x10E
                struct.pack_into("<H", image, first - 14, 0xB5F0)
                image[first - 10:first] = bytes.fromhex("00204025802620700027")
                for offset, tail in zip(
                    (0, 0xA, 0x16, 0x22, 0x2E, 0x3A, 0x46, 0x50),
                    ("400800d30127", "400801d302200743",
                     "400801d304200743", "400801d308200743",
                     "400801d310200743", "400801d320200743",
                     "400800d32f43", "400800d33743"),
                ):
                    call = first + offset
                    image[call:call + 4] = _thumb_bl(call, 0x410)
                    image[call + 4:call + 4 + len(bytes.fromhex(tail))] = bytes.fromhex(tail)
                struct.pack_into("<H", image, first + 0x74, 0x2FFF)
                detected = find_audio_transport(bytes(image))
                self.assertEqual(detected["grammar"], "repeated-bit-status-v1")
                self.assertEqual(detected["reject_reason"], "protocol-unsupported")
                self.assertEqual(detected["candidates"][0]["base"], immediate << 19)
                self.assertEqual(detected["candidates"][0]["status_consumers"], [0x100])
                self.assertEqual(detected["candidates"][0]["status_mask"], 1)
                self.assertEqual(detected["candidates"][0]["consecutive_samples"], 8)
                self.assertNotEqual(detected["static_status"], "accepted")
                self.assertFalse(AudioTransport(detected).write(0x406, immediate << 19, 1, 2))
                image[first + 0xA + 8] = 4  # Duplicate accumulator bit; not eight samples.
                self.assertEqual(find_audio_transport(bytes(image))["reject_reason"], "marker-none")
                image[first + 0xA + 8] = 2
                struct.pack_into("<H", image, first + 0x50 + 4, 0x0848)
                self.assertEqual(find_audio_transport(bytes(image))["reject_reason"], "marker-none")

    def test_markerless_command_status_shape_requires_closed_callers(self) -> None:
        image = bytearray(b"\xff" * 0x900)
        write_0, read_0, write_2, read_2 = 0x400, 0x410, 0x424, 0x434
        delay = 0x700
        wrappers = (
            (write_0, "5121c90400b50870", "08bc1847"),
            (read_0, "5120c00480b50778", "381c80bc08bc1847"),
            (write_2, "5121c90400b58870", "08bc1847"),
            (read_2, "5120c00480b58778", "381c80bc08bc1847"),
        )
        for entry, prefix, suffix in wrappers:
            image[entry:entry + 8] = bytes.fromhex(prefix)
            image[entry + 8:entry + 12] = _thumb_bl(entry + 8, delay)
            image[entry + 12:entry + 12 + len(bytes.fromhex(suffix))] = (
                bytes.fromhex(suffix)
            )
        image[0x780:0x784] = b"MMMD"
        for command in range(7):
            caller = 0x40 + command * 8
            struct.pack_into("<H", image, caller, 0x2000 | command)
            image[caller + 2:caller + 6] = _thumb_bl(caller + 2, write_0)
        for caller, target in zip((0x100, 0x110, 0x120),
                                  (read_0, write_2, read_2)):
            image[caller:caller + 4] = _thumb_bl(caller, target)

        detected = find_audio_transport(bytes(image))
        self.assertEqual(
            (detected["family"], detected["grammar"], detected["base"],
             detected["data_offset"], detected["begin"], detected["end"]),
            ("opaque", "command-status-data-v1", 0x02880000, 2,
             0x406, 0x43C),
        )
        self.assertEqual(detected["sites"], {
            "read_0": [0x416], "read_2": [0x43A],
            "write_0": [0x406], "write_2": [0x42A],
        })

        image[read_2 + 8:read_2 + 12] = _thumb_bl(read_2 + 8, delay + 0x20)
        self.assertEqual(
            find_audio_transport(bytes(image))["reject_reason"], "marker-none"
        )

    def test_ma3_marker_stays_fail_closed_without_decoder(self) -> None:
        ma3 = bytearray(b"\xff" * 0x800)
        ma3[0x700:0x707] = b"MA3_SMW"
        for offset, port, kind in (
            (0x20, 0, "write"), (0x40, 0, "read"),
            (0x60, 4, "write"), (0x80, 4, "write"),
            (0xA0, 4, "read"),
        ):
            _access(ma3, offset, 0x02C00000, port, kind)
        detected = find_audio_transport(bytes(ma3))
        self.assertEqual(
            (detected["family"], detected["grammar"],
             detected["static_status"], detected["reject_reason"]),
            ("ma3", "ma3-readback-v1", "rejected", "wrapper-sites-unmatched"),
        )

    def test_ma3_readback_requires_linked_verifier_reader_and_mmio_wrappers(self) -> None:
        image = bytearray(0x27B5EC)
        for start, name in (
            (0x279268, "ma3_reader_e140"),
            (0x27A11E, "ma3_verifier_e140"),
            (0x27B456, "ma3_wrappers_e140"),
            (0x27B5B8, "ma3_status_poll_e140"),
        ):
            part = snippet("test_audio_transport", name)
            image[start:start + len(part)] = part
        detected = find_ma3_readback_candidate(bytes(image))
        self.assertEqual(
            (detected["family"], detected["grammar"], detected["static_status"],
             detected["base"], detected["data_offset"]),
            ("ma3", "ma3-readback-v1", "accepted", 0x02840000, 2),
        )
        self.assertEqual(detected["register_readback"], [
            [0x90, 0xA0, 0x60], [0xA0, 0xB0, 0x3C],
            [0x14A, 0x152, 0x40],
        ])
        changed = bytearray(image)
        struct.pack_into("<H", changed, 0x27A11E + 18, 0x2861)
        self.assertNotEqual(
            find_ma3_readback_candidate(bytes(changed))["static_status"],
            "accepted",
        )

    def test_ma3_indexed_014_requires_verifier_reader_fifo_and_owned_wrappers(self) -> None:
        spans = (
            (0x8B0C8, "ma3_indexed_014_fifo_a"),
            (0x8B13C, "ma3_indexed_014_reader"),
            (0x8B20C, "ma3_indexed_014_fifo_b"),
            (0x8B350, "ma3_indexed_014_fifo_c"),
            (0x8C008, "ma3_indexed_014_verifier"),
            (0x8C536, "ma3_indexed_014_wrappers"),
            (0x8C64E, "ma3_indexed_014_poller"),
        )
        image = bytearray(b"\xff" * 0x8C674)
        for start, name in spans:
            part = snippet("test_audio_transport", name)
            image[start:start + len(part)] = part
        detected = find_ma3_indexed_candidate(bytes(image))
        self.assertEqual(
            (detected["family"], detected["grammar"],
             detected["static_status"], detected["base"],
             detected["data_offset"]),
            ("ma3", "ma3-indexed-v1", "accepted", 0x01400000, 2),
        )
        self.assertEqual(detected["verifier_entry"], 0x8C00A)
        self.assertEqual(detected["register_reader"], 0x8B13C)
        self.assertEqual(detected["status_poller"], 0x8C64E)
        self.assertEqual(detected["fifo_writers"],
                         [0x8B0C8, 0x8B20C, 0x8B350])
        self.assertEqual(detected["wrapper_helper"], 0x8C518)
        self.assertEqual(detected["sites"], {
            "write_0": [0x8C53C], "read_0": [0x8C54E],
            "write_2": [0x8C566], "read_2": [0x8C578],
        })
        self.assertEqual(find_audio_transport(bytes(image)), detected)

        changed = bytearray(image)
        struct.pack_into("<H", changed, 0x8C566, 0x46C0)
        self.assertNotEqual(
            find_ma3_indexed_candidate(bytes(changed))["static_status"],
            "accepted",
        )

    def test_ma2_stream_keeps_sticky_register_and_fifo_indexes(self) -> None:
        transport = AudioTransport({
            "family": "ma2", "grammar": "ma2-command-v1",
            "static_status": "accepted", "reject_reason": None,
            "base": 0x02080000, "data_offset": 2,
            "sites": {"write_0": [0x100], "write_2": [0x102]},
            "block_write_offsets": [],
        })
        for pc, port, value in (
            (0x100, 0, 0x0F), (0x102, 2, 1),
            (0x100, 0, 0x22), (0x102, 2, 0x18),
            (0x102, 2, 0x19),
        ):
            self.assertTrue(
                transport.write(pc, 0x02080000 + port, 1, value)
            )
        writes = [
            event for event in transport.recent
            if event["kind"] == "ma2-register-write"
        ]
        self.assertEqual(
            [(event["address"], event["value"]) for event in writes],
            [(0x122, 0x18), (0x122, 0x19)],
        )
        for pc, port, value in (
            (0x100, 0, 0x0F), (0x102, 2, 0),
            (0x100, 0, 2), (0x102, 2, 0xAA),
            (0x102, 2, 0xBB),
        ):
            self.assertTrue(
                transport.write(pc, 0x02080000 + port, 1, value)
            )
        fifo = [
            event for event in transport.recent
            if event["kind"] == "ma2-fifo-write"
        ]
        self.assertEqual(
            [(event["fifo_kind"], event["value"]) for event in fifo],
            [("fm-2", 0xAA), ("fm-2", 0xBB)],
        )
        self.assertTrue(transport.write(0x104, 0x02080000, 1, 0))
        self.assertFalse(transport.write(0x100, 0x02080000, 2, 0))
        self.assertFalse(transport.write(0x100, 0x02080001, 1, 0))
        self.assertFalse(transport.write(0x102, 0x02080003, 1, 0))


    def test_ma5_fifo_decodes_register_write_without_readback(self) -> None:
        transport = AudioTransport({
            "family": "ma5", "grammar": "indexed-rw-v1",
            "static_status": "accepted", "reject_reason": None,
            "base": 0x02C00000, "data_offset": 4,
            "sites": {"write_0": [0x100], "write_4": [0x200, 0x220]},
            "block_write_offsets": [0x220],
        })
        self.assertTrue(transport.write(0x100, 0x02C00000, 1, 1))
        for value in (0x80, 0x83, 0xC0):
            self.assertTrue(transport.write(0x220, 0x02C00004, 1, value))
        self.assertEqual(transport.ma5_fifo.state, 0)
        self.assertEqual(transport.ma5_registers[3], 0x40)
        self.assertEqual(
            transport.counts["ma5-register-write"], 1
        )
        self.assertEqual(transport.counts["raw-reads"], 0)


if __name__ == "__main__":
    unittest.main()
