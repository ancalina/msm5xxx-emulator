"""Static C80 controller/callback candidates must fail closed."""
from __future__ import annotations
import msm5xxx_emulator.detection.plan as boot_plan

import struct
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from msm5xxx_emulator.detection.registry import device_domain
detect = boot_plan.detect
from msm5xxx_emulator.detection.arm import thumb_bl_target
from msm5xxx_emulator.detection.registry import device_domain
_controller_registrar_at = device_domain('rex.rules')._controller_registrar_at
_legacy_620_vector_copy = device_domain('rex.rules')._legacy_620_vector_copy
find_rex_static_controller_callback_candidate = device_domain('rex.rules').find_rex_static_controller_callback_candidate
find_rex_static_overlay_controller_callback_candidate = device_domain('rex.rules').find_rex_static_overlay_controller_callback_candidate
from corpus import FIRMWARE_ROOT, firmware_path

RAM_5000 = {"ram_base": 0x01000000, "ram_size": 0x00800000}
RAM_5100 = {"ram_base": 0x01800000, "ram_size": 0x00800000}


def _bl(source: int, target: int) -> bytes:
    displacement = target - source - 4
    return struct.pack("<2H", 0xF000 | (displacement >> 12 & 0x7FF),
                       0xF800 | (displacement >> 1 & 0x7FF))


def _arm_b(source: int, target: int) -> int:
    return 0xEA000000 | ((target - source - 8) >> 2 & 0x00FFFFFF)


def _literal(
        image: bytearray, position: int, register: int, value: int, pool: int,
) -> None:
    base = (position + 4) & ~3
    assert pool >= base and (pool - base) % 4 == 0
    struct.pack_into("<H", image, position,
                     0x4800 | register << 8 | (pool - base) // 4)
    struct.pack_into("<I", image, pool, value)


def _candidate_image() -> tuple[bytearray, dict[str, int]]:
    image = bytearray(0x1400)
    handler, registrar, registration = 0x400, 0x700, 0xA00
    callback, advance, seed_at = 0xC00, 0xE00, 0x1000
    masks, status, enable, table = 0x01004000, 0x03000C80, 0x03000C94, 0x01005000
    default = handler - 0x68 | 1
    wrapper, vector_source = 0x100, 0x1200
    struct.pack_into("<I", image, 0x18, _arm_b(0x18, 0x01000000))
    struct.pack_into("<4I", image, 0x1100, vector_source, 0x01000000,
                     0x100, 0x01000100)
    struct.pack_into("<I", image, vector_source,
                     _arm_b(0x01000000, wrapper))
    struct.pack_into("<7I", image, seed_at, status, enable, 0x200, masks,
                     masks + 6, default, 0)

    handler_slot, setter, handler_registration = (
        0x01007000, 0xD00, 0xB80)
    struct.pack_into("<4I", image, wrapper, 0xE24EE004, 0xE92D540F,
                     0xE14F0000, 0xE92D0001)
    struct.pack_into("<I", image, wrapper + 0x28, 0xE59F3000)
    struct.pack_into("<I", image, wrapper + 0x30, handler_slot)

    handler_words = [0] * 64
    handler_words[:4] = (0xB5F0, 0xB086, 0, 0)
    handler_words[5:9] = (0x88D1, 0x9102, 0x8911, 0x9101)
    handler_words[10] = 0x8838
    handler_words[12:26] = (
        0x8813, 0x9902, 0x4019, 0x4001, 0x9104, 0x88B8,
        0x8853, 0x9901, 0x4019, 0x4008, 0x9904, 0x9003,
        0x4308, 0xD101,
    )
    struct.pack_into("<64H", image, handler, *handler_words)
    image[handler + 4:handler + 8] = _bl(handler + 4, 0x600)
    image[handler + 52:handler + 56] = _bl(handler + 52, 0x680)
    for offset, register, value, pool in (
            (handler + 8, 2, masks, 0x580),
            (handler + 18, 7, status, 0x584),
            (handler + 22, 2, masks, 0x588),
            (handler + 0x70, 2, masks, 0x58C),
            (handler + 0x74, 7, status, 0x590),
            (handler + 0x90, 1, status, 0x594)):
        _literal(image, offset, register, value, pool)
    for offset in (handler + 0x80, handler + 0x88):
        struct.pack_into("<H", image, offset, 0x6978)
        image[offset + 2:offset + 6] = _bl(offset + 2, 0x600)
    image[0x600:0x602] = b"\x00\x47"
    struct.pack_into("<H", image, handler + 0x92, 0x8008)

    registrar_words = [0] * 34
    registrar_words[:3] = (0xB5F8, 0x1C04, 0x1C0F)
    registrar_words[5:7] = (0x1C05, 0x2F00)
    registrar_words[8:13] = (0xD100, 0x1C37, 0x2C00, 0xDB01, 0x2C1F)
    registrar_words[13] = 0xDB01
    registrar_words[16:21] = (0x2200, 0x9200, 0x2300, 0x1C22, 0xA118)
    registrar_words[24] = 0x201C
    registrar_words[26:34] = (
        0x4360, 0x1840, 0x2C00, 0xD102, 0,
        0x630F, 0xE000, 0x6147,
    )
    struct.pack_into("<34H", image, registrar, *registrar_words)
    image[registrar + 6:registrar + 10] = _bl(registrar + 6, 0x680)
    image[registrar + 28:registrar + 32] = _bl(registrar + 28, 0x684)
    image[registrar + 44:registrar + 48] = _bl(registrar + 44, 0x688)
    for offset, register, value, pool in (
            (registrar + 14, 6, default, 0x900),
            (registrar + 42, 0, 0x01006000, 0x904),
            (registrar + 50, 1, 0x01006000, 0x908),
            (registrar + 60, 1, table, 0x90C)):
        _literal(image, offset, register, value, pool)

    _literal(image, registration - 8, 1, 0x030007A0, 0xB00)
    struct.pack_into("<2H", image, registration - 6, 0x2002, 0x7008)
    _literal(image, registration - 2, 1, callback | 1, 0xB04)
    struct.pack_into("<H", image, registration, 0x201E)
    image[registration + 2:registration + 6] = _bl(registration + 2, registrar)

    _literal(image, handler_registration, 1, handler | 1, 0xBC0)
    struct.pack_into("<H", image, handler_registration + 2, 0x2000)
    image[handler_registration + 4:handler_registration + 8] = _bl(
        handler_registration + 4, setter)
    struct.pack_into("<7H", image, setter, 0x4A0F, 0x2800, 0xD101,
                     0x6011, 0x4770, 0x6051, 0x4770)
    _literal(image, setter, 2, handler_slot, 0xD40)

    callback_words = [0] * 34
    callback_words[0] = 0xB580
    for index, value in ((3, 0x0407), (4, 0x0C3F), (5, 0x2105),
                         (12, 0x0880), (13, 0xD301), (15, 0xE000),
                         (17, 0x6808), (18, 0x3805), (19, 0x6008),
                         (20, 0x2005), (23, 0x2105), (27, 0x2F00),
                         (28, 0xD101), (31, 0xBC80), (32, 0xBC08),
                         (33, 0x4718)):
        callback_words[index] = value
    for index in (6, 9, 14, 16, 24):
        callback_words[index] = 0x4800
    struct.pack_into("<34H", image, callback, *callback_words)
    image[callback + 0x2A:callback + 0x2E] = _bl(callback + 0x2A, advance)
    image[callback + 0x32:callback + 0x36] = _bl(callback + 0x32, 0xF00)
    struct.pack_into("<16H", image, advance,
                     0xB5F0, 0, 0, 0, 0, 0x42A0, 0,
                     0x2000, 0x60B8, 0, 0, 0, 0x68F8, 0x6939, 0, 0)
    image[advance + 28:advance + 32] = _bl(advance + 28, 0xF00)
    return image, {
        "handler": handler, "registrar": registrar, "registration": registration,
        "callback": callback, "advance": advance, "seed": seed_at,
        "wrapper": wrapper, "handler_slot": handler_slot,
        "setter": setter, "handler_registration": handler_registration,
    }


class StaticControllerCandidateTests(unittest.TestCase):
    def test_c80_registrar_accepts_shifted_error_prelude(self) -> None:
        image = bytearray(0x200)
        registrar, default, table = 0x40, 0x101, 0x01005000
        words = [0] * 34
        words[:14] = (
            0xB5F0, 0x1C04, 0x1C0F, 0xF000, 0xF800, 0x1C05, 0x2F00,
            0, 0xD100, 0x1C37, 0x2C00, 0xDB01, 0x2C1F, 0xDB04,
        )
        words[14:19] = (0x2045, 0x00C0, 0, 0xF000, 0xF800)
        words[19:29] = (
            0x201C, 0, 0x4360, 0x1840, 0x2C00,
            0xD102, 0, 0x630F, 0xE000, 0x6147,
        )
        struct.pack_into("<34H", image, registrar, *words)
        _literal(image, registrar + 14, 6, default, 0x100)
        _literal(image, registrar + 32, 1, 0x1234, 0x104)
        _literal(image, registrar + 40, 1, 0x01004000, 0x108)
        _literal(image, registrar + 50, 1, table, 0x10C)

        self.assertEqual(
            _controller_registrar_at(bytes(image), registrar, default), table
        )
        image[registrar + 26] ^= 1
        self.assertIsNone(
            _controller_registrar_at(bytes(image), registrar, default)
        )

    def test_c80_group12_exact_peer_route_promotes_only_exact_handler(self) -> None:
        root = firmware_path()
        for name in ("SPH-X6000.bin", "SPH-X7700.bin",
                     "SPH-X8500-fulldump.bin", "SPH-X8500.bin"):
            image = (root / name).read_bytes()
            candidate = find_rex_static_controller_callback_candidate(
                image, **RAM_5000
            )
            self.assertIsNotNone(candidate)
            assert candidate is not None
            self.assertTrue(candidate["accepted"])
            self.assertEqual(candidate["handler_validation_size"], 0x100)
            self.assertEqual(candidate["promotion"],
                             "temporary-evidence-gated")
            self.assertEqual(candidate["group_row_size"], 12)
            self.assertEqual(candidate["pending_read_semantics"],
                             "latched-read")
            self.assertEqual(candidate["pending_ack_semantics"],
                             "write-one-to-clear")

        changed = bytearray(image)
        changed[int(candidate["handler_file_offset"]) + 0x4A] ^= 1
        fallback = find_rex_static_controller_callback_candidate(
            bytes(changed), **RAM_5000
        )
        self.assertIsNotNone(fallback)
        assert fallback is not None
        self.assertTrue(fallback["accepted"])
        self.assertNotIn("promotion", fallback)
        self.assertNotIn("group_row_size", fallback)

    def test_doubly_linked_timer_walker(self) -> None:
        shapes = device_domain('rex.rules')
        walker = shapes.timer_shapes._LINKED_WALKER
        image = bytearray(b"".join((word or 0).to_bytes(2, "little") for word in walker))
        self.assertTrue(shapes.legacy_rex_timer_advance_at(bytes(image), 0))
        for index, word in enumerate(walker):
            if word is not None:
                changed = bytearray(image)
                changed[2 * index] ^= 1
                with self.subTest(index=index):
                    self.assertFalse(shapes.legacy_rex_timer_advance_at(bytes(changed), 0))

    def test_copied_two_bank_route_needs_no_input_descriptor(self) -> None:
        project = device_domain('rex.transport_projection').c80_rex_irq_profile
        status, enable, ram = 0x03000C80, 0x03000C94, 0x01000000
        candidate = dict(signature="static-c80-overlay-controller-callback-v1", accepted=True, active=False,
            controller_class="legacy-c80-two-bank-group10-v1", promotion="temporary-evidence-gated",
            pending_read_semantics="latched-read", vector=0x18, mask=0x200, callback_delta=5, callback_validation_size=68,
            status=status, enable=enable, status_bank_count=2, group_row_size=10, status_banks=(status, status + 4),
            clear_banks=(status, status + 4), controller_write_banks=(enable, enable + 4),
            controller_aperture=(status, enable + 6), time_tick_status_bank=status, time_tick_clear_bank=status,
            time_tick_mask=0x200, vector_target=ram, wrapper_file_offset=0x1000, wrapper_validation_size=0x40,
            handler_slot=ram + 0x100, handler_file_offset=0x2000, handler_runtime_address=0x03800068, wrapper_runtime_address=0x1000,
            handler_validation_size=0x100, callback_slot=ram + 0x104, callback_file_offset=0x3000,
            callback_runtime_address=0x3000)
        config = SimpleNamespace(rex_static_controller_candidate=candidate, load_address=0, ram_base=ram,
            ram_size=0x100000, flash_size=0x10000,
            linker=SimpleNamespace(data_source=0x4000, data_target=ram, data_size=0x100),
            overlays=[SimpleNamespace(source=0x2000, target=0x03800068, size=0x200)])
        self.assertTrue(project(config, False).endswith(":3000"))
        candidate["clear_banks"] = (status,)
        self.assertIsNone(project(config, False))

    def test_overlay_b590_registrar_requires_closed_literal_relations(self) -> None:
        root = firmware_path("incoming-20260814")
        expected = {
            "SCH-E130.bin": (0x5886A8, 0x5883C0, 0x0100A0B4),
            "SCH-E140 (1).bin": (0x788134, 0x787E4C, 0x0100F160),
        }
        for name, (registrar, handler, callback_slot) in expected.items():
            image = (root / name).read_bytes()
            candidate = detect(root / name).rex_static_controller_candidate
            self.assertIsNotNone(candidate)
            assert candidate is not None
            self.assertTrue(candidate["accepted"])
            self.assertFalse(candidate["active"])
            self.assertEqual(candidate["signature"],
                             "static-c80-overlay-controller-callback-v1")
            self.assertEqual(candidate["promotion"],
                             "temporary-evidence-gated")
            self.assertEqual(candidate["handler_file_offset"], handler)
            self.assertEqual(candidate["callback_slot"], callback_slot)
            self.assertEqual(candidate["vector_target"], 0x01000000)

            changed = bytearray(image)
            struct.pack_into("<H", changed, registrar + 10, 0x4916)
            with tempfile.TemporaryDirectory() as directory:
                altered = Path(directory) / name
                altered.write_bytes(changed)
                rejected = detect(altered).rex_static_controller_candidate
            self.assertIsNotNone(rejected)
            assert rejected is not None
            self.assertFalse(rejected["accepted"])

    def test_overlay_vector_copy_must_branch_to_irq_wrapper(self) -> None:
        image = bytearray(firmware_path("incoming-20260814/SCH-E160.bin").read_bytes())
        overlays = (
            (0x7B4880, 0x03800000, 0x15A74),
            (0xBEB8, 0x03817000, 0xA84),
        )

        def file_to_runtime(position: int) -> int:
            for source, target, size in overlays:
                if source <= position < source + size:
                    return target + position - source
            if 0x78F51C <= position < 0x7B4880:
                return 0x01200000 + position - 0x78F51C
            return position

        def runtime_to_file(address: int) -> int | None:
            positions = [source + address - target
                         for source, target, size in overlays
                         if target <= address < target + size]
            if 0x01200000 <= address < 0x01225364:
                positions.append(0x78F51C + address - 0x01200000)
            if 0 <= address < len(image):
                positions.append(address)
            mapped = {position for position in positions
                      if file_to_runtime(position) == address}
            return next(iter(mapped)) if len(mapped) == 1 else None

        def candidate(data: bytes) -> dict[str, object] | None:
            return find_rex_static_overlay_controller_callback_candidate(
                data, file_to_runtime, runtime_to_file, **RAM_5000,
            )

        self.assertTrue(candidate(image)["accepted"])
        struct.pack_into("<I", image, 0x18, _arm_b(0x18, 0x01200100))
        rejected = candidate(image)
        self.assertIsNotNone(rejected)
        assert rejected is not None
        self.assertFalse(rejected["accepted"])
        self.assertEqual(rejected["reject_reason"],
                         "legacy-overlay-vector-route-not-closed")

    def test_620_vector_copy_requires_unique_closed_route(self) -> None:
        image = bytearray(0x1000)
        source, target, size, wrapper = 0x400, 0x01100000, 0x100, 0x800
        struct.pack_into("<I", image, 0x18, _arm_b(0x18, target))
        struct.pack_into("<4I", image, 0x100, source, target, size,
                         target + size)
        struct.pack_into("<I", image, source, _arm_b(target, wrapper))
        self.assertEqual(
            _legacy_620_vector_copy(image, **RAM_5000),
            (source, target, size, wrapper),
        )

        duplicate = bytearray(image)
        struct.pack_into("<4I", duplicate, 0x120, source, target, size,
                         target + size)
        self.assertIsNone(_legacy_620_vector_copy(duplicate, **RAM_5000))

        broken = bytearray(image)
        struct.pack_into("<I", broken, 0x100 + 12, target + size - 4)
        self.assertIsNone(_legacy_620_vector_copy(broken, **RAM_5000))

        far = bytearray(0x24000)
        far_source, far_record = 0x22000, 0x21000
        struct.pack_into("<I", far, 0x18, _arm_b(0x18, target))
        struct.pack_into("<4I", far, far_record, far_source, target, size,
                         target + size)
        struct.pack_into("<I", far, far_source, _arm_b(target, wrapper))
        struct.pack_into("<I", far, 0x203, target)  # Unaligned decoy.
        self.assertEqual(
            _legacy_620_vector_copy(far, **RAM_5000),
            (far_source, target, size, wrapper),
        )


    def test_620_two_peer_exact_class_is_temporary_evidence_gated(self) -> None:
        root = firmware_path()
        expected = {
            "SPH-X7509.bin": (0x92320, 0x92520, 0x1A128, 0x926BC,
                               0x20CC04, 0x010C892C, 0x010035EC),
            "SPH-X7500-X75.00-WD01.bin": (
                0x8D948, 0x8DB48, 0x16CAC, 0x8DCE4,
                0x1FEAD4, 0x010BCD9C, 0x01003304,
            ),
        }
        for name, addresses in expected.items():
            image = (root / name).read_bytes()
            candidate = find_rex_static_controller_callback_candidate(
                image, **RAM_5000
            )
            self.assertIsNotNone(candidate)
            assert candidate is not None
            self.assertTrue(candidate["accepted"])
            self.assertFalse(candidate["active"])
            self.assertEqual(candidate["promotion"],
                             "temporary-evidence-gated")
            self.assertEqual(
                candidate["signature"],
                "static-msm5000-620-controller-callback-v1",
            )
            self.assertEqual(
                candidate["controller_class"],
                "legacy-msm5000-620-two-bank-w1c-group12-v1",
            )
            self.assertEqual(candidate["pending_read_semantics"],
                             "latched-read")
            self.assertEqual(tuple(candidate[field] for field in (
                "handler_file_offset", "registrar_file_offset",
                "callback_file_offset", "timer_advance_file_offset",
                "wrapper_file_offset", "handler_slot", "callback_slot",
            )), addresses)

            changed = bytearray(image)
            changed[addresses[0] + 0x20] ^= 1
            rejected = find_rex_static_controller_callback_candidate(
                changed, **RAM_5000
            )
            self.assertIsNotNone(rejected)
            assert rejected is not None
            self.assertFalse(rejected["accepted"])
            self.assertEqual(
                rejected["reject_reason"],
                "two-bank-controller-handler-not-closed",
            )

    def test_620_group10_two_peer_copied_vector_route(self) -> None:
        root = firmware_path()
        for name in ("X430_VE21_Dump.bin", "SCH-X430.bin"):
            image = (root / name).read_bytes()
            candidate = find_rex_static_controller_callback_candidate(
                image, **RAM_5000
            )
            self.assertIsNotNone(candidate)
            assert candidate is not None
            self.assertTrue(candidate["accepted"])
            self.assertFalse(candidate["active"])
            self.assertEqual(candidate["promotion"],
                             "temporary-evidence-gated")
            self.assertEqual(
                candidate["controller_class"],
                "legacy-msm5000-620-two-bank-w1c-group10-v1",
            )
            self.assertEqual(candidate["group_row_size"], 10)
            self.assertEqual(candidate["vector_target"], 0x01100000)
            self.assertEqual(candidate["vector_copy_source"], 0x0039519C)
            self.assertEqual(candidate["descriptor_runtime_address"],
                             candidate["callback_slot"] - 0x14)

        copy_record = image.find(struct.pack(
            "<4I", candidate["vector_copy_source"],
            candidate["vector_target"], candidate["vector_copy_size"],
            candidate["vector_target"] + candidate["vector_copy_size"],
        ), 0, 0x20000)
        self.assertGreaterEqual(copy_record, 0)
        clipped = bytearray(image)
        clipped_size = (candidate["descriptor_file_offset"]
                        - candidate["vector_copy_source"] + 4)
        struct.pack_into("<2I", clipped, copy_record + 8, clipped_size,
                         candidate["vector_target"] + clipped_size)
        rejected = find_rex_static_controller_callback_candidate(
            clipped, **RAM_5000
        )
        self.assertIsNotNone(rejected)
        assert rejected is not None
        self.assertFalse(rejected["accepted"])
        self.assertEqual(rejected["reject_reason"],
                         "descriptor-outside-vector-copy")

        changed = bytearray(image)
        changed[int(candidate["handler_file_offset"]) + 0x46] ^= 1
        rejected = find_rex_static_controller_callback_candidate(
            changed, **RAM_5000
        )
        self.assertIsNotNone(rejected)
        assert rejected is not None
        self.assertFalse(rejected["accepted"])
        self.assertEqual(
            rejected["reject_reason"],
            "two-bank-controller-handler-not-closed",
        )

    def test_620_registrar_body_excludes_but_validates_literal(self) -> None:
        firmware = (FIRMWARE_ROOT /
                    "incoming-20260914/SCH-X700_UG25_JTAG.bin")
        if not firmware.is_file():
            self.skipTest("private firmware corpus unavailable")
        image = firmware.read_bytes()
        candidate = find_rex_static_controller_callback_candidate(image, **RAM_5000)
        self.assertIsNotNone(candidate)
        assert candidate is not None
        self.assertTrue(candidate["accepted"])
        self.assertEqual(candidate["controller_class"],
                         "legacy-msm5000-620-two-bank-w1c-group10-v1")
        registrar = candidate["registrar_file_offset"]
        # Reject a changed executable instruction and a disconnected pool literal.
        for offset in (0x28, 0x70):
            with self.subTest(offset=offset):
                changed = bytearray(image)
                changed[registrar + offset] ^= 1
                rejected = find_rex_static_controller_callback_candidate(
                    changed, **RAM_5000)
                self.assertIsNotNone(rejected)
                assert rejected is not None
                self.assertFalse(rejected["accepted"])

    def test_620_w1c_two_peer_class_closes_exact_routes(self) -> None:
        root = firmware_path("incoming-20260814")
        expected = {
            "SCH-X290.bin": (0x01100000, 0x0009D264, 0x0000E170,
                              0x011AE238, 0x01102B24),
            "SPH-X2700.bin": (0x01180000, 0x000B033C, 0x00016878,
                               0x0120FF54, 0x01184C3C),
        }
        for name, addresses in expected.items():
            image = (root / name).read_bytes()
            candidate = find_rex_static_controller_callback_candidate(
                image, **RAM_5000
            )
            self.assertIsNotNone(candidate)
            assert candidate is not None
            self.assertTrue(candidate["accepted"])
            self.assertEqual(candidate["controller_class"],
                             "legacy-msm5000-620-two-bank-w1c-8call-v1")
            self.assertEqual(candidate["promotion"],
                             "temporary-evidence-gated")
            self.assertEqual(candidate["pending_read_semantics"],
                             "latched-read")
            self.assertEqual(candidate["pending_ack_semantics"],
                             "write-one-to-clear")
            self.assertEqual(tuple(candidate[field] for field in (
                "vector_target", "handler_file_offset",
                "callback_file_offset", "handler_slot", "callback_slot",
            )), addresses)

            changed = bytearray(image)
            changed[addresses[1] + 0x20] ^= 1
            rejected = find_rex_static_controller_callback_candidate(
                changed, **RAM_5000
            )
            self.assertIsNotNone(rejected)
            assert rejected is not None
            self.assertFalse(rejected["accepted"])

    def test_620_w1c_inline_idle_8call_closes(self) -> None:
        path = firmware_path("incoming-20261117", "SPH-X2509.bin")
        image = path.read_bytes()
        candidate = find_rex_static_controller_callback_candidate(
            image, **RAM_5000
        )
        self.assertIsNotNone(candidate)
        assert candidate is not None
        self.assertTrue(candidate["accepted"])
        self.assertEqual(candidate["controller_class"],
                         "legacy-msm5000-620-two-bank-w1c-8call-v1")
        self.assertEqual(candidate["handler_validation_size"], 0x154)
        self.assertEqual(tuple(candidate[field] for field in (
            "vector_target", "handler_file_offset",
            "callback_file_offset", "handler_slot", "callback_slot",
        )), (0x01180000, 0x000B51B0, 0x00021C80, 0x01181CF8, 0x0118330C))
        from msm5xxx_emulator.qemu.transport import w1c_rex_irq_profile
        config = detect(path)
        self.assertEqual(w1c_rex_irq_profile(config),
                         "3000620:3000628:30006e0:200:4c4b40")
        mutations = {
            "handler-body": (candidate["handler_file_offset"] + 0x20, bytes(2)),
            "lock-body": (0x1ACA80 + 8, bytes(4)),
            "trampoline": (0x1F8C, bytes(2)),
            "table-literal": (candidate["registrar_file_offset"] + 0x28, bytes(2)),
        }
        for label, (offset, replacement) in mutations.items():
            with self.subTest(label=label):
                changed = bytearray(image)
                changed[offset:offset + len(replacement)] = replacement
                result = find_rex_static_controller_callback_candidate(
                    changed, **RAM_5000)
                self.assertTrue(result is None or not result["accepted"])

    def test_w1c_route_projects_as_generic_register_model(self) -> None:
        status = 0x03000620
        candidate = {
            "signature": "static-msm5000-620-controller-callback-v1",
            "controller_class": "legacy-msm5000-620-two-bank-w1c-group10-v1",
            "accepted": True, "active": False,
            "promotion": "temporary-evidence-gated", "vector": 0x18,
            "vector_target": 0x01100000,
            "vector_copy_source": 0x0039519C, "vector_copy_size": 0xE5B0,
            "descriptor_file_offset": 0x003987C4,
            "descriptor_runtime_address": 0x01103628,
            "mask_table": 0x01103310,
            "status": status, "status_banks": (status, status + 4),
            "clear_banks": (status, status + 4),
            "pending_ack_semantics": "write-one-to-clear",
            "enable": status + 8, "mask": 0x0200,
            "mask_output_banks": (status + 8, status + 0xC),
            "controller_aperture": (status, status + 0x10),
            "status_bank_count": 2, "group_row_size": 10,
            "pending_read_semantics": "latched-read",
            "time_tick_control_address": 0x030006E0,
            "wrapper_file_offset": 0x0024BE14,
            "wrapper_validation_size": 0x234,
            "handler_slot": 0x0118867C,
            "handler_file_offset": 0x00098E04,
            "handler_validation_size": 0x178,
            "callback_slot": 0x0110363C,
            "callback_file_offset": 0x00016B64,
            "callback_delta": 5, "callback_validation_size": 68,
        }
        config = SimpleNamespace(
            rex_static_controller_candidate=candidate,
            detection_notes=[], load_address=0, flash_size=0x400000,
            ram_base=0x01000000, ram_size=0x200000,
            rex_tick_address=None, rex_irq_wrapper_address=None,
            rex_irq_handler_address=None, rex_irq_handler_slot=None,
            rex_irq_callback_slot=None, rex_irq_status_address=None,
            rex_irq_enable_address=None, rex_irq_arm_address=None,
            rex_irq_mask=0, rex_tick_ms=None, rex_basic_irq_profile=None,
        )
        from msm5xxx_emulator.qemu.transport import (
            w1c_rex_irq_profile,
        )
        route = w1c_rex_irq_profile(config)
        self.assertEqual(route, "3000620:3000628:30006e0:200:4c4b40")
        host = SimpleNamespace(
            config=config, boot_format_nor_profile=None,
            rex_a80_plan=None, rex_c80_profile=None,
            rex_w1c_profile=None,
            rex_stack_w1c_profile=None, rex_stack_corrected_automatic=False,
        )
        device_domain("rex.selection").select_controller(
            host, b"", False, None)
        self.assertEqual(host.rex_w1c_profile, route)
        self.assertIsNone(host.rex_stack_w1c_profile)
        machine = device_domain("rex.selection").project_controller(
            host, "test-machine", b"")
        self.assertIn(",rex-irq=" + route, machine)
        self.assertNotIn("rex-static-read-consume", machine)

    def test_fb0_exact_copied_route_is_experimental_and_fails_closed(self) -> None:
        root = firmware_path()
        image = (root / "incoming-20260914/KTF-X3300.bin").read_bytes()
        result = find_rex_static_controller_callback_candidate(image, **RAM_5000)
        self.assertIsNotNone(result)
        assert result is not None
        self.assertTrue(result["accepted"])
        self.assertFalse(result["active"])
        self.assertEqual(result["signature"], "static-fb0-controller-callback-v1")
        self.assertEqual(result["controller_class"],
                         "legacy-fb0-index1b-delta5-controller-candidate-v1")
        self.assertEqual(result["promotion"], "experimental-only")
        for field, value in {
            "status": 0x03000FB0, "enable": 0x03000FC4, "mask": 0x200,
            "descriptor_file_offset": 0x85D0E0, "descriptor_table": 0x01002D70,
            "callback_slot": 0x01003078, "handler_slot": 0x010A5788,
            "handler_file_offset": 0xA9444, "registrar_file_offset": 0xA9664,
            "callback_file_offset": 0xB480, "handler_validation_size": 0x182,
            "group_row_size": 10, "status_bank_count": 2,
            "time_tick_control_address": 0x030006E0,
        }.items():
            self.assertEqual(result[field], value, field)
        self.assertEqual(result["pending_read_semantics"], "latched-read")
        self.assertEqual(result["pending_ack_semantics"], "write-one-to-clear")

        mutations = {
            "descriptor": (0x85D0E0 + 12, struct.pack("<I", 0x01002D66)),
            "copy": (0x2310B4 + 8, struct.pack("<I", 0x3064)),
            "handler": (0xA9444 + 0x10, b"\x00\x00"),
            "handler-port": (0xA95CC, struct.pack("<I", 0x03000FA4)),
            "handler-thunk": (0x2320CC, b"\x70\x47"),
            "registration": (0xB4F4, struct.pack("<H", 0x201A)),
            "registrar-limit": (0xA967C, struct.pack("<H", 0x2C1F)),
            "registrar-table": (0xA96EC, struct.pack("<I", 0x01002D74)),
            "duplicate": (0x85D0E0 + 28, image[0x85D0E0:0x85D0E0 + 28]),
        }
        for label, (offset, replacement) in mutations.items():
            with self.subTest(label=label):
                changed = bytearray(image)
                changed[offset:offset + len(replacement)] = replacement
                rejected = find_rex_static_controller_callback_candidate(
                    changed, **RAM_5000
                )
                self.assertTrue(rejected is None or not rejected["accepted"])

        call_mutations = {
            "mask-outside": ((0xA966A, 0xA9586, 0xA959E), -2),
            "mask-wrong-in-image": ((0xA966A, 0xA9586, 0xA959E), 0),
            "restore-wrong-in-image": ((0xA96DA, 0xA9474, 0xA94D6), 0),
            "diagnostic-isolated": ((0xA958C,), 0),
            "registrar-error-outside": ((0xA9680,), -2),
            "diagnostic-callee-outside": ((0xA941C,), -2),
        }
        for label, (sites, target) in call_mutations.items():
            with self.subTest(label=label):
                changed = bytearray(image)
                for site in sites:
                    changed[site:site + 4] = _bl(site, target)
                rejected = find_rex_static_controller_callback_candidate(
                    changed, **RAM_5000
                )
                assert rejected is not None
                self.assertFalse(rejected["accepted"])
                self.assertTrue(rejected["reject_reason"].startswith("fb0-"))

        peer = (root / "KTFT_X3500_verX3p56.73.0_riffdump_clean.bin").read_bytes()
        c80 = find_rex_static_controller_callback_candidate(peer, **RAM_5000)
        assert c80 is not None
        self.assertTrue(c80["accepted"])
        self.assertEqual(c80["signature"], "static-c80-controller-callback-v1")
        self.assertEqual(c80["controller_class"],
                         "legacy-c80-index1e-delta5-controller-candidate-v1")
        self.assertFalse(c80["active"])
        self.assertNotIn("time_tick_control_address", c80)

    def test_fb0_closed_route_auto_admits_without_experimental_flag(self) -> None:
        from msm5xxx_emulator.qemu.transport import c80_rex_irq_profile
        path = firmware_path() / "incoming-20260914/KTF-X3300.bin"
        config = detect(path)
        self.assertEqual(config.rex_static_controller_candidate["promotion"],
                         "experimental-only")
        self.assertEqual(
            c80_rex_irq_profile(config, False),
            "3000fb0:3000fc4:200:4c4b40:1000000:231994:10a5788:a9444:182:1003078:b480",
        )

    def test_c80_group10_relocated_vector_three_peer_topology(self) -> None:
        root = firmware_path()
        expected = {
            "SXS1V306_memory.bin": (0x00A41C18, 0x3694),
            "SXS2V309_memory.bin": (0x00A2A48C, 0x3520),
        }
        for name, (source, wrapper) in expected.items():
            image = (root / name).read_bytes()
            candidate = find_rex_static_controller_callback_candidate(
                image, **RAM_5100
            )
            self.assertIsNotNone(candidate)
            assert candidate is not None
            self.assertTrue(candidate["accepted"])
            self.assertEqual(candidate["vector_target"], 0x01800000)
            self.assertEqual(candidate["vector_copy_source"], source)
            self.assertEqual(candidate["vector_copy_size"], 0x140)
            self.assertEqual(candidate["wrapper_file_offset"], wrapper)
            self.assertEqual(candidate["handler_validation_size"], 0x1B6)
            self.assertEqual(candidate["promotion"],
                             "temporary-evidence-gated")
            self.assertEqual(candidate["group_row_size"], 10)
            self.assertEqual(candidate["pending_ack_semantics"],
                             "write-one-to-clear")

        image = bytearray((root / "SXS1V306_memory.bin").read_bytes())
        record = image.find(struct.pack(
            "<4I", 0x00A41C18, 0x01800000, 0x140, 0x01800140,
        ), 0, 0x20000)
        self.assertGreaterEqual(record, 0)
        struct.pack_into("<I", image, record + 12, 0x0180013C)
        rejected = find_rex_static_controller_callback_candidate(
            image, **RAM_5100
        )
        self.assertIsNotNone(rejected)
        assert rejected is not None
        self.assertFalse(rejected["accepted"])
        self.assertEqual(rejected["reject_reason"],
                         "copied-vector-route-not-closed")

        changed = bytearray(
            (root / "SXS1V306_memory.bin").read_bytes()
        )
        changed[0x000C1870 + 0x104] ^= 1
        rejected = find_rex_static_controller_callback_candidate(
            changed, **RAM_5100
        )
        self.assertIsNotNone(rejected)
        assert rejected is not None
        self.assertFalse(rejected["accepted"])
        self.assertEqual(rejected["reject_reason"],
                         "two-bank-handler-not-closed")

    def test_compact_group10_requires_copied_tick_row(self) -> None:
        root = firmware_path()
        image = (root / "KTFT_X3500_verX3p56.73.0_riffdump_clean.bin").read_bytes()
        result = find_rex_static_controller_callback_candidate(image, **RAM_5000)
        assert result is not None
        self.assertTrue(result["accepted"])
        self.assertEqual(result["group_row_size"], 10)
        self.assertEqual(result["handler_validation_size"], 0x188)
        self.assertEqual(result["promotion"], "temporary-evidence-gated")
        self.assertFalse(result["active"])
        h = result["handler_file_offset"]
        load = result["registrar_file_offset"] + 0x32
        pool = ((load + 4) & ~3) + (struct.unpack_from("<H", image, load)[0] & 255) * 4
        for label, offset, value in (
                ("stride", h + 0x4A, b"\x0c\x23"),
                ("registrar-table", pool, struct.pack("<I", result["mask_table"] + 16)),
                ("tick-membership", result["descriptor_file_offset"] + 0x20 + 30,
                 b"\x00\x00")):
            with self.subTest(label=label):
                changed = bytearray(image)
                changed[offset:offset + len(value)] = value
                fallback = find_rex_static_controller_callback_candidate(changed, **RAM_5000)
                self.assertTrue(fallback is None or not fallback["accepted"]
                                or "group_row_size" not in fallback)
        # A second eligible copy tuple makes the provenance ambiguous.
        from msm5xxx_emulator.detection.registry import device_domain
        _legacy_620_vector_copy = device_domain('rex.rules')._legacy_620_vector_copy
        source, target, size, _ = _legacy_620_vector_copy(image, **RAM_5000)
        changed = bytearray(image)
        record = image.find(struct.pack("<4I", source, target, size, target + size))
        self.assertGreaterEqual(record, 0)
        changed[record + 16:record + 32] = image[record:record + 16]
        fallback = find_rex_static_controller_callback_candidate(changed, **RAM_5000)
        self.assertTrue(fallback is None or not fallback["accepted"]
                        or "group_row_size" not in fallback)

    def test_c80_full_handler_span_closes_tail_and_relocated_abis(self) -> None:
        root = firmware_path()
        cases = (
            ("KTFT_X3500_verX3p56.73.0_riffdump_clean.bin", RAM_5000, 0x188),
            ("SXS1V306_memory.bin", RAM_5100, 0x1B6),
            ("SXS2V309_memory.bin", RAM_5100, 0x1B6),
            ("incoming-20260814/LG-KP8500.bin", RAM_5100, 0x1B6),
        )
        for name, ram, size in cases:
            image = (root / name).read_bytes()
            result = find_rex_static_controller_callback_candidate(image, **ram)
            assert result is not None
            self.assertTrue(result["accepted"])
            self.assertEqual(result["handler_validation_size"], size)
            self.assertEqual(result["promotion"], "temporary-evidence-gated")
            self.assertEqual(result["group_row_size"], 10)
            h = result["handler_file_offset"]
            tail_call = h + (0x162 if size == 0x188 else 0x190)
            port_load = h + (0x16C if size == 0x188 else 0x19A)
            word = struct.unpack_from("<H", image, port_load)[0]
            pool = ((port_load + 4) & ~3) + (word & 255) * 4
            mutations = {
                "tail-opcode": (h + size - 2, b"\x70\x47"),
                "erased-bl-outside": (tail_call, _bl(tail_call, -2)),
                "erased-bl-wrong-abi": (tail_call, _bl(tail_call, 0)),
                "late-port-literal": (pool, struct.pack("<I", 0x03000C84)),
            }
            for label, (offset, replacement) in mutations.items():
                with self.subTest(firmware=name, mutation=label):
                    changed = bytearray(image)
                    changed[offset:offset + len(replacement)] = replacement
                    rejected = find_rex_static_controller_callback_candidate(changed, **ram)
                    self.assertTrue(rejected is None or not rejected["accepted"])

            if size == 0x1B6:
                optional = thumb_bl_target(image, h + 0x164)
                assert optional is not None
                if image[optional:optional + 2] != b"\x70\x47":
                    for label, offset, replacement in (
                        ("optional-body", optional + 0x7A, b"\x70\x47"),
                        ("optional-call-outside", optional + 0x36, _bl(optional + 0x36, -2)),
                        ("optional-call-different", optional + 0x36, _bl(optional + 0x36, 0)),
                        ("optional-RAM-literal", ((optional + 4) & ~3) + 0x7C,
                         struct.pack("<I", 0x03000C80)),
                    ):
                        with self.subTest(firmware=name, mutation=label):
                            changed = bytearray(image)
                            changed[offset:offset + len(replacement)] = replacement
                            rejected = find_rex_static_controller_callback_candidate(changed, **ram)
                            self.assertTrue(rejected is None or not rejected["accepted"])

            lock_sites = (0x14A, 0x162) if size == 0x188 else (0x178, 0x190)
            lock = thumb_bl_target(image, h + lock_sites[0])
            assert lock is not None
            veneer = image[lock:lock + 12] == bytes.fromhex("7847c04600c09fe51cff2fe1")
            helper = struct.unpack_from("<I", image, lock + 12)[0] & ~1 if veneer else lock
            destination = 0x6B0002 if size == 0x188 else (len(image) - 0x100 & ~3) + 2
            for label in (("misaligned-cpsr", "misaligned-arm-veneer") if veneer else ("misaligned-cpsr",)):
                with self.subTest(firmware=name, mutation=label):
                    changed = bytearray(image)
                    source, length = (lock, 16) if label == "misaligned-arm-veneer" else (helper, 24)
                    changed[destination:destination + length] = image[source:source + length]
                    for delta in lock_sites:
                        changed[h + delta:h + delta + 4] = _bl(h + delta, destination)
                    rejected = find_rex_static_controller_callback_candidate(changed, **ram)
                    self.assertTrue(rejected is None or not rejected["accepted"])

    def test_copied_vector_names_the_live_wrapper(self) -> None:
        image, offsets = _candidate_image()
        spare = 0x200
        self.assertFalse(any(image[spare:spare + 0x34]))
        image[spare:spare + 0x34] = image[offsets["wrapper"]:offsets["wrapper"] + 0x34]
        result = find_rex_static_controller_callback_candidate(image, **RAM_5000)
        self.assertTrue(result["accepted"])
        self.assertEqual(result["wrapper_file_offset"], offsets["wrapper"])

    def test_closed_static_candidate_accepts_and_mutations_reject(self) -> None:
        image, offsets = _candidate_image()
        result = find_rex_static_controller_callback_candidate(
            image, **RAM_5000
        )
        self.assertIsNotNone(result)
        assert result is not None
        self.assertEqual(result["handler_file_offset"], offsets["handler"])
        self.assertEqual(result["registrar_file_offset"], offsets["registrar"])
        self.assertEqual(result["callback_file_offset"], offsets["callback"])
        self.assertEqual(result["timer_advance_file_offset"], offsets["advance"])
        self.assertEqual(result["wrapper_file_offset"], offsets["wrapper"])
        self.assertEqual(result["handler_slot"], offsets["handler_slot"])
        self.assertEqual(result["handler_setter_file_offset"], offsets["setter"])
        self.assertEqual(result["handler_registration_file_offset"], offsets["handler_registration"])
        self.assertEqual(result["callback_slot"], 0x01004368)
        self.assertEqual(result["clear_banks"], (0x03000C80, 0x03000C84))
        self.assertEqual(result["controller_write_banks"], (0x03000C94, 0x03000C98))
        self.assertEqual(result["controller_aperture"], (0x03000C80, 0x03000C9A))
        self.assertEqual(result["callback_delta"], 5)
        self.assertEqual(result["callback_validation_size"], 68)
        self.assertEqual(result["callback_validation_shape"], (21, 25))
        self.assertEqual(result["wrapper_validation_size"], 0x34)
        self.assertEqual(result["handler_validation_size"], 0x100)
        self.assertTrue(result["accepted"])
        self.assertFalse(result["active"])
        self.assertEqual(
            result["controller_class"],
            "legacy-c80-index1e-delta5-controller-candidate-v1",
        )
        self.assertIn("static topology only", result["semantic_limit"])

        missing_copy = bytearray(image)
        missing_copy[0x1100:0x1110] = b"\0" * 16
        self.assertEqual(
            find_rex_static_controller_callback_candidate(
                missing_copy, **RAM_5000
            )["reject_reason"],
            "copied-vector-route-not-closed",
        )
        wrong_wrapper = bytearray(image)
        struct.pack_into("<I", wrong_wrapper, 0x1200,
                         _arm_b(0x01000000, 0x200))
        self.assertEqual(
            find_rex_static_controller_callback_candidate(
                wrong_wrapper, **RAM_5000
            )["reject_reason"],
            "copied-vector-wrapper-mismatch",
        )

        unaligned = bytearray(image)
        duplicate = offsets["wrapper"] + 0x81
        struct.pack_into("<4I", unaligned, duplicate, 0xE24EE004,
                         0xE92D540F, 0xE14F0000, 0xE92D0001)
        struct.pack_into("<I", unaligned, duplicate + 0x28, 0xE59F3000)
        struct.pack_into("<I", unaligned, duplicate + 0x30,
                         offsets["handler_slot"])
        self.assertTrue(find_rex_static_controller_callback_candidate(
            unaligned, **RAM_5000)["accepted"])

        mutations = (
                (0x18, 0, 4),
                (offsets["seed"] + 8, 0x100, 4),
                (offsets["handler"] + 28, 0, 2),
                (offsets["handler"] + 0x92, 0, 2),
                (offsets["wrapper"] + 0x30, 0, 4),
                (offsets["handler_registration"], 0, 2),
                (offsets["registration"], 0, 2),
                (offsets["callback"] + 0x28, 0, 2),
                (offsets["advance"] + 24, 0, 2))
        for index, (offset, value, width) in enumerate(mutations):
            changed = bytearray(image)
            struct.pack_into("<I" if width == 4 else "<H", changed, offset, value)
            rejected = find_rex_static_controller_callback_candidate(
                changed, **RAM_5000
            )
            if index == 1:  # No exact C80 seed remains, so no telemetry class.
                self.assertIsNone(rejected)
                continue
            self.assertIsNotNone(rejected)
            assert rejected is not None
            self.assertFalse(rejected["accepted"])
            self.assertIn("reject_reason", rejected)

        self.assertIsNone(find_rex_static_controller_callback_candidate(
            bytearray(0x200), **RAM_5000
        ))

    def test_detection_keeps_candidate_inactive_and_reports_rejection(self) -> None:
        accepted = {
            "signature": "static-c80-controller-callback-v1",
            "accepted": True,
            "active": False,
            "semantic_limit": "static topology only",
        }
        rejected = {
            **accepted,
            "accepted": False,
            "reject_reason": "two-bank-handler-not-closed",
        }
        with tempfile.TemporaryDirectory() as directory:
            firmware = Path(directory) / "firmware.bin"
            firmware.write_bytes(b"\xff" * 0x100)
            for candidate, note in (
                    (accepted, "native pending, IRQ, and idle remain unproven"),
                    (rejected, "two-bank-handler-not-closed")):
                with patch(
                    "msm5xxx_emulator.detection.devices.rex.capture."
                    "find_rex_static_controller_callback_candidate",
                    return_value=candidate,
                ):
                    config = detect(firmware)
                self.assertIs(config.rex_static_controller_candidate, candidate)
                self.assertFalse(config.rex_static_controller_candidate["active"])
                self.assertIn(note, " ".join(config.detection_notes))
                if candidate["accepted"]:
                    self.assertFalse(
                        config.rex_static_controller_experimental
                    )
                    self.assertIsNone(config.rex_tick_address)
                    self.assertEqual((
                        config.rex_irq_wrapper_address,
                        config.rex_irq_handler_address,
                        config.rex_irq_handler_slot,
                        config.rex_irq_callback_slot,
                        config.rex_irq_status_address,
                        config.rex_irq_enable_address,
                        config.rex_irq_arm_address,
                        config.rex_irq_mask,
                    ), (None, None, None, None, None, None, None, 0))
