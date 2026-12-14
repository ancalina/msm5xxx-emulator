from test_qemu_input_transport import *
from test_qemu_input_transport import _thumb_bl_bytes, _complete_byte_gpio_fixture, _assert_byte_gpio_owners_return


class QEMUInputTransportTests(InputProfile, unittest.TestCase):
    def test_uart_csr_write_does_not_leak_into_sr_readback(self) -> None:
        source = read_native_source(NATIVE / "msm5xxx-poc.c")
        start = source.index("static uint64_t msm5xxx_poc_ready_status_read")
        end = source.index("\nstatic ", start + 1)
        read_body = source[start:end]
        uart_start = read_body.index("if (s->ready_uart_rx_empty_enabled")
        uart_end = read_body.index("return MSM5XXX_POC_UART_SR_IDLE;", uart_start)
        uart_body = read_body[uart_start:uart_end + len("return MSM5XXX_POC_UART_SR_IDLE;")]

        self.assertIn("#define MSM5XXX_POC_UART_SR_IDLE 0x0c", source)
        self.assertIn("return MSM5XXX_POC_UART_SR_IDLE;", uart_body)
        self.assertNotIn("ready_status_backing", uart_body)


    def test_sbi_property_keeps_legacy_and_closes_bootstrap_only(self) -> None:
        profile = {
            "signature": "thumb-sbi-bootstrap-only-v1",
            "admission": "temporary-evidence-gated",
            "accepted": True,
            "base_address": 0x03000780,
            "bootstrap": [
                [0, 1, 0x45], [0, 1, 0xC5], [4, 2, 0x085F],
                [0x0C, 2, 0x041F], [0x10, 1, 0], [0x10, 1, 1],
            ],
            "validation": [[0, 2, None], [0x0C, 2, 0x0900], [0, 2, None]],
            "entries": [0x580],
        }
        legacy = SimpleNamespace(
            chipset="MSM5000", board_adc_reader_address=0x4050,
            sbi_bootstrap_profile=profile,
        )
        self.assertEqual(MODULE.qemu_sbi_property(legacy), ("sbi=on", None))
        bootstrap_only = SimpleNamespace(
            chipset="MSM5000", board_adc_reader_address=None,
            sbi_bootstrap_profile=profile,
        )
        self.assertEqual(MODULE.qemu_sbi_property(bootstrap_only), (
            "sbi=on,sbi-bootstrap-only=on", None,
        ))
        bootstrap_only.sbi_bootstrap_profile = {**profile, "entries": [0x581]}
        self.assertEqual(MODULE.qemu_sbi_property(bootstrap_only),
                         (None, "malformed-entries"))
        bootstrap_only.sbi_bootstrap_profile = profile
        for chipset in ("MSM5100", "MSM5xxx"):
            bootstrap_only.chipset = chipset
            self.assertEqual(MODULE.qemu_sbi_property(bootstrap_only), (
                "sbi=on,sbi-bootstrap-only=on", None,
            ))
            self.assertEqual(bootstrap_only.chipset, chipset)
        bootstrap_only.board_adc_reader_address = 0x4050
        bootstrap_only.sbi_bootstrap_profile = None
        self.assertEqual(MODULE.qemu_sbi_property(bootstrap_only), (None, None))
        bootstrap_only.sbi_bootstrap_profile = {
            **profile, "bootstrap": [[0, True, 0x45], *profile["bootstrap"][1:]],
        }
        self.assertEqual(MODULE.qemu_sbi_property(bootstrap_only),
                         (None, "malformed-contract"))
        bootstrap_only.sbi_bootstrap_profile = {**profile, "base_address": float(0x03000780)}
        self.assertEqual(MODULE.qemu_sbi_property(bootstrap_only),
                         (None, "malformed-contract"))
        bootstrap_only.sbi_bootstrap_profile = {**profile, "accepted": False}
        self.assertEqual(MODULE.qemu_sbi_property(bootstrap_only),
                         (None, "unsupported-contract"))


    def test_sbi_raw_input_is_source_scoped_and_preserves_bootstrap_fallback(self) -> None:
        from msm5xxx_emulator.detection.devices.sbi.bootstrap import (SBI_BOOTSTRAP, SBI_BOOTSTRAP_VALIDATION)
        raw = dict(signature="thumb-sbi-raw-sample-086a-v1",
                   admission="temporary-evidence-gated", accepted=True,
                   policy="configured-virtual-raw-byte-uncalibrated",
                   base_address=0x03000780, control=0x086A,
                   clock_values=[0x4A, 0xCA],
                   request_prefix=0x0A80, read_command=0x8B00,
                   selector_mask=0x60, source_selector=0x40, selector_value=0x40,
                   entry=0x100, read_pc=0x186, entries=[0x100])
        base = dict(signature="thumb-sbi-bootstrap-only-v1",
                    admission="temporary-evidence-gated", accepted=True,
                    base_address=0x03000780, entries=[0x20],
                    bootstrap=[list(row) for row in SBI_BOOTSTRAP],
                    validation=[list(row) for row in SBI_BOOTSTRAP_VALIDATION])
        config = SimpleNamespace(chipset="MSM5xxx", confidence="unknown",
                                 board_adc_reader_address=None, board_adc_value=194,
                                 flash_size=0x400, load_address=0,
                                 sbi_bootstrap_profile={**base, "raw_input": raw})
        self.assertEqual(MODULE.qemu_sbi_property(config),
                         ("sbi=on,sbi-raw-input-profile=186:60:40", None))
        self.assertEqual((config.chipset, config.confidence), ("MSM5xxx", "unknown"))
        for field, value in (("accepted", False), ("policy", "physical-voltage"),
                             ("control", 0x085F), ("selector_mask", True),
                             ("source_selector", False), ("selector_value", 0x20),
                             ("read_pc", True),
                             ("entries", [True])):
            config.sbi_bootstrap_profile = {**base, "raw_input": {**raw, field: value}}
            prop, reject = MODULE.qemu_sbi_property(config)
            self.assertEqual(prop, "sbi=on,sbi-bootstrap-only=on")
            self.assertTrue(reject.startswith("raw-input-"))
        config.sbi_bootstrap_profile = {**base, "raw_input": {**raw, "read_pc": 0x188}}
        self.assertEqual(MODULE.qemu_sbi_property(config),
                         ("sbi=on,sbi-raw-input-profile=188:60:40", None))
        for value in (None, (0x4A, 0xCA), [0x4A, 0xCB], [float(0x4A), 0xCA]):
            config.sbi_bootstrap_profile = {**base, "raw_input": {**raw, "clock_values": value}}
            self.assertEqual(MODULE.qemu_sbi_property(config),
                             ("sbi=on,sbi-raw-input-profile=186:60:40", None))
        config.sbi_bootstrap_profile = {**base, "raw_input": raw}
        config.load_address = 0x800000
        self.assertEqual(MODULE.qemu_sbi_property(config),
                         ("sbi=on,sbi-bootstrap-only=on", "raw-input-unverified-code-layout"))
        config.load_address = 0
        config.board_adc_value = None
        self.assertEqual(MODULE.qemu_sbi_property(config),
                         ("sbi=on,sbi-bootstrap-only=on", "raw-input-byte-unavailable"))
        config.chipset = "MSM5000"
        config.board_adc_reader_address = 0x4050
        self.assertEqual(MODULE.qemu_sbi_property(config), ("sbi=on", None))


    def test_dmd_5500_bridge_requires_exact_static_and_runtime_class(
            self) -> None:
        routine = bytearray(b"\xff" * 0x54)
        for offset, value in {
                0: bytes.fromhex("b0b50020"),
                4: bytes.fromhex("00f000f8"),
                8: bytes.fromhex("002803d10c480088"),
                16: bytes.fromhex("6c2803d00020b0bc08bc1847094800248480"),
                34: bytes.fromhex("00f000f8"),
                38: bytes.fromhex("084f084d02e0381c"),
                46: bytes.fromhex("00f000f8"),
                50: bytes.fromhex("e889064b9842f8d1ec810120eae7"),
                64: DMD_DOWNLOAD_5500_LITERALS,
        }.items():
            routine[offset:offset + len(value)] = value
        image = bytearray(b"\xff" * 0x400)
        image[0x100:0x154] = routine
        image[0x300:0x310] = b"dmddown_5500.c\0"
        config = SimpleNamespace(
            chipset="MSM5500", dmd_download_address=0x100,
            load_address=0, flash_size=len(image),
        )

        self.assertEqual(
            MODULE.qemu_dmd_5500_property(bytes(image), config),
            ("dmd-5500=100:6c", None),
        )
        config.dmd_download_address += 2
        self.assertEqual(
            MODULE.qemu_dmd_5500_property(bytes(image), config),
            (None, "address-mismatch"),
        )
        config.dmd_download_address -= 2
        config.chipset = "MSM5100"
        self.assertEqual(
            MODULE.qemu_dmd_5500_property(bytes(image), config),
            (None, "unsupported-chipset"),
        )
        image[0x100 + 17] ^= 1
        self.assertEqual(
            MODULE.qemu_dmd_5500_property(bytes(image), config),
            (None, None),
        )

        source = read_native_source(NATIVE / "msm5xxx-poc.c")
        self.assertIn("qemu_in_vcpu_thread()", source)
        self.assertIn("s->dmd_5500_moved ? 0x36 : 0x20", source)
        self.assertIn("old == UINT16_MAX", source)
        self.assertIn("!s->dmd_5500_pending", source)
        self.assertIn("s->dmd_5500_moved ? 0x48 : 0x32", source)


    def test_dmd_5500_diagnostic_reader(self) -> None:
        routine = bytearray.fromhex(
            "b0b5002000f098fa00230028164908d00888032804dc002200211448bff0fcf9"
            "0ce013480288642a0cd00988032905dc01880e4864222430bff0eef90020b0bc"
            "08bc18470b481c1c838000f083fa0a4f0a4d02e0381c6ef67dfae889084b9842"
            "f8d1ec810120eae7d0c12001acae4000")
        routine += DMD_DOWNLOAD_5500_LITERALS
        image = bytearray(b"\xff" * 0x400)
        image[0x100:0x100 + len(routine)] = routine
        for offset in (4, 0x1c, 0x38, 0x4a, 0x56):
            site = 0x100 + offset
            delta = 0x300 - site - 4
            struct.pack_into("<2H", image, site, 0xf000 | (delta >> 12 & 0x7ff),
                             0xf800 | (delta >> 1 & 0x7ff))
        config = SimpleNamespace(chipset="MSM5500", dmd_download_address=0x100,
                                 load_address=0, flash_size=len(image))
        self.assertEqual(MODULE.qemu_dmd_5500_property(bytes(image), config),
                         ("dmd-5500=100:64:1", None))
        for offset in (0x48, 0x5a, 0x60, 0x70):
            damaged = bytearray(image)
            damaged[0x100 + offset] ^= 1
            self.assertEqual(MODULE.qemu_dmd_5500_property(bytes(damaged), config),
                             (None, None))


    def test_dmd_5500_moved_register_reader(self) -> None:
        routine = bytearray(0x70)
        for offset, value in {
            0: "b0b50020", 8: "0023002803d000220021114807e011480188",
            0x1b: "2909d001880d48", 0x23: "222830",
            0x2a: "0020b0bc08bc18470b481c1c4383", 0x3c: "094f0a4d02e0381c",
            0x48: "e88b084b9842f8d1ec830120eae7",
            0x5c: "00000e0320010f0388130000c0010e03ffff0000",
        }.items():
            data = bytes.fromhex(value)
            routine[offset:offset + len(data)] = data
        image = bytearray(0x400)
        image[0x100:0x170] = routine
        for offset in (4, 0x26, 0x38, 0x44):
            struct.pack_into("<2H", image, 0x100 + offset, 0xf000, 0xf800)
        config = SimpleNamespace(chipset="MSM5500", dmd_download_address=0x100,
                                 load_address=0, flash_size=len(image))
        self.assertEqual(MODULE.qemu_dmd_5500_property(bytes(image), config),
                         ("dmd-5500=100:0:2", None))
        for offset in (4, 0x36, 0x48, 0x60):
            damaged = bytearray(image)
            damaged[0x100 + offset + 1] ^= 0x80
            self.assertEqual(MODULE.qemu_dmd_5500_property(bytes(damaged), config),
                             (None, None))


    def test_qemu_sbi_adc_status_poll_preserves_completed_phase(self) -> None:
        source = read_native_source(NATIVE / "msm5xxx-poc.c")
        read_start = source.index("static uint64_t msm5xxx_poc_sbi_read")
        read_end = source.index("\nstatic ", read_start + 1)
        read_body = source[read_start:read_end]
        self.assertIn("s->sbi_board_adc_phase != 5 &&", read_body)
        self.assertIn("s->sbi_board_adc_phase != 7 &&", read_body)
        self.assertIn("s->sbi_board_adc_phase != 9", read_body)

        write_start = source.index("static void msm5xxx_poc_sbi_write")
        write_end = source.index("\nstatic ", write_start + 1)
        write_body = source[write_start:write_end]
        self.assertIn("(value & 0xff80) == 0x0a80", write_body)
        self.assertIn("s->sbi_board_adc_selector = value;", write_body)
        self.assertIn(
            "value == (s->sbi_board_adc_selector & ~0x0080)", write_body,
        )
        self.assertNotIn("value == 0x0ada", write_body)
        self.assertNotIn("value == 0x0a5a", write_body)


    def test_legacy_dmd_loader_patch_preserves_call_contract(self) -> None:
        load = 0x1000
        entry = load + 0x100
        completion = 0x01001020
        control = 0x03000050
        dmd = 0x030007E0
        filename = load + 0x600
        image = bytearray(b"\xff" * 0x1000)
        signature = MODULE.DMD_DOWNLOAD_SIGNATURE
        image[0x100:0x100 + len(signature)] = signature
        image[0x100 + 0xD4:0x100 + 0xD6] = b"\x06\x49"
        MODULE.struct.pack_into(
            "<4I", image, 0x100 + 0xE0,
            completion, control, 0, dmd,
        )
        MODULE.struct.pack_into("<I", image, 0x100 + 0xF0, filename)
        image[0x600:0x60C] = b"dmddown_510"
        config = SimpleNamespace(
            dmd_download_address=entry, load_address=load,
            flash_size=len(image), ram_base=0x01000000, ram_size=0x2000,
        )

        result = MODULE.legacy_dmd_loader_patch(bytes(image), config)
        self.assertIsNotNone(result)
        offset, patch = result
        self.assertEqual((offset, len(patch)), (0x100, 52))

        # The generated Thumb stub is passed to the native loader unchanged.
        self.assertEqual(struct.unpack_from('<6I', patch, 28),
                         (completion, 2, control, 1, dmd, 0))
        self.assertEqual(patch[:2], bytes.fromhex('06b4'))  # preserve r1/r2
        self.assertEqual(patch[22:28], bytes.fromhex('06bc03487047'))
        image[0x600] = 0
        self.assertIsNone(
            MODULE.legacy_dmd_loader_patch(bytes(image), config)
        )
        image[0x600] = ord("d")
        self.assertIsNone(MODULE.legacy_dmd_loader_patch(
            bytes(image), config, 0x100 + len(patch) - 1
        ))


