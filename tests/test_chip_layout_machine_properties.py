import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from msm5xxx_emulator.detection import registry
from msm5xxx_emulator.detection.chip_layout import (
    BlockLayout, ChipLayout, Evidence, _FOUND_KEYS, _add_access_evidence,
    chip_layout,
)
from msm5xxx_emulator.detection.register_access import RegisterAccess


class ChipLayoutMachinePropertiesTests(unittest.TestCase):
    @staticmethod
    def _image(*addresses: int) -> bytes:
        body = bytearray()
        for address in addresses:
            body += struct.pack("<HH", 0x4800, 0x6800) + struct.pack("<I", address)
        return bytes(body)

    def test_unknown_and_missing_layouts_emit_nothing(self) -> None:
        self.assertEqual(registry.block_machine_properties(b"", None), [])
        self.assertEqual(
            registry.block_machine_properties(b"", SimpleNamespace(chip_layout=None)),
            [],
        )
        unknown = chip_layout(bytes(16))
        self.assertEqual(
            registry.block_machine_properties(b"", SimpleNamespace(chip_layout=unknown)),
            [],
        )

    def test_known_family_and_blocks_emit_machine_options_and_omit_unknowns(self) -> None:
        image = self._image(0x03000f14, 0x03000c80, 0x04800020, 0x03000660, 0x03000780)
        cfg = SimpleNamespace(chip_layout=chip_layout(image))
        props = registry.block_machine_properties(image, cfg)
        self.assertEqual(
            props,
            [
                "chip-family=MSM5100-style",
                "chip-layout-uart=f0c:03000f0c",
                "chip-layout-irq=c80:03000c80",
                "chip-layout-timer=pause:04800020",
                "chip-layout-gpio=660:03000660",
                "chip-layout-sbi=780:03000780",
            ],
        )

    def test_chip_layout_uart_and_variant_without_base_are_encoded(self) -> None:
        unknown = BlockLayout("unknown", None, "unknown", ())
        layout = ChipLayout(
            family="unknown",
            uart=BlockLayout("b0c", 0x03000b0c, "medium", ()),
            irq=unknown,
            timer=unknown,
            gpio=unknown,
            sbi=unknown,
            watchdog=BlockLayout("wdog-v1", None, "medium", ()),
            confidence="unknown",
            evidence=(),
        )
        props = registry.block_machine_properties(b"", SimpleNamespace(chip_layout=layout))
        self.assertEqual(
            props,
            ["chip-layout-uart=b0c:03000b0c", "chip-layout-watchdog=wdog-v1"],
        )

    def test_secondary_uart_is_selected_by_status_register_access(self) -> None:
        image = self._image(0x03000f14, 0x03000e94, 0x03000c80)
        layout = chip_layout(image)
        self.assertEqual((layout.uart.variant, layout.uart.base),
                         ("f0c", 0x03000f0c))
        self.assertEqual((layout.uart_secondary.variant, layout.uart_secondary.base),
                         ("e8c", 0x03000e8c))
        self.assertEqual(
            registry.block_machine_properties(image, SimpleNamespace(chip_layout=layout)),
            [
                "chip-family=MSM5100-style",
                "chip-layout-uart=f0c:03000f0c",
                "chip-layout-uart-secondary=e8c:03000e8c",
                "chip-layout-irq=c80:03000c80",
            ],
        )

    def test_secondary_uart_access_is_kept_alongside_primary_uart(self) -> None:
        found = {name: {} for name in _FOUND_KEYS}
        found["uart"][("f0c", 0x03000f0c)] = Evidence(0x03000f14, 0, None)
        access = RegisterAccess(0, "thumb", 0x03000e94, 1, "read")

        _add_access_evidence(found, (access,))

        self.assertIn(("e8c", 0x03000e8c), found["uart"])

    def test_native_chip_layout_parsers(self) -> None:
        core = Path(__file__).resolve().parents[1] / "native/qemu"
        harness = r'''#include "msm5xxx-poc-blocks.h"
#include <assert.h>
#include <string.h>

int main(void)
{
    MSM5xxxPOCChipLayout layout;
    memset(&layout, 0, sizeof(layout));

    assert(msm5xxx_poc_chip_layout_parse_family("MSM5100-style", &layout) == NULL);
    assert(layout.has_family && strcmp(layout.family, "MSM5100-style") == 0);
    assert(msm5xxx_poc_chip_layout_parse_family("", &layout) == NULL);
    assert(!layout.has_family && layout.family[0] == '\0');
    assert(msm5xxx_poc_chip_layout_parse_family("unknown", &layout) != NULL);
    assert(msm5xxx_poc_chip_layout_parse_family("bad,comma", &layout) != NULL);

    assert(msm5xxx_poc_chip_layout_parse_block("b0c:03000b0c", &layout.uart) == NULL);
    assert(layout.uart.present && strcmp(layout.uart.variant, "b0c") == 0);
    assert(layout.uart.has_base && layout.uart.base == 0x03000b0cu);

    assert(msm5xxx_poc_chip_layout_parse_block("e8c:03000e8c", &layout.uart_secondary) == NULL);
    assert(layout.uart_secondary.present && layout.uart_secondary.has_base &&
           strcmp(layout.uart_secondary.variant, "e8c") == 0 &&
           layout.uart_secondary.base == 0x03000e8cu);

    assert(msm5xxx_poc_chip_layout_parse_block("wdog-v1", &layout.watchdog) == NULL);
    assert(layout.watchdog.present && strcmp(layout.watchdog.variant, "wdog-v1") == 0);
    assert(!layout.watchdog.has_base && layout.watchdog.base == 0);

    assert(msm5xxx_poc_chip_layout_parse_block("f0c:0x03000f0c", &layout.uart) == NULL);
    assert(layout.uart.base == 0x03000f0cu);

    /* Reject malformed inputs without clobbering existing parsed state. */
    assert(msm5xxx_poc_chip_layout_parse_block("unknown:030007ac", &layout.uart) != NULL);
    assert(msm5xxx_poc_chip_layout_parse_block("f0c:zzzz", &layout.uart) != NULL);
    assert(msm5xxx_poc_chip_layout_parse_block("f0c:", &layout.uart) != NULL);
    assert(msm5xxx_poc_chip_layout_parse_block("f0c:100000000", &layout.uart) != NULL);
    assert(msm5xxx_poc_chip_layout_parse_block(":03000f0c", &layout.uart) != NULL);
    assert(layout.uart.present && strcmp(layout.uart.variant, "f0c") == 0 &&
           layout.uart.base == 0x03000f0cu);

    assert(msm5xxx_poc_chip_layout_parse_block("", &layout.uart) == NULL);
    assert(!layout.uart.present && !layout.uart.has_base && layout.uart.base == 0);
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "harness.c"
            binary = Path(tmp) / "harness"
            source.write_text(harness)
            subprocess.run(
                [
                    "cc", "-std=gnu11", "-Wall", "-Werror", "-I", str(core),
                    str(source), str(core / "msm5xxx-poc-blocks.c"), "-o", str(binary),
                ],
                check=True,
            )
            subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    unittest.main()
