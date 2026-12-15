"""Optional real-QEMU synthetic tests for overlay bank and chip layout options."""
from __future__ import annotations

from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import tempfile
import time
import unittest


QEMU_ENV = "MSM5XXX_TEST_QEMU"
MSM_BASE = 0x03000000
DEMO_BASE = MSM_BASE + 0x7B4
DEMO_END = DEMO_BASE + 3


def _build_arm_demo_rom() -> bytes:
    """Synthetic ARMv4T ROM: read/write 0x030007b4..0x030007b5 then halt in loop."""
    words = [
        0xE59F001C,  # 0x00: ldr r0, [pc, #0x1c]  -> 0x030007b4 (literal at 0x24)
        0xE5D01000,  # 0x04: ldrb r1, [r0]        -> reads[0]=1
        0xE3A0205A,  # 0x08: mov r2, #0x5a
        0xE5C02000,  # 0x0c: strb r2, [r0]        -> writes[0]=1
        0xE3A0203C,  # 0x10: mov r2, #0x3c
        0xE5C02001,  # 0x14: strb r2, [r0, #1]    -> writes[1]=1
        0xE1D030B0,  # 0x18: ldrh r3, [r0]        -> reads[0]=2, r3=0x3c5a
        0xE5803010,  # 0x1c: str r3, [r0, #0x10]  -> store readback to 0x030007c4
        0xEAFFFFFE,  # 0x20: b .
        DEMO_BASE,   # 0x24: literal 0x030007b4
    ]
    return struct.pack(f"<{len(words)}I", *words)


@unittest.skipUnless(os.environ.get(QEMU_ENV), "native QEMU not selected")
class BankOverlayQEMUTests(unittest.TestCase):
    @contextmanager
    def _session(self, machine_options: str = "", extra_args: tuple[str, ...] = ()):
        native = Path(os.environ[QEMU_ENV]).resolve(strict=True)
        temporary = tempfile.TemporaryDirectory(prefix="bank-overlay-qemu-")
        root = Path(temporary.name)
        qmp_path = root / "qmp.sock"
        machine = "msm5xxx-poc" + ("," + machine_options if machine_options else "")
        command = [
            str(native), "-M", machine, "-cpu", "ti925t", "-m", "32M",
            "-S", "-display", "none", "-serial", "none", "-monitor", "none",
            *extra_args,
            "-qmp", f"unix:{qmp_path},server=on,wait=off",
        ]
        process = subprocess.Popen(command, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.PIPE, text=True)
        connection = None
        reader = None
        try:
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                try:
                    connection = socket.socket(socket.AF_UNIX)
                    connection.settimeout(2)
                    connection.connect(str(qmp_path))
                    break
                except OSError:
                    if connection is not None:
                        connection.close()
                    connection = None
                    if process.poll() is not None:
                        detail = process.stderr.read() if process.stderr else ""
                        self.fail(f"QEMU exited during startup: {detail}")
                    time.sleep(0.05)
            if connection is None:
                self.fail("QMP socket did not become available")
            reader = connection.makefile("r", encoding="utf-8", newline="\n")
            greeting = json.loads(reader.readline())
            self.assertIn("QMP", greeting)
            self._qmp(connection, reader, "qmp_capabilities")
            yield process, connection, reader
        finally:
            if connection is not None and reader is not None:
                try:
                    self._qmp(connection, reader, "quit")
                except (OSError, EOFError, ValueError, AssertionError, TimeoutError):
                    pass
            if process.poll() is None:
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.terminate()
                    process.wait(timeout=10)
            if reader is not None:
                reader.close()
            if connection is not None:
                connection.close()
            if process.stderr is not None:
                process.stderr.close()
            temporary.cleanup()

    @staticmethod
    def _qmp(connection, reader, execute, arguments=None):
        request_id = int(time.monotonic_ns() & 0x7FFFFFFF)
        request = {"execute": execute, "id": request_id}
        if arguments is not None:
            request["arguments"] = arguments
        connection.sendall((json.dumps(request) + "\r\n").encode("utf-8"))
        while True:
            line = reader.readline()
            if not line:
                raise EOFError("QMP closed before returning a reply")
            response = json.loads(line)
            if response.get("id") != request_id:
                continue
            if "error" in response:
                raise AssertionError(response["error"])
            return response.get("return")

    def _hmp(self, connection, reader, command: str) -> str:
        return self._qmp(connection, reader, "human-monitor-command",
                         {"command-line": command})

    def _qom_get(self, connection, reader, prop: str):
        return self._qmp(connection, reader, "qom-get",
                         {"path": "/machine", "property": prop})

    @staticmethod
    def _mtree_rows(output: str):
        rows = []
        mapped_tree = True
        pattern = re.compile(
            r"^\s*(?:0x)?([0-9a-fA-F]+)-(?:0x)?([0-9a-fA-F]+) "
            r"\(prio (-?\d+), ([^)]*)\): (.+)$")
        for line in output.splitlines():
            if line.startswith("address-space:"):
                mapped_tree = True
            elif line.startswith("memory-region:"):
                mapped_tree = False
            if not mapped_tree:
                continue
            match = pattern.match(line)
            if match:
                rows.append((int(match.group(1), 16), int(match.group(2), 16),
                             int(match.group(3)), match.group(4), match.group(5)))
        return rows

    def test_default_has_no_overlay_and_empty_summary(self) -> None:
        with self._session() as (_process, connection, reader):
            rows = self._mtree_rows(self._hmp(connection, reader, "info mtree"))
            self.assertFalse(any(name == "bank.uart-status-demo" for *_, name in rows))
            self.assertEqual(
                json.loads(self._qom_get(connection, reader, "chip-bank-access-summary")),
                [],
            )

    def test_demo_overlay_registers_falls_through_to_ram_and_counts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bank-overlay-rom-") as tmp:
            rom_path = Path(tmp) / "demo.bin"
            rom_path.write_bytes(_build_arm_demo_rom())
            extra = (
                "-icount", "shift=6,align=off,sleep=off",
                "-device", f"loader,file={rom_path},addr=0x0,force-raw=on",
            )
            with self._session("bank-uart-status-demo=on", extra_args=extra) as (
                _process, connection, reader
            ):
                rows = self._mtree_rows(self._hmp(connection, reader, "info mtree"))
                self.assertTrue(any(
                    start == DEMO_BASE and end == DEMO_END and prio == 5
                    and "i/o" in kind and name == "bank.uart-status-demo"
                    for start, end, prio, kind, name in rows
                ))
                self._qmp(connection, reader, "cont")
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    regs = self._hmp(connection, reader, "info registers")
                    if "R15=00000020" in regs:
                        break
                    time.sleep(0.05)
                self._qmp(connection, reader, "stop")

                summary = json.loads(
                    self._qom_get(connection, reader, "chip-bank-access-summary")
                )
                self.assertEqual(len(summary), 1)
                self.assertEqual(summary[0]["name"], "bank.uart-status-demo")
                self.assertEqual(summary[0]["base"], "0x030007b4")
                by_off = {entry["offset"]: entry for entry in summary[0]["registers"]}
                self.assertEqual(by_off["0x0"]["reads"], 2)
                self.assertEqual(by_off["0x0"]["writes"], 1)
                self.assertGreater(by_off["0x0"]["first_ns"], 0)
                self.assertEqual(by_off["0x0"]["last_value"], "0x3c5a")
                self.assertEqual(by_off["0x1"]["reads"], 0)
                self.assertEqual(by_off["0x1"]["writes"], 1)
                self.assertEqual(by_off["0x1"]["last_value"], "0x3c")
                self.assertGreater(by_off["0x1"]["first_ns"], by_off["0x0"]["first_ns"])

                # Confirm RAM readback written to untouched &s->msm RAM at 0x030007c4.
                mirror = self._hmp(connection, reader, "xp /1wx 0x030007c4")
                self.assertIn("0x00003c5a", mirror.lower())
                direct = self._hmp(connection, reader, "xp /1hx 0x030007b4")
                self.assertIn("0x3c5a", direct.lower())

    def test_demo_overlay_rejects_overlap_with_legacy_subregions(self) -> None:
        native = Path(os.environ[QEMU_ENV]).resolve(strict=True)
        cases = (
            ("bank-uart-status-demo=on,uart-console=30007ac", "msm5xxx-poc.uart-console"),
            ("bank-uart-status-demo=on,board-status-input=30007b4:1:1",
             "msm5xxx-poc.board-status-input"),
        )
        for options, expected_region in cases:
            with self.subTest(options=options):
                result = subprocess.run(
                    [
                        str(native), "-M", "msm5xxx-poc," + options,
                        "-cpu", "ti925t", "-m", "32M", "-S",
                        "-display", "none", "-serial", "none", "-monitor", "none",
                    ],
                    stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                    text=True, timeout=180,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("conflicts with existing region", result.stderr)
                self.assertIn(expected_region, result.stderr)

    def test_chip_layout_machine_options_parse_and_validate(self) -> None:
        options = (
            "chip-family=MSM5100-style,"
            "chip-layout-uart=f0c:03000f0c,"
            "chip-layout-irq=c80:03000c80,"
            "chip-layout-timer=pause:04800020,"
            "chip-layout-gpio=660:03000660,"
            "chip-layout-sbi=780:03000780"
        )
        with self._session(options) as (_process, connection, reader):
            self.assertEqual(self._qom_get(connection, reader, "chip-family"), "MSM5100-style")
            self.assertEqual(self._qom_get(connection, reader, "chip-layout-uart"), "f0c:03000f0c")
            self.assertEqual(self._qom_get(connection, reader, "chip-layout-irq"), "c80:03000c80")
            self.assertEqual(self._qom_get(connection, reader, "chip-layout-timer"), "pause:04800020")
            self.assertEqual(self._qom_get(connection, reader, "chip-layout-gpio"), "660:03000660")
            self.assertEqual(self._qom_get(connection, reader, "chip-layout-sbi"), "780:03000780")
            self.assertEqual(self._qom_get(connection, reader, "chip-layout-watchdog"), "")

        native = Path(os.environ[QEMU_ENV]).resolve(strict=True)
        bad = subprocess.run(
            [
                str(native), "-M", "msm5xxx-poc,chip-layout-uart=f0c:zzzz",
                "-cpu", "ti925t", "-m", "32M", "-S",
                "-display", "none", "-serial", "none", "-monitor", "none",
            ],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            text=True, timeout=180,
        )
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("chip-layout-uart", bad.stderr)


if __name__ == "__main__":
    unittest.main()
