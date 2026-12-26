"""Tests for per-layout chip register tables, generator, and bank API coverage."""
from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
TABLES_DIR = REPO_ROOT / "native" / "qemu" / "chip-tables"
NATIVE_QEMU_DIR = REPO_ROOT / "native" / "qemu"
GENERATOR = REPO_ROOT / "dev-tools" / "generate_chip_tables.py"
LAYOUTS = ("MSM5000-style", "MSM5100-style", "MSM5105-style", "MSM5500-style")
EXPECTED_COLUMNS = (
    "offset",
    "width",
    "block",
    "register_name",
    "access",
    "reset_value",
    "owner",
    "images",
    "reads",
    "writes",
    "accesses",
)
VALID_ACCESS = frozenset({"r", "w", "rw", "w1c", "unknown"})
MSM_BASE = 0x03000000


def _parse_tsv(path: Path) -> list[dict]:
    lines = path.read_text(encoding="utf-8").splitlines()
    data_lines = [line for line in lines if line and not line.startswith("#")]
    if not data_lines:
        raise AssertionError(f"Empty chip table: {path}")
    header = tuple(data_lines[0].split("\t"))
    if header != EXPECTED_COLUMNS:
        raise AssertionError(f"Unexpected header in {path}: {header!r}")
    rows = []
    for lineno, line in enumerate(data_lines[1:], start=2):
        parts = line.split("\t")
        if len(parts) != len(EXPECTED_COLUMNS):
            raise AssertionError(f"{path}:{lineno}: expected {len(EXPECTED_COLUMNS)} columns, got {len(parts)}")
        row = dict(zip(EXPECTED_COLUMNS, parts))
        offset = int(row["offset"], 16)
        width = int(row["width"])
        images = int(row["images"])
        reads = int(row["reads"])
        writes = int(row["writes"])
        accesses = int(row["accesses"])
        if width not in (1, 2, 4):
            raise AssertionError(f"{path}:{lineno}: invalid width {width}")
        if row["access"] not in VALID_ACCESS:
            raise AssertionError(f"{path}:{lineno}: invalid access {row['access']!r}")
        if any(not row[k] for k in ("block", "register_name", "reset_value", "owner")):
            raise AssertionError(f"{path}:{lineno}: empty required field")
        if images < 0 or reads < 0 or writes < 0 or accesses != reads + writes:
            raise AssertionError(f"{path}:{lineno}: inconsistent counts")
        if path.stem == "ebi-word":
            if not 0x0A000000 <= offset < offset + width <= 0x0A001000 or row["owner"] != "ebi":
                raise AssertionError(f"{path}:{lineno}: invalid EBI row")
        elif not ((0x03000000 <= offset and offset + width <= 0x04000000) or
                (0x04800000 <= offset and offset + width <= 0x04801000)):
            raise AssertionError(f"{path}:{lineno}: offset out of chip/ASB windows: {row['offset']}")
        rows.append({
            **row,
            "addr": offset,
            "width": width,
            "images": images,
            "reads": reads,
            "writes": writes,
            "accesses": accesses,
        })
    return rows


def _eval_c_uint_expr(expr: str, defines: dict[str, int]) -> int:
    token = expr.strip()
    if token in defines:
        return defines[token]
    m = re.fullmatch(r"UINT32_C\(([^)]+)\)", token)
    if m:
        return _eval_c_uint_expr(m.group(1), defines)
    if re.fullmatch(r"0x[0-9a-fA-F]+[uUlL]*", token):
        return int(token.rstrip("uUlL"), 16)
    if re.fullmatch(r"[0-9]+[uUlL]*", token):
        return int(token.rstrip("uUlL"), 10)
    raise ValueError(f"Unsupported C constant expression: {expr!r}")


def _extract_bank_api_ranges() -> list[tuple[str, str, int, int]]:
    """Find every MSM5xxxPOCBankRangeDesc passed to msm5xxx_poc_bank_register in native/qemu."""
    ranges: list[tuple[str, str, int, int]] = []
    define_rx = re.compile(r"^\s*#define\s+([A-Za-z_][A-Za-z0-9_]*)\s+(.+?)\s*$", re.M)
    call_rx = re.compile(r"msm5xxx_poc_bank_register\s*\(\s*[^,]+,\s*&\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)")

    for c_path in sorted(NATIVE_QEMU_DIR.glob("*.c")):
        text = c_path.read_text(encoding="utf-8")
        if "msm5xxx_poc_bank_register" not in text or c_path.name == "msm5xxx-poc-bank.c":
            continue
        defines: dict[str, int] = {}
        for name, val in define_rx.findall(text):
            try:
                defines[name] = _eval_c_uint_expr(val, defines)
            except ValueError:
                pass
        for var_name in call_rx.findall(text):
            desc_rx = re.compile(
                rf"\bMSM5xxxPOCBankRangeDesc\s+{re.escape(var_name)}\s*=\s*\{{([^}}]+)\}}",
                re.S,
            )
            m = desc_rx.search(text)
            if not m:
                raise AssertionError(f"Could not find descriptor {var_name} in {c_path.name}")
            body = m.group(1)
            off_m = re.search(r"\.offset\s*=\s*([^,\n]+)", body)
            size_m = re.search(r"\.size\s*=\s*([^,\n]+)", body)
            name_m = re.search(r'\.name\s*=\s*"([^"]+)"', body)
            if not (off_m and size_m and name_m):
                raise AssertionError(f"Incomplete descriptor {var_name} in {c_path.name}")
            offset = _eval_c_uint_expr(off_m.group(1), defines)
            size = _eval_c_uint_expr(size_m.group(1), defines)
            ranges.append((c_path.name, name_m.group(1), offset, size))
    return ranges


class ChipTablesTests(unittest.TestCase):
    def test_uart_status_aliases_have_register_file_owners(self) -> None:
        expected = {
            0x030007B4: "uart-sr-csr",
            0x030007C0: "uart-isr-imr",
            0x03000B14: "uart-sr-csr",
            0x03000E94: "uart-sr-csr",
            0x03000F14: "uart-sr-csr",
        }
        for layout in ("MSM5100-style", "MSM5500-style"):
            by_addr = {row["addr"]: row for row in _parse_tsv(TABLES_DIR / f"{layout}.tsv")}
            for addr, name in expected.items():
                with self.subTest(layout=layout, addr=f"{addr:08x}"):
                    self.assertEqual(by_addr[addr]["register_name"], name)
                    self.assertEqual(by_addr[addr]["owner"], "uart-register-file")

    def test_committed_tables_parse_and_have_no_overlapping_rows(self) -> None:
        for layout in (*LAYOUTS, "ebi-word"):
            path = TABLES_DIR / f"{layout}.tsv"
            self.assertTrue(path.is_file(), f"Missing table: {path}")
            rows = _parse_tsv(path)
            self.assertGreater(len(rows), 0)

            addrs = [r["addr"] for r in rows]
            self.assertEqual(addrs, sorted(addrs), f"{layout}: rows not sorted by offset")
            self.assertEqual(len(addrs), len(set(addrs)), f"{layout}: duplicate offset")

            for prev, cur in zip(rows, rows[1:]):
                self.assertLessEqual(
                    prev["addr"] + prev["width"],
                    cur["addr"],
                    f"{layout}: overlap between {prev['offset']} (w={prev['width']}) and {cur['offset']}",
                )

    def test_bank_api_ranges_appear_in_layout_tables(self) -> None:
        bank_ranges = _extract_bank_api_ranges()
        self.assertGreater(len(bank_ranges), 0, "Expected at least one bank API registration")
        tables = {layout: _parse_tsv(TABLES_DIR / f"{layout}.tsv") for layout in LAYOUTS}

        for src_name, range_name, offset, size in bank_ranges:
            start = MSM_BASE + offset
            end = start + size
            for layout, rows in tables.items():
                matching = [
                    r for r in rows
                    if r["addr"] < end and start < r["addr"] + r["width"]
                ]
                if range_name.startswith("packet-fifo."):
                    if layout == "MSM5000-style":
                        self.assertFalse(matching)
                        continue
                    self.assertEqual({row["owner"] for row in matching}, {"packet-fifo"})
                self.assertTrue(
                    matching,
                    f"Bank range {range_name} ({src_name}) [0x{start:08x}..0x{end:08x}) "
                    f"missing from {layout}.tsv",
                )
                self.assertTrue(
                    any(r["addr"] <= start < r["addr"] + r["width"] for r in matching),
                    f"Bank range {range_name} start 0x{start:08x} not covered in {layout}.tsv",
                )

    def test_generator_rebuilds_tables_and_resolves_overlaps(self) -> None:
        synthetic_atlas = {
            "summary": {"images": 2, "registers": 4},
            "registers": {
                "03000104": {
                    "images_by_family": {
                        "MSM5000-style": ["img1"],
                        "MSM5100-style": ["img2"],
                        "MSM5105-style": [],
                        "MSM5500-style": [],
                    },
                    "by_family": {
                        "MSM5000-style": {"read_count": 1, "write_count": 2, "widths": {"2": 3}},
                        "MSM5100-style": {"read_count": 2, "write_count": 0, "widths": {"2": 2}},
                    },
                },
                # Interior byte inside 0x03000104 (w=2): folded into parent row.
                "03000105": {
                    "images_by_family": {"MSM5100-style": ["img2", "img3"]},
                    "by_family": {
                        "MSM5100-style": {"read_count": 1, "write_count": 1, "widths": {"1": 2}},
                    },
                },
                # Straddling unaligned 4B access against 0x03000044: dropped cleanly.
                "03000042": {
                    "images_by_family": {"MSM5100-style": ["img2"]},
                    "by_family": {
                        "MSM5100-style": {"read_count": 1, "write_count": 0, "widths": {"4": 1}},
                    },
                },
                "03000044": {
                    "images_by_family": {"MSM5100-style": ["img2", "img3"]},
                    "by_family": {
                        "MSM5100-style": {"read_count": 4, "write_count": 5, "widths": {"1": 9}},
                    },
                },
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            atlas_path = root / "atlas.json"
            out_dir = root / "tables"
            cov_path = root / "COVERAGE.md"
            atlas_path.write_text(json.dumps(synthetic_atlas), encoding="utf-8")

            subprocess.run(
                [
                    sys.executable,
                    str(GENERATOR),
                    str(atlas_path),
                    "--out-dir",
                    str(out_dir),
                    "--coverage-report",
                    str(cov_path),
                ],
                check=True,
            )
            self.assertTrue(cov_path.is_file())
            self.assertEqual(_parse_tsv(out_dir / "ebi-word.tsv"),
                             _parse_tsv(TABLES_DIR / "ebi-word.tsv"))
            rows_5100 = _parse_tsv(out_dir / "MSM5100-style.tsv")
            by_off = {r["addr"]: r for r in rows_5100}
            self.assertNotIn(0x03000105, by_off)
            self.assertNotIn(0x03000042, by_off)
            self.assertEqual(by_off[0x03000104]["images"], 2)
            self.assertEqual(by_off[0x03000104]["reads"], 3)
            self.assertEqual(by_off[0x03000104]["writes"], 1)
            self.assertEqual(by_off[0x03000104]["access"], "rw")
            for prev, cur in zip(rows_5100, rows_5100[1:]):
                self.assertLessEqual(prev["addr"] + prev["width"], cur["addr"])


if __name__ == "__main__":
    unittest.main()
