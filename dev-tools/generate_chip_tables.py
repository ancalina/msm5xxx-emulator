#!/usr/bin/env python3
"""Generate per-layout chip register tables (and optional coverage report) from an atlas JSON."""
from __future__ import annotations

import argparse
from collections import defaultdict
import json
from pathlib import Path

LAYOUTS = ("MSM5000-style", "MSM5100-style", "MSM5105-style", "MSM5500-style")

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT_DIR = REPO_ROOT / "native" / "qemu" / "chip-tables"

TSV_COLUMNS = (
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

# The atlas covers the on-chip and ASB pages only. The word controller
# has its own table because its page is admitted independently by reset code.
_EBI_WORD = {
    0x0A000040: 2,
    0x0A0000A0: 4, 0x0A0000A4: 4, 0x0A0000A8: 4,
    0x0A0000B0: 4, 0x0A0000B4: 4, 0x0A0000B8: 1,
    **dict.fromkeys(range(0x0A0000D0, 0x0A0000EC, 4), 4),
}
_EBI_ASB = dict.fromkeys(range(0x04800080, 0x048000A4, 4), 2)
_EBI_REGISTERS = {
    "ebi-word": _EBI_WORD,
    "MSM5000-style": {**_EBI_ASB, 0x048000A4: 1},
    "MSM5105-style": _EBI_ASB,
}

_PACKET_FIFO_SLOTS = {
    0x03000C10: (2, "packet-fifo", "endpoint-ready", "rw"),
    0x03000C24: (2, "packet-fifo", "endpoint-command", "rw"),
    0x03000C44: (2, "packet-fifo", "tx-count", "rw"),
    0x03000C48: (2, "packet-fifo", "rx-count-tx-length", "rw"),
    0x03000C4C: (2, "packet-fifo", "rx-snapshot", "rw"),
    0x03000C5C: (1, "packet-fifo", "snapshot-command", "w"),
    0x04800100: (4, "packet-fifo", "data", "rw"),
}

# Real hardware-block models in native/qemu/ per layout.
REAL_MODEL_OWNERS: dict[str, dict[int, str]] = {
    "ebi-word": {},
    "MSM5000-style": {
        0x03000620: "irq-controller",
        0x03000624: "irq-controller",
        0x03000628: "irq-controller",
        0x0300062C: "irq-controller",
        0x03000638: "irq-controller",
        0x0300063C: "irq-controller",
        0x0300066C: "gpio-pad",
        0x03000680: "gpio-pad",
        **{0x030006B8 + 4 * i: "tone" for i in range(10)},
        0x030006E0: "irq-controller:timer",
        0x03000780: "early-sbi-controller",
        0x03000784: "early-sbi-controller",
        0x03000788: "early-sbi-controller",
        0x0300078C: "early-sbi-controller",
        0x03000790: "early-sbi-controller",
        **{base + 4 * i: "uart-register-file"
           for base in (0x030003AC, 0x030007AC) for i in range(14)},
        0x04800020: "sleep-timer:pause",
    },
    "MSM5100-style": {
        **dict.fromkeys(_PACKET_FIFO_SLOTS, "packet-fifo"),
        0x0300072C: "gpio-pad",
        0x03000730: "rf-synth",
        0x03000740: "sleep-timer:counter",
        0x030007A0: "irq-controller:timer",
        0x03000C80: "irq-controller",
        0x03000C84: "irq-controller",
        0x03000C94: "irq-controller",
        0x03000C98: "irq-controller",
        **{base + 4 * i: "uart-register-file"
           for base in (0x030007AC, 0x03000B0C, 0x03000E8C, 0x03000F0C)
           for i in range(14)},
        0x04800020: "sleep-timer:pause",
    },
    "MSM5105-style": {
        **dict.fromkeys(_PACKET_FIFO_SLOTS, "packet-fifo"),
        0x0300066C: "gpio-pad",
        0x03000680: "gpio-pad",
        **{0x030006B8 + 4 * i: "tone" for i in range(10)},
        0x030006E0: "irq-controller:timer",
        0x03000730: "rf-synth",
        0x03000780: "early-sbi-controller",
        0x03000784: "early-sbi-controller",
        0x03000788: "early-sbi-controller",
        0x0300078C: "early-sbi-controller",
        0x03000790: "early-sbi-controller",
        **{base + 4 * i: "uart-register-file"
           for base in (0x030003AC, 0x030007AC) for i in range(14)},
        0x03000FB0: "irq-controller",
        0x03000FB4: "irq-controller",
        0x03000FC4: "irq-controller",
        0x03000FC8: "irq-controller",
        0x04800020: "sleep-timer:pause",
    },
    "MSM5500-style": {
        **dict.fromkeys(_PACKET_FIFO_SLOTS, "packet-fifo"),
        0x0300072C: "gpio-pad",
        0x03000730: "rf-synth",
        0x03000740: "sleep-timer:counter",
        0x030007A0: "irq-controller:timer",
        0x03000C80: "irq-controller",
        0x03000C84: "irq-controller",
        0x03000C94: "irq-controller",
        0x03000C98: "irq-controller",
        0x03000CB0: "irq-controller",
        0x03000CC4: "irq-controller",
        0x03000CCC: "irq-controller",
        **{base + 4 * i: "uart-register-file"
           for base in (0x030007AC, 0x03000B0C, 0x03000E8C, 0x03000F0C)
           for i in range(14)},
        0x04800020: "sleep-timer:pause",
    },
}

_UART_SLOTS: tuple[tuple[int, int, str, str], ...] = (
    (0x00, 2, "uart-mr1", "rw"),
    (0x04, 1, "uart-mr2", "rw"),
    (0x08, 1, "uart-sr-csr", "rw"),
    (0x0C, 1, "uart-rf-tf", "rw"),
    (0x10, 1, "uart-misr-cr", "rw"),
    (0x14, 1, "uart-isr-imr", "rw"),
    (0x18, 2, "uart-ipr", "rw"),
    (0x1C, 2, "uart-tfwr", "rw"),
    (0x20, 2, "uart-rfwr", "rw"),
    (0x24, 1, "uart-hcr", "rw"),
    (0x28, 1, "uart-clock-0", "rw"),
    (0x2C, 1, "uart-clock-1", "rw"),
    (0x30, 1, "uart-clock-2", "rw"),
    (0x34, 1, "uart-clock-3", "rw"),
)

_TONE_SLOTS: dict[int, tuple[int, str, str, str]] = {
    0x030006B8 + 4 * i: (1, "tone", f"tone-ch{i // 5}-reg{i % 5}", "w")
    for i in range(10)
}

_EARLY_SBI_SLOTS: dict[int, tuple[int, str, str, str]] = {
    0x03000780: (2, "sbi", "sbi-status-clock", "rw"),
    0x03000784: (2, "sbi", "sbi-control", "rw"),
    0x03000788: (2, "sbi", "sbi-bypass", "rw"),
    0x0300078C: (2, "sbi", "sbi-data", "rw"),
    0x03000790: (1, "sbi", "sbi-start", "w"),
}


def build_semantics(layout: str) -> dict[int, tuple[int, str, str, str]]:
    """Return neutral emulator-derived (width, block, name, access) per address."""
    ebi = {addr: (width, "ebi", f"ebi-{addr & 0xff:02x}", "rw")
           for addr, width in _EBI_REGISTERS.get(layout, {}).items()}
    if layout == "ebi-word":
        return ebi
    sem: dict[int, tuple[int, str, str, str]] = {
        0x04800020: (2, "timer", "pause-timer", "rw"),
        0x0300004C: (2, "dsp", "dmd5100-addr", "rw"),
        0x03000050: (2, "dsp", "dmd5100-data", "w"),
        0x0300005C: (1, "dsp", "dmd5100-reset", "rw"),
        0x030000E4: (2, "modem", "finger-status", "rw"),
        0x03000130: (1, "modem", "pn-reset", "w"),
        0x03000298: (1, "modem", "encoder-fifo", "w"),
        0x03000660: (1, "gpio", "gpio-lcd-spi", "rw"),
        # UART card wiring consumes bit 9 of the first output halfword
        # and bit 6 of the second. Accessory owners below refine the latter.
        0x03000720: (2, "gpio", "gpio-bank", "rw"),
        0x03000724: (1, "gpio", "gpio-output", "rw"),
    }

    uart_bases = [0x030007AC if layout in ("MSM5000-style", "MSM5105-style")
                  else 0x03000F0C]
    if layout in ("MSM5100-style", "MSM5500-style"):
        uart_bases.extend((0x030007AC, 0x03000B0C, 0x03000E8C))
    else:
        uart_bases.append(0x030003AC)
    for uart_base in dict.fromkeys(uart_bases):
        for off, width, name, access in _UART_SLOTS:
            sem[uart_base + off] = (width, "uart", name, access)

    if layout == "MSM5000-style":
        sem.update({
            0x03000620: (2, "irq", "irq-status-ack-0", "w1c"),
            0x03000624: (2, "irq", "irq-status-ack-1", "w1c"),
            0x03000628: (2, "irq", "irq-enable-0", "rw"),
            0x0300062C: (2, "irq", "irq-enable-1", "rw"),
            0x03000638: (2, "irq", "fiq-enable-0", "rw"),
            0x0300063C: (2, "irq", "fiq-enable-1", "rw"),
            0x0300066C: (1, "gpio", "gpio-pad", "rw"),
            0x03000680: (1, "gpio", "gpio-direction", "w"),
            0x03000694: (1, "gpio", "boot-keysense", "r"),
            0x030006E0: (1, "timer", "irq-tick-timer", "rw"),
            0x03000724: (1, "gpio", "gpio-accessory-rf", "rw"),
            0x03000A08: (1, "modem", "decoder-init", "rw"),
            **_TONE_SLOTS,
            **_EARLY_SBI_SLOTS,
        })
    elif layout == "MSM5100-style":
        sem.update({
            0x03000700: (1, "watchdog", "watchdog-pulse", "rw"),
            0x03000724: (2, "gpio", "gpio-accessory-rf", "rw"),
            0x03000728: (2, "gpio", "gpio-raster-matrix", "rw"),
            0x0300072C: (2, "gpio", "gpio-pad", "rw"),
            0x03000730: (2, "rf-synth", "rf-synth-lock", "rw"),
            0x03000740: (1, "timer", "sleep-counter", "r"),
            0x03000760: (1, "dsp", "dmd5100-port", "w"),
            0x030007A0: (1, "timer", "irq-tick-timer", "w"),
            0x030007E0: (2, "dsp", "dmd5100-port", "w"),
            0x030007E8: (2, "dsp", "dmd5100-port", "rw"),
            0x030007EC: (1, "dsp", "dmd5100-port", "rw"),
            0x03000C80: (2, "irq", "irq-status-ack-0", "w1c"),
            0x03000C84: (2, "irq", "irq-status-ack-1", "w1c"),
            0x03000C94: (2, "irq", "irq-enable-0", "rw"),
            0x03000C98: (2, "irq", "irq-enable-1", "rw"),
            0x03000DC4: (2, "adc", "dc0-control", "rw"),
            0x03000DCC: (2, "adc", "dc0-data", "rw"),
            0x03000DD0: (2, "adc", "dc0-start", "w"),
        })
    elif layout == "MSM5105-style":
        sem.update({
            0x03000600: (1, "watchdog", "watchdog-pulse", "rw"),
            0x0300066C: (2, "gpio", "gpio-pad", "rw"),
            0x03000680: (1, "gpio", "gpio-direction", "w"),
            0x03000694: (1, "gpio", "boot-keysense", "r"),
            0x030006E0: (1, "timer", "irq-tick-timer", "rw"),
            0x03000730: (1, "rf-synth", "rf-synth-lock", "rw"),
            0x03000FB0: (2, "irq", "irq-status-ack-0", "w1c"),
            0x03000FB4: (2, "irq", "irq-status-ack-1", "w1c"),
            0x03000FC4: (2, "irq", "irq-enable-0", "rw"),
            0x03000FC8: (2, "irq", "irq-enable-1", "rw"),
            **_TONE_SLOTS,
            **_EARLY_SBI_SLOTS,
        })
    elif layout == "MSM5500-style":
        sem.update({
            0x03000724: (2, "gpio", "gpio-accessory-rf", "rw"),
            0x03000728: (2, "gpio", "gpio-raster-matrix", "rw"),
            0x0300072C: (2, "gpio", "gpio-pad", "rw"),
            0x03000730: (2, "rf-synth", "rf-synth-lock", "rw"),
            0x03000740: (1, "timer", "sleep-counter", "r"),
            0x03000760: (1, "dsp", "dmd5100-port", "w"),
            0x030007A0: (1, "timer", "irq-tick-timer", "w"),
            0x030007E0: (2, "dsp", "dmd5100-port", "w"),
            0x030007E8: (2, "dsp", "dmd5100-port", "rw"),
            0x030007EC: (1, "dsp", "dmd5100-port", "rw"),
            0x03000C80: (2, "irq", "irq-status-ack-0", "w1c"),
            0x03000C84: (2, "irq", "irq-status-ack-1", "w1c"),
            0x03000C94: (2, "irq", "irq-enable-0", "rw"),
            0x03000C98: (2, "irq", "irq-enable-1", "rw"),
            0x03000CB0: (2, "irq", "irq-status-2", "r"),
            0x03000CC4: (2, "irq", "irq-enable-2", "rw"),
            0x03000CCC: (2, "irq", "irq-ack-2", "w1c"),
            0x03000DC4: (2, "adc", "dc0-control", "rw"),
            0x03000DCC: (2, "adc", "dc0-data", "rw"),
            0x03000DD0: (2, "adc", "dc0-start", "w"),
            0x03001080: (1, "watchdog", "watchdog-pulse", "rw"),
        })

    sem.update(ebi)
    if layout in ("MSM5100-style", "MSM5105-style", "MSM5500-style"):
        sem.update(_PACKET_FIFO_SLOTS)
    return sem


def legacy_owner(layout: str, addr: int) -> str | None:
    """Return legacy subregion owner in msm5xxx-poc.c when no real model owns addr."""
    if addr in (0x0300004C, 0x03000050, 0x0300005C):
        return "legacy:dmd5100"
    if 0x03000000 <= addr < 0x03000050:
        return "legacy:search1-virtual"
    if 0x03000060 <= addr < 0x030000C0:
        return "legacy:fingers"
    if 0x030000E4 <= addr < 0x030000E8:
        return "legacy:finger-status"
    if 0x030000F4 <= addr < 0x03000100:
        return "legacy:combiner"
    if addr == 0x03000130:
        return "legacy:pn-reset"
    if addr == 0x03000298:
        return "legacy:encoder-fifo"
    if 0x03000290 <= addr < 0x030002A8:
        return "legacy:legacy-search"
    if layout == "MSM5105-style" and addr == 0x03000600:
        return "legacy:watchdog"
    if layout == "MSM5100-style" and addr == 0x03000700:
        return "legacy:watchdog"
    if layout == "MSM5500-style" and addr == 0x03001080:
        return "legacy:watchdog"
    if addr == 0x03000660:
        return "legacy:gpio660"
    if layout in ("MSM5000-style", "MSM5105-style") and addr == 0x03000694:
        return "legacy:boot-keysense"
    if 0x030006E8 <= addr < 0x03000724:
        return "legacy:gpio-bank"
    if layout != "MSM5105-style" and addr == 0x03000724:
        return "legacy:gpio-accessory"
    if layout in ("MSM5100-style", "MSM5500-style") and addr == 0x03000728:
        return "legacy:gpio728-raster"
    if 0x0300074C <= addr < 0x03000758:
        return "legacy:ma5-gpio-trigger"
    if layout in ("MSM5100-style", "MSM5500-style") and addr == 0x03000760:
        return "legacy:dmd5100"
    if layout in ("MSM5100-style", "MSM5500-style") and addr in (0x030007E0, 0x030007E8, 0x030007EC):
        return "legacy:dmd5100"
    if 0x03000800 <= addr < 0x0300081C:
        return "legacy:search2-probe"
    if layout == "MSM5000-style" and addr == 0x03000A08:
        return "legacy:decoder-init-probe"
    if 0x03000A00 <= addr < 0x03000A18:
        return "legacy:sbi-a00"
    if 0x03000A58 <= addr < 0x03000A74:
        return "legacy:decoder-output"
    if 0x03000A80 <= addr < 0x03000AA0:
        return "legacy:a80-irq"
    if 0x03000B10 <= addr < 0x03000B24:
        return "legacy:external-uart"
    if 0x03000D00 <= addr < 0x03000D64:
        return "legacy:decoder"
    if layout in ("MSM5100-style", "MSM5500-style") and addr in (0x03000DC4, 0x03000DCC, 0x03000DD0):
        return "legacy:dc0"
    return None


def owner_for(layout: str, addr: int) -> str:
    if addr in _EBI_REGISTERS.get(layout, {}):
        return "ebi"
    real = REAL_MODEL_OWNERS[layout].get(addr)
    if real is not None:
        return real
    leg = legacy_owner(layout, addr)
    if leg is not None:
        return leg
    return "ram"


def is_real_model_owner(owner: str) -> bool:
    return owner != "ram" and not owner.startswith("legacy:")


def default_block_for_owner(owner: str) -> str:
    if owner == "legacy:search1-virtual" or owner == "legacy:fingers" or owner == "legacy:combiner":
        return "modem"
    if owner in ("legacy:legacy-search", "legacy:search2-probe", "legacy:decoder", "legacy:decoder-output"):
        return "modem"
    if owner == "legacy:ma5-gpio-trigger" or owner == "legacy:gpio-bank":
        return "gpio"
    if owner == "legacy:sbi-a00":
        return "sbi"
    if owner == "legacy:a80-irq":
        return "irq"
    if owner == "legacy:external-uart":
        return "uart"
    return "unknown"


def dominant_width(widths_dict: dict[str, int]) -> int:
    if not widths_dict:
        return 1
    parsed = [(int(k), int(v)) for k, v in widths_dict.items() if int(k) in (1, 2, 4)]
    if not parsed:
        return 1
    return max(parsed, key=lambda kv: (kv[1], -kv[0]))[0]


def infer_atlas_access(reads: int, writes: int) -> str:
    if reads > 0 and writes > 0:
        return "rw"
    if reads > 0:
        return "r"
    if writes > 0:
        return "w"
    return "unknown"


def resolve_overlaps(candidates: list[dict]) -> tuple[list[dict], list[dict]]:
    """Resolve overlapping candidate rows deterministically."""
    notes: list[dict] = []

    def priority_key(row: dict):
        return (
            1 if row["has_semantics"] else 0,
            1 if (row["addr"] % 4 == 0) else 0,
            row["images"],
            row["accesses"],
            -row["addr"],
        )

    accepted: list[dict] = []
    for cand in sorted(candidates, key=priority_key, reverse=True):
        c_start = cand["addr"]
        c_end = c_start + cand["width"]
        conflict = None
        for prev in accepted:
            p_start = prev["addr"]
            p_end = p_start + prev["width"]
            if c_start < p_end and p_start < c_end:
                conflict = prev
                break
        if conflict is None:
            accepted.append(cand)
            continue

        p_start = conflict["addr"]
        p_end = p_start + conflict["width"]
        if c_start >= p_start and c_end <= p_end:
            conflict["reads"] += cand["reads"]
            conflict["writes"] += cand["writes"]
            conflict["accesses"] += cand["accesses"]
            conflict["image_set"].update(cand["image_set"])
            conflict["images"] = len(conflict["image_set"])
            if conflict["reads"] > 0 and conflict["writes"] > 0 and conflict["access"] in ("r", "w"):
                conflict["access"] = "rw"
            notes.append({
                "action": "folded",
                "addr": cand["addr"],
                "width": cand["width"],
                "into": conflict["addr"],
                "images": cand["images"],
                "accesses": cand["accesses"],
            })
        else:
            notes.append({
                "action": "dropped_overlap",
                "addr": cand["addr"],
                "width": cand["width"],
                "against": conflict["addr"],
                "images": cand["images"],
                "accesses": cand["accesses"],
            })

    accepted.sort(key=lambda r: r["addr"])
    return accepted, notes


def build_layout_rows(layout: str, atlas_regs: dict[str, dict]) -> tuple[list[dict], list[dict]]:
    sem_map = build_semantics(layout)
    all_addrs = set(sem_map) | set(REAL_MODEL_OWNERS[layout])
    for ahex, rec in atlas_regs.items():
        if rec.get("images_by_family", {}).get(layout):
            all_addrs.add(int(ahex, 16))

    candidates = []
    for addr in sorted(all_addrs):
        ahex = f"{addr:08x}"
        key = f"0x{ahex}"
        rec = atlas_regs.get(ahex, {})
        imgs = rec.get("images_by_family", {}).get(layout, [])
        bf = rec.get("by_family", {}).get(layout, {})
        reads = int(bf.get("read_count", 0))
        writes = int(bf.get("write_count", 0))
        accesses = reads + writes
        owner = owner_for(layout, addr)
        sem = sem_map.get(addr)

        if sem is not None:
            width, block, name, access = sem
            if access == "unknown" and accesses > 0:
                access = infer_atlas_access(reads, writes)
        else:
            width = dominant_width(bf.get("widths", {}))
            block = default_block_for_owner(owner)
            name = "unknown"
            access = infer_atlas_access(reads, writes)

        candidates.append({
            "addr": addr,
            "offset": key,
            "width": width,
            "block": block,
            "register_name": name,
            "access": access,
            "reset_value": "unknown",
            "owner": owner,
            "images": len(imgs),
            "reads": reads,
            "writes": writes,
            "accesses": accesses,
            "image_set": set(imgs),
            "has_semantics": sem is not None or is_real_model_owner(owner),
        })

    return resolve_overlaps(candidates)


def write_tsv(path: Path, layout: str, rows: list[dict], atlas_summary: dict) -> None:
    lines = [
        f"# Chip register table for {layout}",
        "# offset: physical controller address outside the atlas (counts unavailable)" if layout == "ebi-word" else
        "# offset: 32-bit physical MMIO address (0x0300xxxx on-chip window, 0x0480xxxx ASB/pause window)",
        f"# Atlas summary: {atlas_summary.get('images', 0)} images, {atlas_summary.get('registers', 0)} addresses",
        "\t".join(TSV_COLUMNS),
    ]
    for r in rows:
        lines.append("\t".join((
            r["offset"],
            str(r["width"]),
            r["block"],
            r["register_name"],
            r["access"],
            r["reset_value"],
            r["owner"],
            str(r["images"]),
            str(r["reads"]),
            str(r["writes"]),
            str(r["accesses"]),
        )))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def build_coverage_markdown(
    tables: dict[str, list[dict]],
    overlap_notes: dict[str, list[dict]],
    atlas_summary: dict,
) -> str:
    fam_counts = atlas_summary.get("families", {})
    out: list[str] = [
        "# Stage 3 Register Coverage Report",
        "",
        f"Source atlas: {atlas_summary.get('images', 0)} total images, {atlas_summary.get('registers', 0)} total accessed addresses.",
        "",
        "## Summary per layout (atlas-accessed registers, images > 0)",
        "",
        "| Layout | Family images | Total table rows | Atlas-accessed | Real model | Legacy subregion | Plain RAM | Unowned accesses |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for layout in LAYOUTS:
        rows = tables[layout]
        accessed = [r for r in rows if r["images"] > 0]
        real = [r for r in accessed if is_real_model_owner(r["owner"])]
        legacy = [r for r in accessed if r["owner"].startswith("legacy:")]
        ram = [r for r in accessed if r["owner"] == "ram"]
        unowned_acc = sum(r["accesses"] for r in ram)
        out.append(
            f"| {layout} | {fam_counts.get(layout, 0)} | {len(rows)} | {len(accessed)} | "
            f"{len(real)} | {len(legacy)} | {len(ram)} | {unowned_acc} |"
        )

    out.extend([
        "",
        "## Cross-layout plain-RAM work list (top 30 by total touching images across the 4 layouts)",
        "",
        "| Rank | Address | Total images | Total accesses | Per-layout (images) | Block / register |",
        "|---:|---|---:|---:|---|---|",
    ])
    by_addr: dict[int, dict[str, dict]] = defaultdict(dict)
    for layout in LAYOUTS:
        for r in tables[layout]:
            if r["images"] > 0 and r["owner"] == "ram":
                by_addr[r["addr"]][layout] = r
    ranked_global = sorted(
        by_addr.items(),
        key=lambda kv: (
            sum(r["images"] for r in kv[1].values()),
            sum(r["accesses"] for r in kv[1].values()),
            -kv[0],
        ),
        reverse=True,
    )
    for idx, (addr, per_fam) in enumerate(ranked_global[:30], 1):
        tot_img = sum(r["images"] for r in per_fam.values())
        tot_acc = sum(r["accesses"] for r in per_fam.values())
        breakdown = ", ".join(
            f"{fam.removesuffix('-style')}:{per_fam[fam]['images']}"
            for fam in LAYOUTS if fam in per_fam
        )
        best_label = "unknown"
        for fam in LAYOUTS:
            if fam in per_fam and per_fam[fam]["register_name"] != "unknown":
                best_label = f"{per_fam[fam]['block']}: {per_fam[fam]['register_name']}"
                break
        out.append(
            f"| {idx} | 0x{addr:08x} | {tot_img} | {tot_acc} | {breakdown} | {best_label} |"
        )

    for layout in LAYOUTS:
        rows = tables[layout]
        ram = sorted(
            (r for r in rows if r["images"] > 0 and r["owner"] == "ram"),
            key=lambda r: (r["images"], r["accesses"], -r["addr"]),
            reverse=True,
        )
        legacy = sorted(
            (r for r in rows if r["images"] > 0 and r["owner"].startswith("legacy:")),
            key=lambda r: (r["images"], r["accesses"], -r["addr"]),
            reverse=True,
        )
        out.extend([
            "",
            f"## {layout}",
            "",
            f"- Real model rows: {sum(1 for r in rows if r['images'] > 0 and is_real_model_owner(r['owner']))}",
            f"- Legacy subregion rows: {len(legacy)}",
            f"- Plain RAM rows: {len(ram)}",
        ])
        if overlap_notes[layout]:
            note_str = ", ".join(
                f"0x{n['addr']:08x} ({n['action']} -> 0x{n.get('into', n.get('against')):08x}, imgs={n['images']})"
                for n in overlap_notes[layout]
            )
            out.append(f"- Overlap resolutions: {note_str}")
        out.extend([
            "",
            "### Top 30 plain-RAM registers by image count",
            "",
            "| Rank | Offset | Width | Block | Register | Access | Images | Accesses (R/W) |",
            "|---:|---|---:|---|---|---|---:|---|",
        ])
        for idx, r in enumerate(ram[:30], 1):
            out.append(
                f"| {idx} | {r['offset']} | {r['width']} | {r['block']} | {r['register_name']} | "
                f"{r['access']} | {r['images']} | {r['accesses']} ({r['reads']}/{r['writes']}) |"
            )
        out.extend([
            "",
            "### Legacy-subregion registers needing real models (by image count)",
            "",
            "| Rank | Offset | Width | Legacy owner | Block | Register | Images | Accesses |",
            "|---:|---|---:|---|---|---|---:|---:|",
        ])
        for idx, r in enumerate(legacy[:30], 1):
            out.append(
                f"| {idx} | {r['offset']} | {r['width']} | {r['owner']} | {r['block']} | "
                f"{r['register_name']} | {r['images']} | {r['accesses']} |"
            )

    return "\n".join(out) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("atlas_json", type=Path, help="Path to atlas.json outside the repo")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR,
                        help="Output directory for per-layout .tsv tables")
    parser.add_argument("--coverage-report", type=Path, default=None,
                        help="Optional path to write COVERAGE.md outside git")
    args = parser.parse_args()

    atlas = json.loads(args.atlas_json.read_text(encoding="utf-8"))
    atlas_regs = atlas.get("registers", {})
    atlas_summary = atlas.get("summary", {})

    args.out_dir.mkdir(parents=True, exist_ok=True)
    tables: dict[str, list[dict]] = {}
    notes: dict[str, list[dict]] = {}
    for layout in (*LAYOUTS, "ebi-word"):
        rows, layout_notes = build_layout_rows(layout, atlas_regs)
        tables[layout] = rows
        notes[layout] = layout_notes
        write_tsv(args.out_dir / f"{layout}.tsv", layout, rows, atlas_summary)

    if args.coverage_report is not None:
        args.coverage_report.parent.mkdir(parents=True, exist_ok=True)
        args.coverage_report.write_text(
            build_coverage_markdown(tables, notes, atlas_summary),
            encoding="utf-8",
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
