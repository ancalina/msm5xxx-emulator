# Offline keypad table audit

`msm5xxx_emulator.detection.devices.input.key_table_finder.find_key_tables` yields `proven`, `code-referenced`, and `data-only` findings. Its optional scanner is an independently selected firmware input profile. Runtime mapping consumes only one unambiguous `proven` or `code-referenced` table that matches that profile's matrix geometry; data-only findings are never used for runtime configuration. The data-only pass reads 8 MiB windows with a 512-byte overlap. Codes are retained as raw integers; `dmss_key_name` names standard DMSS codes and leaves other values as `vendor-0xNN`. A halfword run of ten consecutive codes is an unverified alphabet until firmware code establishes its meaning.

Grid cells are returned in column-major order. `address` is the source image-view offset; `runtime_address` is the address used by code when known. `geometry_source` distinguishes the indexed stride, an independently selected scanner, and a data-only shape. Unresolved shapes are retained as separate candidates. The data-only scan limits padding to eight cells; code-derived indexed strides may be larger. The instruction finder supports ARM and Thumb literal, ADR, MOVW/MOVT, arithmetic and bounded switch forms; its code-reference tier requires an input scanner, a linked GPIO scan loop, or a call into an independently proved input queue.

The corpus audit uses the existing static firmware loader and input selector, and never launches a guest. `--shard I/N` selects zero-based inventory positions where `index % N == I`. Each shard appends to its own JSONL and skips input content whose SHA-256 is already in that file; hashless `--resume` JSONL rows are skipped by path. The digest is only a resume key, never table evidence. Each process has a 3 GiB address-space limit and writes a per-image `MemoryError` row before continuing. Output rows retain tier and code-reference ambiguity fields; data-only matches are summarized by candidate count.

```sh
cc -std=c11 -O2 -fPIC -shared tools/key_grid_scan.c -o "$TMPDIR/key-grid-scan.so"
PYTHONPATH=src taskset -c 2-5 nice -n 19 python3 tools/key_table_audit.py INVENTORY.json "$TMPDIR/key-grid-scan.so" "$TMPDIR/key-grid-results.jsonl"
PYTHONPATH=src python3 tools/key_table_report.py "$TMPDIR/key-grid-results.jsonl" SPOT-CHECKS.json COVERAGE.md
```

Run one audit process per CPU with separate outputs, for example `taskset -c 2 nice -n 19 python3 tools/key_table_audit.py INVENTORY.json "$TMPDIR/key-grid-scan.so" "$TMPDIR/key-grid-0.jsonl" --shard 0/4 --resume "$TMPDIR/phase2-780-start.jsonl"` (repeat with CPUs 3–5 and shards 1/4–3/4), then merge rows by `index` before reporting.

The spot-check input is a JSON array with `path`, `result`, `load`, `address`, `rows`, `columns`, `width`, `pull_hits`, and `pull_attempts` fields. Inventory entries use the `unique` list and each entry's `paths`. Audit results and reports contain firmware-derived addresses and must not be committed.
