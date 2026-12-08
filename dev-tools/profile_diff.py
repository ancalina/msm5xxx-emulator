#!/usr/bin/env python3
"""Compare detector output of two source trees over a folder of firmware dumps.

Shows which images a change affects before anything is run. Only reads the
dumps; results go to --out, which must be outside the repository.

    python3 dev-tools/profile_diff.py --base ../base-tree --candidate . \
        --qemu build/qemu-system-arm --out ~/msm5xxx-profile-diff ~/firmware
"""
from __future__ import annotations

import argparse
import concurrent.futures
import dataclasses
import hashlib
import json
import re
import sys
import tempfile
from pathlib import Path

SUFFIXES = {".bin", ".rom", ".dump", ".b16", ".bin_", ".ful", ".hex", ".hxb"}


def firmware_files(folders: list[Path]) -> dict[str, Path]:
    found: dict[str, Path] = {}
    for folder in folders:
        for path in sorted(folder.rglob("*")):
            if path.is_file() and not path.is_symlink() and path.suffix.lower() in SUFFIXES:
                found.setdefault(hashlib.sha256(path.read_bytes()).hexdigest(), path)
    return found


class _Launched(Exception):
    pass


def _init(tree: str) -> None:
    sys.path.insert(0, str(Path(tree) / "src"))
    sys.dont_write_bytecode = True


def _machine(argv: list[str]) -> list[str]:
    """QEMU arguments without host-specific ports and temporary paths."""
    words = []
    for word in argv[1:]:
        word = re.sub(r"port=\d+", "port=*", word)
        words.append(re.sub(r"file=[^,]*/", "file=", word))
    return words


def _detect(path: str, qemu: str | None) -> dict:
    try:
        from msm5xxx_emulator.detection import detect
        result: dict = {"config": dataclasses.asdict(detect(Path(path)))}
        if qemu:
            # Build the launch exactly as the app does, then stop before QEMU starts.
            from msm5xxx_emulator.qemu.transport import Transport

            def launcher(argv, **_options):
                result["machine"] = _machine(list(argv))
                raise _Launched

            with tempfile.TemporaryDirectory(prefix="msm5xxx-profile-") as scratch:
                tempfile.tempdir = scratch
                try:
                    Transport(Path(qemu), Path(path), launcher=launcher)
                except _Launched:
                    pass
                finally:
                    tempfile.tempdir = None
        return result
    except Exception as exc:  # A detector crash is a result to report, not a reason to stop.
        return {"error": f"{type(exc).__name__}: {exc}"}


def profiles(tree: Path, files: dict[str, Path], qemu: Path | None) -> dict[str, dict]:
    # One process per image: detector caches hold whole images, and each tree needs its own imports.
    with concurrent.futures.ProcessPoolExecutor(1, max_tasks_per_child=1, initializer=_init,
                                                initargs=(str(tree),)) as pool:
        results = pool.map(_detect, [str(p) for p in files.values()],
                           [str(qemu) if qemu else None] * len(files), chunksize=1)
        return dict(zip(files, results))


def changed_keys(before: dict, after: dict) -> list[str]:
    if "error" in before or "error" in after:
        return ["error"] if before.get("error") != after.get("error") else []
    a, b = before["config"], after["config"]
    keys = [k for k in a.keys() | b.keys() if k not in ("notes", "path", "firmware") and a.get(k) != b.get(k)]
    if before.get("machine") != after.get("machine"):
        keys.append("qemu-machine")
    return sorted(keys)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", type=Path, required=True, help="source tree without the change (e.g. a dev worktree)")
    parser.add_argument("--candidate", type=Path, required=True, help="source tree with the change")
    parser.add_argument("--out", type=Path, required=True, help="result folder outside the repository")
    parser.add_argument("--qemu", type=Path, help="built qemu-system-arm; also compares the QEMU machine "
                        "the app would launch (devices found while building the launch). Nothing is run")
    parser.add_argument("folders", type=Path, nargs="+", help="folders holding firmware dumps (read only)")
    args = parser.parse_args(argv)
    repo = Path(__file__).resolve().parents[1]
    out = args.out.expanduser().resolve()
    if out == repo or repo in out.parents:
        parser.error("--out must be outside the repository: results describe firmware and must not be committed")
    files = firmware_files([f.expanduser() for f in args.folders])
    if not files:
        parser.error("no firmware files found")
    before, after = profiles(args.base, files, args.qemu), profiles(args.candidate, files, args.qemu)
    changes = {sha: keys for sha in files if (keys := changed_keys(before[sha], after[sha]))}
    out.mkdir(parents=True, exist_ok=True)
    (out / "profile-diff.json").write_text(json.dumps(
        {"images": {sha: {"file": files[sha].name, "before": before[sha], "after": after[sha]} for sha in files},
         "changed": changes}, indent=1, default=str))
    print(f"{len(files)} images, {len(changes)} with changed detection, "
          f"{sum('error' in r for r in after.values())} detector errors after the change")
    for sha, keys in sorted(changes.items(), key=lambda item: files[item[0]].name):
        print(f"  {sha[:16]}  {files[sha].name}: {', '.join(keys)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
