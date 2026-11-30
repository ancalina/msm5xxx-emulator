#!/usr/bin/env python3
"""Optionally stage the owner's MA-7 library for a private APK build."""
from __future__ import annotations
import argparse
import importlib.util
import os
from pathlib import Path
import shutil


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", default=os.environ.get("MSM5XXX_MA7_LIBRARY", ""))
    parser.add_argument("--output", type=Path, default=Path(__file__).parent / "build/generated/ma7-jniLibs/arm64-v8a")
    args = parser.parse_args()
    destination = args.output / "libM7_EmuSmw7.so"
    if not args.library:
        # Avoid silently including a private library left by an earlier build.
        destination.unlink(missing_ok=True)
        return
    module = Path(__file__).parent.parent / "src/msm5xxx_emulator/qemu/ma_hw.py"
    spec = importlib.util.spec_from_file_location("ma_hw", module)
    hardware = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(hardware)
    source = hardware.validate_ma7_library(args.library)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(".so.tmp")
    try:
        temporary.unlink(missing_ok=True)
        shutil.copyfile(source, temporary)
        temporary.chmod(0o444)
        temporary.replace(destination)
    finally:
        temporary.unlink(missing_ok=True)
    print("Staged the selected MA-7 library for this private build.")


if __name__ == "__main__":
    main()
