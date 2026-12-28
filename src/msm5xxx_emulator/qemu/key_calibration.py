"""Validated, firmware-state-scoped dynamic keypad calibration."""
from __future__ import annotations

import json
from pathlib import Path

from ..state_io import atomic_write_text


_NAME = "key-calibration.json"


def _identity(profile: dict) -> tuple[str, int, int] | None:
    grammar, rows, columns = profile.get("grammar"), profile.get("rows"), profile.get("columns")
    if (not isinstance(grammar, str) or not grammar or type(rows) is not int or rows < 1
            or type(columns) is not int or columns < 1 or rows * columns > 512):
        return None
    return grammar, rows, columns


def _valid_codes(codes: object, count: int) -> bool:
    if not isinstance(codes, list) or len(codes) != count or any(type(c) is not int or not 0 <= c <= 255 for c in codes):
        return False
    return all(codes.count(event) == 1 for event in (*b"0123456789", 0x50)) and codes.count(0x51) <= 1


def save_calibration(state_dir: Path, profile: dict, codes: list[int]) -> None:
    identity = _identity(profile)
    if profile.get("firmware_key_table") is not None or identity is None or not _valid_codes(codes, identity[1] * identity[2]):
        raise ValueError("invalid key calibration")
    data = {"grammar": identity[0], "rows": identity[1], "columns": identity[2], "codes": codes}
    atomic_write_text(Path(state_dir) / _NAME, json.dumps(data, separators=(",", ":")))


def load_calibration(state_dir: Path | None, profile: dict | None) -> dict | None:
    if state_dir is None or not isinstance(profile, dict) or profile.get("firmware_key_table") is not None:
        return profile
    identity = _identity(profile)
    if identity is None:
        return profile
    try:
        data = json.loads((Path(state_dir) / _NAME).read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return profile
    if (not isinstance(data, dict)
            or _identity(data) != identity
            or not _valid_codes(data.get("codes"), identity[1] * identity[2])):
        return profile
    return dict(profile, firmware_key_table={
        "tier": "observed", "width": 1, "rows": identity[1],
        "columns": identity[2], "codes": data["codes"],
    })
