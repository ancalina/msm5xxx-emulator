"""Validate an optional, user-owned 32-bit MA hardware audio backend."""
from __future__ import annotations

from pathlib import Path
import shutil
import struct
import sys


HW_EXPORTS = frozenset({
    "Hw_Initialize", "Hw_Terminate", "Hw_Generate", "Hw_GetInfo",
    "Hw_WriteStatusFlagReg", "Hw_ReadStatusFlagReg", "Hw_WriteDataReg",
    "Hw_ReadDataReg", "Hw_WaitValidData", "Hw_WaitDelayedFifoEmpty",
    "Hw_WaitImmediateFifoEmpty",
})


def validate_hw_dll(filename: str) -> Path:
    """Inspect the PE export table without loading or executing the file."""
    path = Path(filename).expanduser().resolve()
    if not path.is_file() or not 64 <= path.stat().st_size <= 64 * 1024 * 1024:
        raise ValueError("MA hardware DLL must be an existing file of at most 64 MiB")
    data = path.read_bytes()

    def unpack(fmt: str, offset: int):
        size = struct.calcsize(fmt)
        if offset < 0 or offset + size > len(data):
            raise ValueError("truncated MA hardware PE file")
        return struct.unpack_from(fmt, data, offset)

    if data[:2] != b"MZ":
        raise ValueError("MA hardware DLL must be PE32 i386")
    pe, = unpack("<I", 0x3C)
    if pe < 64 or data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("invalid MA hardware PE signature")
    machine, sections = unpack("<HH", pe + 4)
    optional_size, flags = unpack("<HH", pe + 20)
    optional = pe + 24
    magic, = unpack("<H", optional)
    if machine != 0x14C or magic != 0x10B or not flags & 0x2000:
        raise ValueError("MA hardware DLL must be a PE32 i386 DLL")
    if not 1 <= sections <= 96 or optional_size < 104:
        raise ValueError("invalid MA hardware PE headers")
    headers_size, = unpack("<I", optional + 60)
    directory_count, = unpack("<I", optional + 92)
    export_rva, export_size = unpack("<II", optional + 96)
    section_table = optional + optional_size
    if (section_table + 40 * sections > len(data) or
            headers_size < section_table + 40 * sections or headers_size > len(data) or
            not directory_count or export_size < 40 or
            not export_rva or export_rva + export_size > 0x100000000):
        raise ValueError("missing or invalid MA hardware export directory")
    ranges = []
    for i in range(sections):
        _, va, raw_size, raw = unpack("<IIII", section_table + i * 40 + 8)
        characteristics, = unpack("<I", section_table + i * 40 + 36)
        if raw_size and raw + raw_size > len(data):
            raise ValueError("truncated MA hardware PE section")
        ranges.append((va, raw_size, raw, characteristics))

    def offset(rva: int, size: int, *, executable: bool = False) -> int:
        if not executable and 0 <= rva <= headers_size - size:
            return rva
        for va, raw_size, raw, characteristics in ranges:
            if (va <= rva and rva - va <= raw_size - size and
                    (not executable or characteristics & 0x20000000)):
                return raw + rva - va
        raise ValueError("unbacked or non-executable MA hardware export RVA")

    export = offset(export_rva, 40)
    functions, names, function_rva, name_rva, ordinal_rva = unpack("<IIIII", export + 20)
    if not 1 <= names <= 65536 or not 1 <= functions <= 65536:
        raise ValueError("invalid MA hardware export counts")
    function_table = offset(function_rva, functions * 4)
    name_table = offset(name_rva, names * 4)
    ordinal_table = offset(ordinal_rva, names * 2)
    found = set()
    for i in range(names):
        name_address, = unpack("<I", name_table + 4 * i)
        name_offset = offset(name_address, 1)
        end = data.find(b"\0", name_offset, min(name_offset + 256, len(data)))
        if end < 0:
            raise ValueError("unterminated MA hardware export name")
        offset(name_address, end - name_offset + 1)
        name = data[name_offset:end].decode("ascii", errors="replace")
        if name not in HW_EXPORTS:
            continue
        ordinal, = unpack("<H", ordinal_table + 2 * i)
        if ordinal >= functions:
            raise ValueError("invalid MA hardware export ordinal")
        address, = unpack("<I", function_table + 4 * ordinal)
        if export_rva <= address < export_rva + export_size:
            raise ValueError("forwarded MA hardware exports are not supported")
        offset(address, 1, executable=True)
        found.add(name)
    missing = HW_EXPORTS - found
    if missing:
        raise ValueError("MA hardware DLL missing exports: " + ", ".join(sorted(missing)))
    return path


def validate_ma_hw_settings(value: object) -> dict[str, str]:
    """Normalize the ma_hw_backend setting; an empty object disables it."""
    if not isinstance(value, dict):
        raise ValueError("ma_hw_backend must be an object")
    if set(value) - {"helper", "wine", "ma2", "ma3", "ma5"}:
        raise ValueError("unknown ma_hw_backend setting")
    if any(not isinstance(v, str) or not v or "\0" in v for v in value.values()):
        raise ValueError("ma_hw_backend values must be nonempty paths or command names")
    if not value:
        return {}
    if not any(g in value for g in ("ma2", "ma3", "ma5")):
        raise ValueError("ma_hw_backend requires a chip DLL path")
    helper = Path(value.get("helper", "")).expanduser().resolve()
    if not value.get("helper") or not helper.is_file():
        raise ValueError("MA hardware helper file does not exist")
    result = {"helper": str(helper)}
    for generation in ("ma2", "ma3", "ma5"):
        if generation in value:
            result[generation] = str(validate_hw_dll(value[generation]))
    if sys.platform != "win32" or "wine" in value:
        wine = value.get("wine", "wine")
        resolved = shutil.which(wine)
        if sys.platform != "win32" and resolved is None:
            raise ValueError("MA hardware Wine executable was not found")
        result["wine"] = str(Path(resolved).resolve()) if resolved else wine
    return result


def ma_hw_machine_properties(value: object, generation: str | None) -> str:
    settings = validate_ma_hw_settings(value)
    if generation not in settings:
        return ""
    if generation != "ma5":
        raise ValueError("MA-2/MA-3 require a verified generation-specific hardware backend")
    # QEMU keyval escapes a literal comma by doubling it; no shell is involved.
    def escaped(text: str) -> str:
        return text.replace(",", ",,")
    properties = [f"{generation}-hw-dll={escaped(settings[generation])}",
                  "ma-hw-helper=" + escaped(settings["helper"])]
    if "wine" in settings:
        properties.append("ma-hw-wine=" + escaped(settings["wine"]))
    return ",".join(properties)
