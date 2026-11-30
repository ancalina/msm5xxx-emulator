"""Inspect user-owned MA audio libraries without executing them."""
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


MA7_EXPORTS = frozenset({
    "Hw_Initialize", "Hw_Terminate", "Hw_Generate", "Hw_GenerateEx",
    "Hw_GetInfo", "Hw_SetInfo", "Hw_WriteReg", "Hw_ReadReg", "DllMain",
})


def validate_ma7_library(filename: str) -> Path:
    """Require an ELF64 aarch64 shared library with defined executable exports.

    This is a structural ABI check, not a promise that arbitrary native code is
    trustworthy. No ctypes/dlopen or other code execution occurs here.
    """
    path = Path(filename).expanduser().resolve()
    if not path.is_file() or not 64 <= path.stat().st_size <= 64 * 1024 * 1024:
        raise ValueError("MA-7 library must be a file of at most 64 MiB")
    data = path.read_bytes()

    def unpack(fmt, offset):
        length = struct.calcsize(fmt)
        if offset < 0 or offset > len(data) - length:
            raise ValueError("truncated MA-7 ELF structure")
        return struct.unpack_from(fmt, data, offset)

    def region(offset, length):
        if offset < 0 or length < 0 or offset > len(data) - length:
            raise ValueError("unbacked MA-7 ELF region")
        return data[offset:offset + length]

    if data[:7] != b"\x7fELF\x02\x01\x01":
        raise ValueError("MA-7 library must be ELF64 little-endian aarch64")
    kind, machine, version, _, phoff, shoff, _, ehsize, phsize, phnum, shsize, shnum, _ = unpack("<HHIQQQIHHHHHH", 16)
    if (kind != 3 or machine != 183 or version != 1 or ehsize != 64 or
            phsize != 56 or not 1 <= phnum <= 4096 or shsize != 64 or not shnum):
        raise ValueError("invalid MA-7 aarch64 shared library headers")
    region(phoff, phnum * phsize)
    region(shoff, shnum * shsize)
    executable = []
    for index in range(phnum):
        typ, flags, offset, va, _, filesz, memsz, _ = unpack("<IIQQQQQQ", phoff + index * phsize)
        region(offset, filesz)
        if filesz > memsz or typ == 1 and flags & 3 == 3:
            raise ValueError("invalid or writable-executable MA-7 ELF segment")
        if typ == 1 and flags & 1:
            executable.append((va, filesz))
        if typ == 2:
            if filesz % 16:
                raise ValueError("invalid MA-7 ELF dynamic table")
            for at in range(offset, offset + filesz, 16):
                tag, value = unpack("<qQ", at)
                if tag == 0:
                    break
                if tag == 22 or tag == 30 and value & 4:
                    raise ValueError("MA-7 text relocations are unsupported")
    found = set()
    for index in range(shnum):
        _, typ, _, _, offset, size, link, _, _, entry = unpack("<IIQQQQIIQQ", shoff + index * shsize)
        if typ != 11:
            continue
        if entry != 24 or size % entry or link >= shnum:
            raise ValueError("invalid MA-7 dynamic symbol table")
        region(offset, size)
        strings = unpack("<IIQQQQIIQQ", shoff + link * shsize)
        if strings[1] != 3:
            raise ValueError("invalid MA-7 symbol string table")
        names = region(strings[4], strings[5])
        for at in range(offset, offset + size, entry):
            name, info, other, section, value, _ = unpack("<IBBHQQ", at)
            if name >= len(names) or (end := names.find(b"\0", name, min(len(names), name + 4096))) < 0:
                raise ValueError("unterminated MA-7 symbol name")
            symbol = names[name:end].decode("ascii", "replace")
            if symbol not in MA7_EXPORTS:
                continue
            if (section == 0 or info & 15 != 2 or info >> 4 not in (1, 2)
                    or other & 3 not in (0, 3)):
                continue
            if not any(va <= value < va + length for va, length in executable):
                raise ValueError("MA-7 export is not executable")
            found.add(symbol)
    missing = MA7_EXPORTS - found
    if missing:
        raise ValueError("MA-7 library missing exports: " + ", ".join(sorted(missing)))
    return path


def extract_ma5_voice_rom(filename: str) -> bytes:
    """Read a raw 16 KiB ROM or a known-layout user-owned MA5 DLL, without loading it.

    The address is version-specific; an unknown DLL is rejected instead of
    guessing. Other versions can be used by importing their independently
    extracted raw ROM. The project contains no vendor ROM bytes.
    """
    import hashlib
    path = Path(filename).expanduser().resolve()
    if not path.is_file() or not 0x4000 <= path.stat().st_size <= 64 * 1024 * 1024:
        raise ValueError("Select a raw 16 KiB MA-5 voice ROM or supported MA5 DLL")
    data = path.read_bytes()
    if len(data) == 0x4000:
        return data
    if hashlib.sha256(data).hexdigest() != "953a01844c11b092e40f453886be857259266e231123eb87a3dfc49267ebff51":
        raise ValueError("Unknown MA5 DLL version; import its raw 16 KiB voice ROM instead")
    validate_hw_dll(str(path))
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    sections = struct.unpack_from("<H", data, pe + 6)[0]
    optional_size = struct.unpack_from("<H", data, pe + 20)[0]
    image_base = struct.unpack_from("<I", data, pe + 24 + 28)[0]
    rva = 0x10024FB4 - image_base
    for index in range(sections):
        at = pe + 24 + optional_size + 40 * index
        _, va, raw_size, raw = struct.unpack_from("<IIII", data, at + 8)
        if va <= rva and rva - va <= raw_size - 0x4000:
            return data[raw + rva - va:raw + rva - va + 0x4000]
    raise ValueError("MA5 voice ROM address is not backed by file data")


def validate_ma5_rom(filename: str) -> Path:
    """A user-provided raw voice ROM is data, never executable code."""
    path = Path(filename).expanduser().resolve()
    if not path.is_file() or path.stat().st_size != 0x4000:
        raise ValueError("MA-5 voice ROM must contain exactly 16384 bytes")
    return path


def validate_ma_hw_settings(value: object) -> dict[str, str]:
    """Normalize the ma_hw_backend setting; an empty object disables it."""
    if not isinstance(value, dict):
        raise ValueError("ma_hw_backend must be an object")
    if set(value) - {"helper", "wine", "ma2", "ma3", "ma5", "ma7", "ma7_fallback", "ma5_rom"}:
        raise ValueError("unknown ma_hw_backend setting")
    if any(not isinstance(v, str) or not v or "\0" in v for v in value.values()):
        raise ValueError("ma_hw_backend values must be nonempty paths or command names")
    if not value:
        return {}
    if "ma7" in value:
        if set(value) - {"ma7", "ma7_fallback", "ma5_rom"}:
            raise ValueError("ma7 cannot be mixed with the helper backend")
        result = {"ma7": str(validate_ma7_library(value["ma7"]))}
        if "ma7_fallback" in value:
            result["ma7_fallback"] = str(validate_ma7_library(value["ma7_fallback"]))
        if "ma5_rom" in value:
            result["ma5_rom"] = str(validate_ma5_rom(value["ma5_rom"]))
        return result
    if "ma7_fallback" in value or "ma5_rom" in value:
        raise ValueError("MA-7 options require a ma7 library")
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
    if "ma7" in settings:
        if generation not in ("ma2", "ma3", "ma5"):
            return ""
        names = {"ma7": "ma7-hw-so", "ma7_fallback": "ma7-hw-fallback-so", "ma5_rom": "ma7-ma5-rom"}
        return ",".join(names[key] + "=" + value.replace(",", ",,") for key, value in settings.items())
    if generation not in settings:
        return ""
    # Legacy models translate their decoded state to the same MA-5 interface.
    # QEMU keyval escapes a literal comma by doubling it; no shell is involved.
    def escaped(text: str) -> str:
        return text.replace(",", ",,")
    properties = [f"{generation}-hw-dll={escaped(settings[generation])}",
                  "ma-hw-helper=" + escaped(settings["helper"])]
    if "wine" in settings:
        properties.append("ma-hw-wine=" + escaped(settings["wine"]))
    return ",".join(properties)
