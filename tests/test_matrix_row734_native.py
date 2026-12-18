"""Synthetic coverage for the row734 physical matrix register map."""
from native_source import read_native_source
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from native_sanitizers import native_sanitizers


def native_function(source, name):
    match = re.search(r"^static [^\n]*\b" + re.escape(name) + r"\(", source, re.M)
    if match is None:
        raise AssertionError("native function missing: " + name)
    opening = source.index("{", match.start())
    depth = 1
    end = opening + 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[match.start():end] + "\n"


def compile_and_run(code):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory)
        (path / "check.c").write_text(code)
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                        native_sanitizers(), "-fno-sanitize-recover=all",
                        str(path / "check.c"), "-o", str(path / "check")], check=True)
        subprocess.run([str(path / "check")], check=True)


class MatrixRow734Tests(unittest.TestCase):
    def test_row_select_port_senses_the_common_gpio_bank(self):
        source = read_native_source(Path(__file__).resolve().parents[1] /
                "native/qemu/msm5xxx-poc.c")
        helper = native_function(source, "msm5xxx_poc_matrix_wire_register")
        compile_and_run("#include <stdint.h>\n#include <assert.h>\n#define MSM5XXX_POC_MSM_BASE 0x03000000u\n" + helper + r'''
int main(void) {
    assert(msm5xxx_poc_matrix_wire_register(0x03000734) == 0x0300072c);
    assert(msm5xxx_poc_matrix_wire_register(0x03000728) == 0x0300072c);
    assert(msm5xxx_poc_matrix_wire_register(0x03000724) == 0x0300072c);
    assert(msm5xxx_poc_matrix_wire_register(0x03000720) == 0x0300072c);
    assert(msm5xxx_poc_matrix_wire_register(0x03000634) == 0);
}
''')
