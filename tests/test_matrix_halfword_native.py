"""Exercise the native active-low matrix combiner independently of QEMU."""
from native_source import read_native_source
import subprocess
import tempfile
import unittest
from pathlib import Path

class MatrixHalfwordTests(unittest.TestCase):
    def test_row_selection_release_and_shared_bits(self):
        source = read_native_source(Path(__file__).resolve().parents[1] /
                  "native/qemu/msm5xxx-poc.c")
        start = source.index("static uint16_t msm5xxx_poc_halfword_sense(")
        opening = source.index("{", start)
        depth = 0
        end = opening
        while end < len(source):
            depth += (source[end] == "{") - (source[end] == "}")
            end += 1
            if depth == 0:
                break
        harness = "#include <stdint.h>\n#include <stdbool.h>\n#include <assert.h>\n" + source[start:end] + r"""
int main(void) {
    const unsigned senses[] = {14, 13, 11, 7};
    /* Every shared-bit combination survives a released key. */
    for (unsigned backing = 0; backing <= 0xffff; backing++) {
        assert(msm5xxx_poc_halfword_sense(backing, 0, false, 0, 14) ==
               ((backing & 0xfff0) | 15));
    }
    for (unsigned row = 0; row < 6; row++) {
        for (unsigned col = 0; col < 4; col++) {
            /* All rows selected: presence. No rows selected: no key. */
            assert(msm5xxx_poc_halfword_sense(0x61f2, 0, true, row,
                                             senses[col]) == (0x61f0 | senses[col]));
            assert(msm5xxx_poc_halfword_sense(0x61f2, 0x3f00, true, row,
                                             senses[col]) == 0x61ff);
            for (unsigned selected = 0; selected < 6; selected++) {
                unsigned output = 0x3f00 & ~(1u << (selected + 8));
                assert(msm5xxx_poc_halfword_sense(0x61f2, output, true, row,
                    senses[col]) == (0x61f0 | (row == selected ? senses[col] : 15)));
            }
        }
    }
    assert(msm5xxx_poc_halfword_sense(0x61f2, 0, true, 6, 14) == 0x61ff);
    assert(msm5xxx_poc_halfword_sense(0x61f2, 0, true, 255, 14) == 0x61ff);
    assert(msm5xxx_poc_halfword_sense(0x61f2, 0, true, 0, 2) == 0x61ff);
}
"""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "check.c").write_text(harness)
            subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                            str(path / "check.c"), "-o", str(path / "check")], check=True)
            subprocess.run([str(path / "check")], check=True)


if __name__ == "__main__":
    unittest.main()
