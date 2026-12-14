import subprocess
import tempfile
import unittest
from pathlib import Path


class NativeBlockRegistryTests(unittest.TestCase):
    def test_blocks_register_from_their_own_files_in_name_order(self) -> None:
        core = Path(__file__).resolve().parents[1] / "native/qemu"
        harness = r'''#include "msm5xxx-poc-blocks.h"
#include <assert.h>
#include <string.h>

static int calls;
static void count(struct MSM5xxxPOCMachineState *s) { calls++; }
static MSM5xxxPOCBlock uart = { .name = "uart", .init = count };
static MSM5xxxPOCBlock sbi = { .name = "sbi", .init = count };
static MSM5xxxPOCBlock gpio = { .name = "gpio" };
MSM5XXX_POC_BLOCK(uart)
MSM5XXX_POC_BLOCK(sbi)
MSM5XXX_POC_BLOCK(gpio)

int main(void)
{
    const char *order[] = { "gpio", "sbi", "uart" };
    int i = 0;
    MSM5XXX_POC_FOR_EACH_BLOCK(b) {
        assert(strcmp(b->name, order[i++]) == 0);
        if (b->init) {
            b->init(0);
        }
    }
    assert(i == 3 && calls == 2);
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "harness.c"
            binary = Path(tmp) / "harness"
            source.write_text(harness)
            subprocess.run(["cc", "-std=gnu11", "-Wall", "-Werror", "-I", str(core), str(source),
                            str(core / "msm5xxx-poc-blocks.c"), "-o", str(binary)], check=True)
            subprocess.run([str(binary)], check=True)


if __name__ == "__main__":
    unittest.main()
