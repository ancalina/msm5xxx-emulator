"""Compile and exercise the shared GPIO pending bank without QEMU headers."""
import subprocess
import tempfile
import unittest
from pathlib import Path


class GPIOIRQBankTests(unittest.TestCase):
    def test_edges_polarity_mask_and_independent_ack(self):
        include = Path(__file__).resolve().parents[1] / "native/qemu"
        source = r'''
#include <assert.h>
#include "msm5xxx-gpio-irq.h"
int main(void) {
    uint32_t pending = 0;
    assert(msm5xxx_gpio_irq_edge(pending, 0x80000000u, 0, 1, 0, ~0u) == 0);
    assert(msm5xxx_gpio_irq_edge(pending, 0x80000000u, 0, 1, ~0u, 0) == 0);
    assert(msm5xxx_gpio_irq_edge(pending, 1, 1, 1, ~0u, ~0u) == 0);
    pending = msm5xxx_gpio_irq_edge(pending, 0x80000000u, 0, 1, ~0u, ~0u);
    pending = msm5xxx_gpio_irq_edge(pending, 2, 1, 0, ~0u, 0);
    assert(pending == 0x80000002u);
    assert(msm5xxx_gpio_irq_ack(pending, 4) == pending);
    pending = msm5xxx_gpio_irq_ack(pending, 2);
    assert(pending == 0x80000000u);
    assert(msm5xxx_gpio_irq_ack(pending, 0x80000000u) == 0);
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path / "check.c").write_text(source)
            subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                            "-I", str(include), str(path / "check.c"),
                            "-o", str(path / "check")], check=True, capture_output=True)
            subprocess.run([str(path / "check")], check=True, capture_output=True)
