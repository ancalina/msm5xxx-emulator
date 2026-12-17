"""Exercise GPIO raster select and clock edges with synthetic signals."""
from pathlib import Path
import subprocess
import tempfile
import unittest


class GPIO728RasterNativeTests(unittest.TestCase):
    def test_chip_select_frames_rising_edge_data(self):
        root = Path(__file__).resolve().parents[1]
        native = root / 'native/qemu'
        harness = r'''
#include <assert.h>
#include <stdint.h>
#include "msm5xxx-poc-gpio-raster.h"

int main(void) {
    MSM5xxxGPIO728Raster raster;
    uint16_t event = 0;

    msm5xxx_gpio728_raster_reset(&raster);
    assert(!msm5xxx_gpio728_raster_select(&raster, false, &event));
    assert(msm5xxx_gpio728_raster_select(&raster, true, &event));
    assert(event == 0x8000);
    assert(!msm5xxx_gpio728_raster_select(&raster, true, &event));

    assert(!msm5xxx_gpio728_raster_clock(&raster, false, false, &event));
    assert(msm5xxx_gpio728_raster_clock(&raster, true, true, &event));
    assert(event == 1);
    assert(!msm5xxx_gpio728_raster_clock(&raster, true, false, &event));
    assert(!msm5xxx_gpio728_raster_clock(&raster, false, false, &event));
    assert(msm5xxx_gpio728_raster_clock(&raster, true, false, &event));
    assert(event == 0);

    assert(msm5xxx_gpio728_raster_select(&raster, false, &event));
    assert(event == 0x4000);
    assert(!msm5xxx_gpio728_raster_clock(&raster, false, true, &event));
    assert(!msm5xxx_gpio728_raster_clock(&raster, true, true, &event));

    msm5xxx_gpio728_raster_reset(&raster);
    assert(!raster.selected && !raster.clock_high);
    return 0;
}
'''
        tmp = root.parent / 'tmp'
        tmp.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=tmp) as directory:
            source = Path(directory) / 'test.c'
            executable = Path(directory) / 'test'
            source.write_text(harness)
            subprocess.run([
                'cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                '-I', str(native), str(source), '-o', str(executable),
            ], check=True)
            subprocess.run([str(executable)], check=True)


if __name__ == '__main__':
    unittest.main()
