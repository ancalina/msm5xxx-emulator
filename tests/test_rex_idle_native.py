import pathlib
import shutil
import subprocess
import tempfile
import unittest


class RexIdleNativeTest(unittest.TestCase):
    @unittest.skipUnless(shutil.which('cc'), 'C compiler unavailable')
    def test_native_admission_rejects_ready_tasks_and_corrupt_lists(self):
        source = r'''
#include <assert.h>
#include "msm5xxx-rex-idle.h"
static uint32_t ram[1024];
static uint32_t last_read;
static bool read_word(void *opaque, uint32_t address, uint32_t *value) {
    last_read = address;
    if ((address & 3) || address >= sizeof(ram)) return false;
    *value = ram[address / 4]; return true;
}
#define PUT(a,v) (ram[(a)/4] = (v))
#define CHECK() msm5xxx_rex_all_blocked(read_word, 0, 4, 32, 256, false)
int main(void) {
    PUT(4,256); PUT(32+24,128);
    PUT(128+28,32); PUT(128+24,256); PUT(128+16,4); PUT(256+28,128);
    assert(CHECK());
    PUT(128+12,4); assert(!CHECK()); PUT(128+12,0);
    PUT(128+16,0); assert(!CHECK()); PUT(128+16,4);
    PUT(4,128); assert(!CHECK()); PUT(4,256);
    PUT(128+28,0); assert(!CHECK()); PUT(128+28,32);
    PUT(128+24,128); assert(!CHECK()); PUT(128+24,256);
    PUT(256+24,128); assert(!CHECK()); PUT(256+24,0);
    PUT(256+16,1); assert(!CHECK()); PUT(256+16,0);
    PUT(128+24,4096); assert(!CHECK());
    PUT(128+24,0xfffffffc); assert(!CHECK());
    PUT(128+24,0); PUT(128+28,256); PUT(128+32,32);
    PUT(256+28,0); PUT(256+32,128);
    PUT(32+28,128);
    assert(msm5xxx_rex_all_blocked(read_word,0,4,32,256,true));
    PUT(128+24,1);
    assert(!msm5xxx_rex_all_blocked(read_word,0,4,32,256,true));
    PUT(128+24,0); PUT(128+16,0); PUT(128+48,1);
    assert(msm5xxx_rex_all_blocked(read_word,0,4,32,256,true));
    PUT(128+48,0);
    assert(!msm5xxx_rex_all_blocked(read_word,0,4,32,256,true));
    PUT(128+16,4); PUT(128+48,0); PUT(128+80,0);
    assert(msm5xxx_rex_all_blocked(read_word,0,4,32,256,2));
    PUT(128+80,1); PUT(128+16,0); PUT(128+24,1);
    assert(msm5xxx_rex_all_blocked(read_word,0,4,32,256,2));
    PUT(128+80,0);
    assert(!msm5xxx_rex_all_blocked(read_word,0,4,32,256,2));
    PUT(32+36,128); PUT(128+36,256); PUT(128+40,32);
    PUT(256+32,0); PUT(256+36,0); PUT(256+40,128); PUT(128+16,4); PUT(128+32,0);
    assert(msm5xxx_rex_all_blocked(read_word,0,4,32,256,3));
    PUT(128+32,1);
    assert(!msm5xxx_rex_all_blocked(read_word,0,4,32,256,3));
    PUT(128+44,1);
    assert(msm5xxx_rex_all_blocked(read_word,0,4,32,256,3));
    PUT(128+44,0);
    assert(!msm5xxx_rex_all_blocked(read_word,0,4,32,256,3));
    PUT(32+28,128); PUT(128+28,256); PUT(128+32,32);
    PUT(256+28,0); PUT(256+32,128); PUT(128+36,0);
    PUT(128+24,1); PUT(128+16,4);
    assert(msm5xxx_rex_all_blocked(read_word,0,4,32,256,4));
    PUT(128+12,4);
    assert(!msm5xxx_rex_all_blocked(read_word,0,4,32,256,4));
    PUT(32+24,128); PUT(128+24,256); PUT(128+28,32);
    PUT(256+24,0); PUT(256+28,128); PUT(128+32,0); PUT(256+32,0);
    PUT(128+12,0); PUT(128+44,0);
    assert(msm5xxx_rex_all_blocked(read_word,0,4,32,256,5));
    PUT(128+16,0);
    assert(!msm5xxx_rex_all_blocked(read_word,0,4,32,256,5));
    PUT(128+44,1);
    assert(msm5xxx_rex_all_blocked(read_word,0,4,32,256,5));
    assert(!msm5xxx_rex_all_blocked(read_word,0,4,32,256,6));
    last_read = UINT32_MAX;
    assert(!msm5xxx_rex_all_blocked(read_word,0,4,0xfffffff0,256,5));
    assert(last_read == UINT32_MAX);
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            (root / 'test.c').write_text(source)
            header = pathlib.Path(__file__).resolve().parents[1] / 'native/qemu'
            subprocess.run(['cc', '-std=c99', '-Wall', '-Werror', '-I', str(header),
                            str(root / 'test.c'), '-o', str(root / 'test')], check=True, capture_output=True)
            subprocess.run([str(root / 'test')], check=True)
