"""Queued SBI completion, PMIC ADC transactions and source admission."""
from native_source import read_native_source
from pathlib import Path
import re
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from corpus import firmware_path
from msm5xxx_emulator.detection.devices.sbi.a00 import find_a00_bridge
from msm5xxx_emulator.detection.devices.sbi.projection import runtime_properties

class SBIA00Tests(unittest.TestCase):
    def test_source_variants_and_modified_loader(self):
        cases = (
            ('CDM-8615/T111BM1M01_0.174_JTAG/T111BM1M01_0.174_JTAG.bin', 0x25c75c),
            ('CDM-8910/T115VM3M01C2.169_JTAG/T115VM3M01C2.169_JTAG.bin', 0x27c350),
            ('CDM-8615/T111BW1M06_2.180_JTAG/T111BW1M06_2.180_JTAG.bin', 0x25c4ca),
            ('CDM-8910/T115BM3M06_0.194_JTAG/T115BM3M06_0.194_JTAG.bin', 0x2a58f6),
        )
        for name, entry in cases:
            with self.subTest(name=name):
                image = firmware_path('incoming-msm5xxx-all-manufacturers-20260726/Audiovox', name).read_bytes()
                self.assertEqual(find_a00_bridge(image), entry)
                cfg = SimpleNamespace(load_address=0, flash_size=len(image))
                self.assertEqual(runtime_properties(image, image, cfg)[0], 'sbi-a00=on')
                changed = bytearray(image); changed[entry + 0x10] ^= 1
                self.assertIsNone(find_a00_bridge(bytes(changed)))
                self.assertIsNone(runtime_properties(image, bytes(changed), cfg)[0])
        self.assertIsNone(find_a00_bridge(bytes(1024)))

    def test_actual_native_transactions_and_identify_aperture(self):
        source = read_native_source(Path(__file__).resolve().parents[1] / 'native/qemu/msm5xxx-poc.c')
        def function(name):
            match = re.search(r'^static [^\n]*(?:\n[^\n]*)?\b' + name + r'\(', source, re.M)
            self.assertIsNotNone(match, name)
            brace = source.index('{', match.end()); depth, end = 1, brace + 1
            while depth:
                depth += (source[end] == '{') - (source[end] == '}'); end += 1
            return source[match.start():end]
        fields = source[source.index('    uint8_t sbi_a00_backing['):source.index('    bool sbi_enabled;')]
        external = source[source.index('    bool external_intel_nv;'):source.index('    bool sbi_a00_enabled;')]
        harness = r'''
#include <assert.h>
#include "msm5xxx-pmic-serial.h"
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#define G_N_ELEMENTS(a) (sizeof(a) / sizeof((a)[0]))
typedef uint64_t hwaddr;
typedef struct {uint8_t *data;} MemoryRegion;
static uint8_t *memory_region_get_ram_ptr(MemoryRegion *r){return r->data;}
typedef struct {
''' + external + fields + r'''
MemoryRegion nor;
MSM5xxxPmic pmic;
} MSM5xxxPOCMachineState;
''' + '\n'.join(function(n) for n in (
            'msm5xxx_poc_backing_read', 'msm5xxx_poc_backing_write',
            'msm5xxx_poc_external_intel_probe_read', 'msm5xxx_poc_external_intel_probe_write',
            'msm5xxx_poc_external_intel_reset', 'msm5xxx_poc_sbi_a00_reset', 'msm5xxx_poc_sbi_a00_transfer', 'msm5xxx_poc_sbi_a00_read',
            'msm5xxx_poc_sbi_a00_write', 'msm5xxx_poc_sbi_a80_read', 'msm5xxx_poc_sbi_a80_write')) + r'''
static void wr(MSM5xxxPOCMachineState *s,unsigned o,unsigned v,unsigned n){msm5xxx_poc_sbi_a00_write(s,o,v,n);}
static void start(MSM5xxxPOCMachineState *s){wr(s,0x10,0,1);wr(s,0x10,1,1);}
int main(void){
 MSM5xxxPOCMachineState s={0};s.pmic.adc_value=194;wr(&s,4,0x22,4);
 assert(!msm5xxx_poc_sbi_a80_read(&s,0,4));
 wr(&s,0xc,0x3040,2);start(&s);
 assert(s.pmic.a00[0x30]==0x40 && !s.pmic.a00[0x34]);
 assert(msm5xxx_poc_sbi_a80_read(&s,0,4)==0x10000);
 msm5xxx_poc_sbi_a80_write(&s,0,0x10000,4);assert(!s.sbi_a00_completion);
 wr(&s,0xc,0x3200,2);start(&s);
 wr(&s,0xc,0xb400,2);wr(&s,0xc,0xb300,2);start(&s);
 assert(msm5xxx_poc_sbi_a00_read(&s,0xc,2)==1);
 assert(msm5xxx_poc_sbi_a00_read(&s,0x10,2)==194);
 assert(msm5xxx_poc_sbi_a00_read(&s,0xc,2)==1);
 assert(msm5xxx_poc_sbi_a80_read(&s,2,1)==1);
 msm5xxx_poc_sbi_a80_write(&s,2,1,1);assert(!s.sbi_a00_completion);
 wr(&s,0xc,0x1001,2);wr(&s,0xc,0x1102,2);wr(&s,0xc,0x1203,2);start(&s);
 assert(s.pmic.a00[0x10]==1 && s.pmic.a00[0x11]==2 && s.pmic.a00[0x12]==3);
 msm5xxx_poc_sbi_a80_write(&s,0,0x10000,4);
 for(unsigned i=0;i<5;i++)wr(&s,0xc,0x1004,2);
 start(&s);assert(!s.sbi_a00_completion && s.pmic.a00[0x10]==1);
 wr(&s,4,0x21,4);wr(&s,0xc,0x1004,2);start(&s);
 assert(!s.sbi_a00_completion && s.pmic.a00[0x10]==1);
 start(&s);assert(!s.sbi_a00_completion);
 wr(&s,4,0x22,4);wr(&s,0xc,0x10,1);start(&s);
 assert(!s.sbi_a00_completion && s.pmic.a00[0x10]==1);
 assert(msm5xxx_poc_sbi_a80_read(&s,4,1)==0);
 msm5xxx_poc_sbi_a80_write(&s,4,0xffff,2);
 assert(!s.sbi_a00_completion);
 msm5xxx_poc_sbi_a00_reset(&s);
 assert(!s.sbi_a00_count && !s.sbi_a00_completion && !s.pmic.a00[0x30]);
 assert(s.pmic.adc_value==194);
 s.pmic.battery_enabled=true;s.pmic.battery_a00=true;
 s.pmic.battery_selector=0x42;s.pmic.battery_value=173;wr(&s,4,0x22,4);
 for(unsigned mux=0;mux<128;mux+=2){
  wr(&s,0xc,0x3000|mux,2);start(&s);wr(&s,0xc,0x3200,2);start(&s);
  wr(&s,0xc,0xb300,2);start(&s);
  assert(msm5xxx_poc_sbi_a00_read(&s,0xc,2)==(mux==0x42?173:194));
 }
 s.pmic.battery_a00=false;wr(&s,0xc,0x3042,2);start(&s);
 wr(&s,0xc,0x3200,2);start(&s);wr(&s,0xc,0xb300,2);start(&s);
 assert(msm5xxx_poc_sbi_a00_read(&s,0xc,2)==194);

 static uint8_t rom[0x400004];rom[0x400000]=0x12;rom[0x400001]=0x34;
 s.nor.data=rom;s.external_intel_fields[3]=0x400000;
 s.external_intel_fields[4]=0xb0;s.external_intel_fields[5]=0xb1;
 assert(msm5xxx_poc_external_intel_probe_read(&s,0,2)==0x3412);
 msm5xxx_poc_external_intel_probe_write(&s,0,0x90,2);
 assert(msm5xxx_poc_external_intel_probe_read(&s,0,2)==0xb0);
 assert(msm5xxx_poc_external_intel_probe_read(&s,2,1)==0xb1);
 msm5xxx_poc_external_intel_probe_write(&s,0,0xff,2);
 assert(msm5xxx_poc_external_intel_probe_read(&s,0,2)==0x3412);
 msm5xxx_poc_external_intel_probe_write(&s,0,0x90,2);
 msm5xxx_poc_external_intel_reset(&s);
 assert(msm5xxx_poc_external_intel_probe_read(&s,0,2)==0x3412);
 assert(rom[0x400000]==0x12 && rom[0x400001]==0x34);return 0;
}
'''
        with tempfile.TemporaryDirectory(prefix='sbi-a00-') as directory:
            path = Path(directory); (path / 'check.c').write_text(harness)
            native = Path(__file__).resolve().parents[1] / 'native/qemu'
            subprocess.run(['cc', '-I', str(native), str(native / 'msm5xxx-pmic-serial.c'), '-std=c11', '-Wall', '-Wextra', '-Werror', '-Wno-unused-parameter',
                            '-fsanitize=undefined', '-fno-sanitize-recover=undefined',
                            str(path / 'check.c'), '-o', str(path / 'check')], check=True)
            subprocess.run([str(path / 'check')], check=True)
