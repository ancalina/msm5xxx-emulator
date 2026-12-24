"""Compile actual shared wrappers, LCD fallback, and registration loop."""
from native_source import read_native_source
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / 'native/qemu/msm5xxx-poc.c'


def function(source, name):
    match = re.search(r'^static [^;\n]*\b' + name + r'\([^;]*?\)\n\{', source, re.M)
    if not match:
        raise AssertionError(name)
    opening = source.index('{', match.start())
    depth, end = 1, opening + 1
    while depth:
        depth += (source[end] == '{') - (source[end] == '}')
        end += 1
    return source[match.start():end]


class SharedLCDTests(unittest.TestCase):
    def test_actual_wrappers_and_mapping(self):
        source = read_native_source(SOURCE)
        names = ('msm5xxx_poc_lcd_read', 'msm5xxx_poc_lcd_write',
                 'msm5xxx_poc_ma5_shared_lcd_port', 'msm5xxx_poc_ma5_shared_lcd_route',
                 'msm5xxx_poc_ma5_shared_lcd_read', 'msm5xxx_poc_ma5_shared_lcd_write')
        actual = '\n'.join(function(source, name) for name in names)
        route = function(source, 'msm5xxx_poc_ma5_shared_lcd_route')
        self.assertNotIn('get_pc', route)
        self.assertNotIn('audio_site', route)
        internal = (SOURCE.parent / 'msm5xxx-poc-internal.h').read_text()
        busy_cycles = re.search(r'^#define MSM5XXX_POC_LCD_BUSY_CYCLES \d+$', internal, re.M)
        self.assertIsNotNone(busy_cycles)
        begin = source.index('    for (i = 0; i < MSM5XXX_POC_LCD_PORTS; i++) {', source.index('"msm5xxx-poc.lcd-aperture"'))
        end = source.index('    if (s->direct_lcd_enabled)', begin)
        registration = source[begin:end]
        self.assertIn('if (!s->audio_ma2 && !s->audio_shared_lcd) {', source)
        self.assertNotIn('} else if (!s->audio_ma2 && !s->audio_shared_lcd) {', source)
        ops_start = source.index('static const MemoryRegionOps msm5xxx_poc_ma5_shared_lcd_ops =')
        ops = source[ops_start:source.index('\n};', ops_start)+3]
        harness = r'''
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <assert.h>
typedef uint64_t hwaddr;
typedef int MemTxResult;
typedef unsigned MemTxAttrs;
#define MEMTX_OK 0
#define MEMTX_ERROR 1
#define DEVICE_LITTLE_ENDIAN 0
#define MSM5XXX_POC_LCD_PORTS 4
#define MSM5XXX_POC_LCD_SIZE 0x1000
#define MSM5XXX_POC_UPPER_NOR_BASE 0x02800000
#define MSM5XXX_POC_UPPER_NOR_SIZE 0x00800000
static const hwaddr msm5xxx_poc_lcd_bases[4]={0x02000000,0x02800000,0x02c00000,0x02200000};
typedef struct CPUState { bool running; struct { bool can_do_io; } neg; } CPUState;
static CPUState cpu;
static uint64_t instruction_count;
static uint64_t icount_get_raw(void) { return instruction_count; }
#define CPU(x) (x)
typedef struct MSM5xxxPOCMachineState MSM5xxxPOCMachineState;
typedef struct { MSM5xxxPOCMachineState *machine; unsigned index; } MSM5xxxPOCLCDPort;
typedef struct { int id; } MemoryRegion;
typedef struct {
 MemTxResult (*read_with_attrs)(void*,hwaddr,uint64_t*,unsigned,MemTxAttrs);
 MemTxResult (*write_with_attrs)(void*,hwaddr,uint64_t,unsigned,MemTxAttrs);
 int endianness;
 struct { unsigned min_access_size,max_access_size; } valid,impl;
} MemoryRegionOps;
struct MSM5xxxPOCMachineState {
 CPUState *cpu;
 bool audio_enabled,audio_ma5,audio_ma2,audio_ma3,audio_shared_lcd;
 uint64_t ma5_byte_ns;
 uint32_t audio_base,audio_data_offset;
 uint8_t ma2_index,ma2_value;
 unsigned ma2_reads,ma2_writes;
 uint64_t lcd_reads[4],lcd_writes[4];
 uint8_t lcd_backing[4][4096];
 bool lcd_busy[4], lcd_status_active[4], lcd_status_read_pending[4];
 bool lcd_busy_timing_started[4];
 uint64_t lcd_busy_started[4];
 MSM5xxxPOCLCDPort lcd_port[4]; MemoryRegion lcd[4];
 uint32_t intel_x16_nor_base,intel_x16_nor_size,raw_nand_data_address;
 bool raw_nand_main_enabled;
};
static unsigned audio_calls,trace_calls;
static uint64_t msm5xxx_poc_backing_read(uint8_t*b,hwaddr o,unsigned n) {
 uint64_t v=0; memcpy(&v,b+o,n);return v;
}
static void msm5xxx_poc_backing_write(uint8_t*b,hwaddr o,uint64_t v,unsigned n) { memcpy(b+o,&v,n); }
static void msm5xxx_poc_lcd_trace_write(MSM5xxxPOCMachineState*s,hwaddr a,uint64_t v,unsigned n) {
 (void)s;(void)a;(void)v;(void)n;trace_calls++;
}
static MemTxResult msm5xxx_poc_audio_opaque_read(void*s,hwaddr o,uint64_t*v,unsigned n,MemTxAttrs a) {
 (void)s;(void)o;(void)v;(void)n;(void)a;return MEMTX_ERROR;
}
static MemTxResult msm5xxx_poc_audio_opaque_write(void*s,hwaddr o,uint64_t v,unsigned n,MemTxAttrs a) {
 (void)s;(void)o;(void)v;(void)n;(void)a;return MEMTX_ERROR;
}
/* MA2 ownership follows the selected page/index and byte-port protocol. */
static bool msm5xxx_poc_audio_read_owned(MSM5xxxPOCMachineState*s,hwaddr o,
                                         unsigned n,uint64_t*v) {
 audio_calls++;
 if(!s->audio_ma2 || n!=1 || o!=s->audio_data_offset || s->ma2_index!=0x81)
  return false;
 *v=s->ma2_value;s->ma2_reads++;return true;
}
static bool msm5xxx_poc_audio_write_owned(MSM5xxxPOCMachineState*s,hwaddr o,
                                          uint64_t v,unsigned n) {
 audio_calls++;
 if(!s->audio_ma2 || n!=1) return false;
 if(o==0 && v==0x81) { s->ma2_index=(uint8_t)v;s->ma2_writes++;return true; }
 if(o==s->audio_data_offset && s->ma2_index==0x81) {
  s->ma2_value=(uint8_t)v;s->ma2_writes++;return true;
 }
 return false;
}
'''
        setup = r'''
static const MemoryRegionOps msm5xxx_poc_lcd_ops={0};
static const MemoryRegionOps *registered[4];
static unsigned initialized;
#define OBJECT(x) (x)
static void *get_system_memory(void) { return NULL; }
static void memory_region_init_io(MemoryRegion*r,void*m,const MemoryRegionOps*ops,void*p,const char*n,unsigned size) {
 (void)m;(void)n;(void)size; MSM5xxxPOCLCDPort*port=p;r->id=port->index;registered[port->index]=ops;initialized++;
}
static void memory_region_add_subregion(void*m,hwaddr b,MemoryRegion*r) {(void)m;(void)b;(void)r;}
static hwaddr msm5xxx_poc_upper_nor_base(const MSM5xxxPOCMachineState*s) { (void)s; return MSM5XXX_POC_UPPER_NOR_BASE; }
static void register_ports(MSM5xxxPOCMachineState*s,bool upper_nor_enabled,bool direct_x16_nor_enabled) {
 void *machine=NULL;unsigned i;
'''+registration+r'''
}
int main(void) {
 MSM5xxxPOCMachineState s={0}; uint64_t value=0; unsigned n;
 s.cpu=&cpu;s.audio_enabled=true;s.audio_ma2=true;
 s.audio_base=0x02c00000;s.audio_data_offset=4;
 assert(msm5xxx_poc_ma5_shared_lcd_port(&s)==2);
 assert(!s.audio_shared_lcd);
 register_ports(&s,false,false);
 assert(initialized==4 && s.audio_shared_lcd && registered[2]==&msm5xxx_poc_ma5_shared_lcd_ops);
 assert(registered[0]==&msm5xxx_poc_lcd_ops && registered[1]==&msm5xxx_poc_lcd_ops);
 assert(msm5xxx_poc_ma5_shared_lcd_ops.impl.max_access_size==4);
 assert(msm5xxx_poc_ma5_shared_lcd_ops.impl.min_access_size==1);
 MSM5xxxPOCLCDPort *p=&s.lcd_port[2];
 /* The shared byte ports belong to the MA2 index/data device by protocol. */
 assert(msm5xxx_poc_ma5_shared_lcd_write(p,0,0x81,1,0)==MEMTX_OK);
 assert(s.ma2_index==0x81 && s.ma2_writes==1 && s.lcd_writes[2]==0);
 assert(msm5xxx_poc_ma5_shared_lcd_write(p,4,0x42,1,0)==MEMTX_OK);
 assert(s.ma2_value==0x42 && s.ma2_writes==2 && s.lcd_writes[2]==0);
 assert(msm5xxx_poc_ma5_shared_lcd_read(p,4,&value,1,0)==MEMTX_OK && value==0x42);
 assert(s.ma2_reads==1 && s.lcd_reads[2]==0);
 /* A register the MA2 model does not own stays on the LCD backing. */
 assert(msm5xxx_poc_ma5_shared_lcd_write(p,0,0xee,1,0)==MEMTX_OK);
 assert(s.lcd_backing[2][0]==0xee && s.lcd_writes[2]==1);
 for(n=1;n<=4;n*=2) {
  assert(msm5xxx_poc_ma5_shared_lcd_write(p,8,0x12345678,n,0)==MEMTX_OK);
  assert(msm5xxx_poc_ma5_shared_lcd_read(p,8,&value,n,0)==MEMTX_OK);
  assert(value==(0x12345678u & (n==4?0xffffffffu:((1u<<(8*n))-1))));
 }
 assert(s.lcd_writes[2]==4 && s.lcd_reads[2]==3 && trace_calls==4);
 /* The LCD status/data register model is independent of audio ownership. */
 /* Each LCD command value 8 arms one status response. Busy timing starts on
  * the first backing bit-3 response; unarmed reads retain data backing. */
 MSM5xxxPOCLCDPort *status_port=&s.lcd_port[1];
 s.lcd_backing[1][0xc]=0xaa;
 assert(msm5xxx_poc_lcd_read(status_port,0xc,2)==0xaa &&
        !s.lcd_status_active[1] && !s.lcd_busy[1]);
 msm5xxx_poc_lcd_write(status_port,8,2,2);
 assert(msm5xxx_poc_lcd_read(status_port,0xc,2)==0xaa &&
        !s.lcd_status_active[1] && !s.lcd_busy[1]);
 s.lcd_backing[1][0xc]=0;
 instruction_count=17;
 msm5xxx_poc_lcd_write(status_port,8,8,2);
 assert(s.lcd_status_active[1] && s.lcd_status_read_pending[1] &&
        msm5xxx_poc_lcd_read(status_port,0xc,2)==0 &&
        !s.lcd_status_read_pending[1] && s.lcd_busy[1] &&
        !s.lcd_busy_timing_started[1]);
 s.lcd_backing[1][0xc]=8;
 msm5xxx_poc_lcd_write(status_port,8,8,2);
 assert(msm5xxx_poc_lcd_read(status_port,0xc,2)==8 &&
        s.lcd_busy_timing_started[1]);
 instruction_count+=MSM5XXX_POC_LCD_BUSY_CYCLES-1;
 msm5xxx_poc_lcd_write(status_port,8,8,2);
 assert(s.lcd_status_read_pending[1] &&
        msm5xxx_poc_lcd_read(status_port,0xc,2)==8 && s.lcd_busy[1]);
 instruction_count++;
 msm5xxx_poc_lcd_write(status_port,8,8,2);
 assert(msm5xxx_poc_lcd_read(status_port,0xc,2)==0 && !s.lcd_busy[1]);
 msm5xxx_poc_lcd_write(status_port,8,8,2);
 assert(s.lcd_status_active[1] && msm5xxx_poc_lcd_read(status_port,0xc,2)==0 &&
        !s.lcd_busy[1]);
 msm5xxx_poc_lcd_write(status_port,0xc,0xffff,2);
 assert(msm5xxx_poc_lcd_read(status_port,0xc,2)==0xffff && !s.lcd_busy[1]);
 msm5xxx_poc_lcd_write(status_port,8,9,2);
 assert(msm5xxx_poc_lcd_read(status_port,0xc,2)==0xffff && !s.lcd_busy[1]);
 msm5xxx_poc_lcd_write(status_port,8,8,2);
 assert(msm5xxx_poc_lcd_read(status_port,0xc,2)==0xfff7 && !s.lcd_busy[1]);

 /* With MA2 disabled, a lone port does not claim the shared aperture. */
 s.audio_ma2=false;s.audio_ma5=false;s.audio_ma3=false;
 assert(msm5xxx_poc_ma5_shared_lcd_port(&s)==-1);
 s.audio_ma2=true;s.audio_data_offset=2;
 assert(msm5xxx_poc_ma5_shared_lcd_port(&s)==2);
 for(n=2;n<=128;n*=64) {s.audio_base=0x02400000;s.audio_data_offset=n;assert(msm5xxx_poc_ma5_shared_lcd_port(&s)==-1);}
 s.audio_base=0x02c00ffe;s.audio_data_offset=4;assert(msm5xxx_poc_ma5_shared_lcd_port(&s)==-1);
 /* A skipped LCD region must not set the actual-registration flag. */
 s.audio_base=0x02c00000;s.audio_data_offset=4;s.audio_shared_lcd=false;
 s.raw_nand_main_enabled=true;s.raw_nand_data_address=s.audio_base;
 register_ports(&s,false,false);assert(!s.audio_shared_lcd);
 return 0;
}
'''
        with tempfile.TemporaryDirectory(prefix='ma5-shared-') as tmp:
            c = Path(tmp)/'harness.c'; binary=Path(tmp)/'harness'
            c.write_text(busy_cycles.group(0)+'\n'+harness+actual+'\n'+ops+'\n'+setup)
            compiled = subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror',str(c),'-o',str(binary)],capture_output=True,text=True)
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            subprocess.run([str(binary)],check=True,capture_output=True,text=True)


if __name__ == '__main__':
    unittest.main()
