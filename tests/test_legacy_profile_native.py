"""Cross-check native legacy admission against the original ROM signatures."""
from native_source import read_native_source
from pathlib import Path
import subprocess
import tempfile
import unittest
from corpus import firmware_path, snippet
from msm5xxx_emulator.detection.registry import device_domain
find_legacy_cdma_profile = device_domain('baseband.rules').find_legacy_cdma_profile


class LegacyProfileNativeTests(unittest.TestCase):
    def test_native_gate_admits_synthetic_indexed_profile_and_rejects_mutations(self):
        native=Path(__file__).resolve().parents[1]/'native/qemu'
        source=read_native_source(native/'msm5xxx-poc.c')
        def extract(name):
            at=source.rindex('bool '+name+'('); start=source.index('{',at)
            depth=1; end=start+1
            while depth:
                depth+=(source[end]=='{')-(source[end]=='}'); end+=1
            return source[at:end]
        gate=extract('msm5xxx_poc_legacy_gate')
        literal=extract('msm5xxx_poc_thumb_literal')
        harness=r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
typedef struct { bool legacy_cdma,legacy_profile_enabled,legacy_profile_checked,legacy_profile_valid; uint32_t legacy_profile[9],legacy_masks_i,legacy_masks_q,primary_nor_size; } MSM5xxxPOCMachineState;
static uint8_t rom[4096];
static uint32_t decoder_target;
static void cpu_physical_memory_read(uint32_t a, void *out, size_t n) { assert(a+n<=sizeof(rom)); memcpy(out,rom+a,n); }
static uint16_t lduw_le_p(const uint8_t *p) { return p[0]|((uint16_t)p[1]<<8); }
static uint32_t msm5xxx_poc_guest_u32(uint32_t a) { return rom[a]|((uint32_t)rom[a+1]<<8)|((uint32_t)rom[a+2]<<16)|((uint32_t)rom[a+3]<<24); }
static bool msm5xxx_poc_decoder_bl(MSM5xxxPOCMachineState *s, uint32_t pc, uint32_t *target) { (void)s; if(pc!=1016) return false; *target=decoder_target; return true; }
static bool msm5xxx_poc_legacy_fifo_copy_gate(MSM5xxxPOCMachineState *s,uint32_t pc) { (void)s; return pc==1200; }
static bool msm5xxx_poc_legacy_low24_gate(MSM5xxxPOCMachineState *s,uint32_t pc,uint32_t *descriptor) { (void)s;(void)pc;(void)descriptor;return false; }
'''
        harness+=literal+gate+r'''
static void put16(uint32_t a,uint16_t v) { rom[a]=v;rom[a+1]=v>>8; }
static void put32(uint32_t a,uint32_t v) { for(unsigned i=0;i<4;i++)rom[a+i]=v>>(8*i); }
static void lit(uint32_t pc,unsigned reg,uint32_t value) {
    uint32_t base=(pc+4)&~3u; uint32_t pool=base+256;
    put16(pc,0x4800|(reg<<8)|((pool-base)/4)); put32(pool,value);
}
static void setup(MSM5xxxPOCMachineState *s) {
    memset(rom,0,sizeof(rom)); memset(s,0,sizeof(*s));
    s->primary_nor_size=sizeof(rom);s->legacy_cdma=s->legacy_profile_enabled=true;
    s->legacy_masks_i=0x1234;s->legacy_masks_q=0x5678;
    uint32_t p[]={100,200,2000,1000,1200,1300,1400,0,1600};
    memcpy(s->legacy_profile,p,sizeof(p));decoder_target=p[4];
    lit(100,1,0x030002a0);put16(102,0x3920);
    for(unsigned i=0;i<6;i++)put16(104+i*2,0x8288+i);
    lit(82,1,s->legacy_masks_i);lit(88,1,s->legacy_masks_q);
    lit(200,3,0x030002a0);put16(202,0x3b20);
    put16(204,0x8b99);put16(206,0x8b9b);put16(208,0x0055);put16(210,0x182d);
    put16(212,0x8729);put16(214,0x862b);
    const uint32_t rows[]={2000-6*28,2000-28,2000,2000+23*28};
    const uint32_t masks[]={0x100,0x10,0x80,0x200};
    for(unsigned i=0;i<4;i++){put32(rows[i],0x03000c80);put32(rows[i]+4,0x03000c94);put32(rows[i]+8,masks[i]);}
    lit(1000,2,0x03000d40);put16(1004,0x2100);put16(1006,0x8311);put16(1012,0x2206);put16(1014,0x3830);
    lit(1300,4,0x03000d00);put16(1304,0x2240);put16(1312,0x8121);
    lit(1400,5,0x03000d00);put16(1404,0x2220);put16(1412,0x8129);
    lit(1600,1,0x03000040);put16(1604,0x7008);
}
static void attempt(bool expected) { MSM5xxxPOCMachineState s;setup(&s);assert(msm5xxx_poc_legacy_gate(&s)==expected); }
int main(void) {
    attempt(true);
    const uint32_t places[]={102,204,208,210,212,2000,1004,1006,1012,1014,1304,1312,1404,1412,1604};
    for(unsigned i=0;i<sizeof(places)/sizeof(places[0]);i++) { MSM5xxxPOCMachineState s;setup(&s);rom[places[i]]^=1;assert(!msm5xxx_poc_legacy_gate(&s)); }
    { MSM5xxxPOCMachineState s;setup(&s);s.legacy_cdma=false;assert(!msm5xxx_poc_legacy_gate(&s)); }
    { MSM5xxxPOCMachineState s;setup(&s);s.legacy_profile[4]++;assert(!msm5xxx_poc_legacy_gate(&s)); }
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory);(p/'test.c').write_text(harness)
            subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror',str(p/'test.c'),'-o',str(p/'test')],check=True)
            subprocess.run([str(p/'test')],check=True)

    def test_native_profile_setter_admits_indexed_width_and_fails_closed(self):
        native=Path(__file__).resolve().parents[1]/'native/qemu'
        source=read_native_source(native/'msm5xxx-poc.c')
        name='void msm5xxx_poc_set_legacy_profile('
        at=source.index(name); start=source.index('{',at)
        depth=1; end=start+1
        while depth:
            depth+=(source[end]=='{')-(source[end]=='}'); end+=1
        harness=r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
typedef struct { bool legacy_profile_enabled; uint32_t legacy_profile[9]; } MSM5xxxPOCMachineState;
typedef struct { MSM5xxxPOCMachineState state; } Object;
typedef struct { char *message; } Error;
typedef char **GStrv;
#define MSM5XXX_POC_MACHINE(obj) (&((Object *)(obj))->state)
#define G_N_ELEMENTS(a) (sizeof(a)/sizeof((a)[0]))
static void free_strv(char ***p) { if (*p) { for (size_t i=0; (*p)[i]; i++) free((*p)[i]); free(*p); } }
#define g_auto(type) type __attribute__((cleanup(free_strv)))
static GStrv g_strsplit(const char *text, const char *delimiter, int limit) {
    (void)limit; size_t count=1, d=strlen(delimiter);
    for (const char *p=text; (p=strstr(p,delimiter)); p+=d) count++;
    char **out=calloc(count+1,sizeof(*out)); assert(out); size_t i=0;
    const char *begin=text,*p;
    while ((p=strstr(begin,delimiter))) { out[i++]=strndup(begin,p-begin); begin=p+d; }
    out[i]=strdup(begin); return out;
}
static size_t g_strv_length(char **v) { size_t n=0; while(v[n]) n++; return n; }
static int qemu_strtou64(const char *text, const char **end, int base, uint64_t *out) {
    char *tail; *out=strtoull(text,&tail,base); *end=tail; return tail==text;
}
static void error_setg(Error **errp, const char *message, ...) {
    (void)message; static Error error; *errp=&error;
}
'''
        harness+=source[at:end]+r'''
static void check(const char *value, bool accepted, uint32_t width) {
    Object object={0}; Error *error=NULL;
    msm5xxx_poc_set_legacy_profile(&object,value,&error);
    assert(object.state.legacy_profile_enabled==accepted);
    assert((error==NULL)==accepted);
    if (accepted) assert(object.state.legacy_profile[7]==width);
}
int main(void) {
    check("20:40:60:80:a0:c0:e0:0:100",true,0);
    check("20:40:60:80:a0:c0:e0:16:100",true,22);
    check("20:40:60:80:a0:c0:e0:18:100",true,24);
    check("20:40:60:80:a0:c0:e0:118:100",true,0x118);
    check("20:40:60:80:a0:c0:e0:1:100",false,0);
    check("20:40:60:80:a0:c0:e0:100000000:100",false,0);
    check("20:40:60:80:a0:c0:e0:0",false,0);
    check("20:40:60:80:a0:c0:e0:xyz:100",false,0);
    Object object={0}; Error *error=NULL;
    msm5xxx_poc_set_legacy_profile(&object,"20:40:60:80:a0:c0:e0:0:100",&error);
    assert(object.state.legacy_profile_enabled && !error);
    msm5xxx_poc_set_legacy_profile(&object,"20:40:60:80:a0:c0:e0:16:100",&error);
    assert(error && object.state.legacy_profile[7]==0);
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory); (p/'test.c').write_text(harness)
            subprocess.run(['cc','-std=c11','-D_GNU_SOURCE','-Wall','-Wextra','-Werror',str(p/'test.c'),'-o',str(p/'test')],check=True)
            subprocess.run([str(p/'test')],check=True)

    def test_rom_profiles_and_mutations(self):
        native=Path(__file__).resolve().parents[1]/'native/qemu'
        source=read_native_source(native/'msm5xxx-poc.c')
        def extract(name, after=0):
            at=source.index('static bool '+name+'(',after);start=source.index('{',at)
            depth=1;end=start+1
            while depth:
                depth+=(source[end]=='{')-(source[end]=='}');end+=1
            return source[at:end]
        begin=source.index('static bool msm5xxx_poc_decoder_bl(',source.index('static bool msm5xxx_poc_class_literal('))
        harness=r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef struct {bool legacy_cdma,legacy_profile_enabled,legacy_profile_checked,legacy_profile_valid;uint32_t legacy_profile[9],legacy_masks_i,legacy_masks_q,primary_nor_size;} MSM5xxxPOCMachineState;
#define MSM5XXX_POC_IRAM_BASE 0x03800000
#define MSM5XXX_POC_IRAM_SIZE 0x200000
#define G_N_ELEMENTS(a) (sizeof(a)/sizeof((a)[0]))
static uint8_t iram[MSM5XXX_POC_IRAM_SIZE];
static uint8_t *rom;static uint32_t rom_size;
static void cpu_physical_memory_read(uint32_t a,void *out,size_t n){if(a>=MSM5XXX_POC_IRAM_BASE){assert(a-MSM5XXX_POC_IRAM_BASE+n<=sizeof(iram));memcpy(out,iram+a-MSM5XXX_POC_IRAM_BASE,n);}else{assert(a+n<=rom_size);memcpy(out,rom+a,n);}}
static uint16_t lduw_le_p(const uint8_t*p){return p[0]|((uint16_t)p[1]<<8);}
static uint32_t msm5xxx_poc_guest_u32(uint32_t a){uint8_t p[4];cpu_physical_memory_read(a,p,4);return p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);}
'''
        harness += extract('msm5xxx_poc_thumb_literal')
        harness += extract('msm5xxx_poc_decoder_bl',begin)
        harness += extract('msm5xxx_poc_legacy_low24_gate')
        harness += extract('msm5xxx_poc_legacy_fifo_copy_gate')
        harness += extract('msm5xxx_poc_legacy_gate',source.index('static uint64_t msm5xxx_poc_sbi_read(')-20000)
        harness += r'''
int main(int argc,char **argv){
 assert(argc==14);FILE *f=fopen(argv[1],"rb");assert(f);fseek(f,0,SEEK_END);rom_size=ftell(f);rewind(f);rom=malloc(rom_size);assert(rom&&fread(rom,1,rom_size,f)==rom_size);fclose(f);
 MSM5xxxPOCMachineState s={0};s.primary_nor_size=rom_size;s.legacy_cdma=s.legacy_profile_enabled=true;
 for(unsigned i=0;i<9;i++)s.legacy_profile[i]=strtoul(argv[i+2],0,16);
 s.legacy_masks_i=strtoul(argv[11],0,16);s.legacy_masks_q=strtoul(argv[12],0,16);
 if(rom[s.legacy_profile[4]]==0x78){
  uint32_t target=msm5xxx_poc_guest_u32(s.legacy_profile[4]+8);
  assert(target>=MSM5XXX_POC_IRAM_BASE&&target+48<=MSM5XXX_POC_IRAM_BASE+sizeof(iram));
  f=fopen(argv[13],"rb");assert(f&&fread(iram+target-MSM5XXX_POC_IRAM_BASE,1,48,f)==48);fclose(f);
 }
 assert(msm5xxx_poc_legacy_gate(&s));
 unsigned positions[]={s.legacy_profile[0]+2,s.legacy_profile[1]+4,s.legacy_profile[2]+8,s.legacy_profile[3]+6,s.legacy_profile[4]+6,s.legacy_profile[5]+4,s.legacy_profile[6]+4,s.legacy_profile[8]};
 for(unsigned i=0;i<sizeof(positions)/sizeof(positions[0]);i++){
  rom[positions[i]]^=1;s.legacy_profile_checked=s.legacy_profile_valid=false;
  assert(!msm5xxx_poc_legacy_gate(&s));rom[positions[i]]^=1;
 }
 s.legacy_profile_checked=s.legacy_profile_valid=false;
 assert(msm5xxx_poc_legacy_gate(&s));
 uint32_t entry=s.legacy_profile[4];uint8_t saved[16];memcpy(saved,rom+entry,16);
 uint8_t veneer[]={0x78,0x47,0xc0,0x46,0x04,0xf0,0x1f,0xe5,0,0,0x80,3,0,0,0,0};
 memcpy(rom+entry,veneer,16);
 assert(!msm5xxx_poc_legacy_gate(&s));
 f=fopen(argv[13],"rb");assert(f&&fread(iram,1,48,f)==48);fclose(f);
 assert(msm5xxx_poc_legacy_gate(&s));
 for(unsigned i=0;i<48;i++){iram[i]^=1;assert(!msm5xxx_poc_legacy_gate(&s));iram[i]^=1;assert(msm5xxx_poc_legacy_gate(&s));}
 rom[entry]^=1;assert(!msm5xxx_poc_legacy_gate(&s));rom[entry]^=1;
 rom[entry+8]=1;assert(!msm5xxx_poc_legacy_gate(&s));rom[entry+8]=0;
 rom[entry+10]=0xa0;assert(!msm5xxx_poc_legacy_gate(&s));
 memcpy(rom+entry,saved,16);assert(msm5xxx_poc_legacy_gate(&s));
 free(rom);return 0;
}
'''
        images=[firmware_path('T030TEDT09_5.177_JTAG - Old Phone Preservation.bin'),
                firmware_path('incoming-msm5xxx-all-manufacturers-20260726','Audiovox','CDM-8500',
                              'T050VMDM01_3.191_JTAG','T050VMDM01_3.191_JTAG.bin'),
                firmware_path('SC-7080 (57.01.00.17) 16MB Memory Dump.bin')]
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory);(p/'test.c').write_text(harness)
            (p/'iram.bin').write_bytes(snippet('test_legacy_profile_native', 'iram_fifo_copy'))
            subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror',str(p/'test.c'),'-o',str(p/'test')],check=True)
            for image in images:
                profile=find_legacy_cdma_profile(image.read_bytes())
                self.assertTrue(profile['accepted'],profile)
                fields=('writer','consumer','descriptor','decoder','fifo_copy','sync_mode','paging_mode','pll_bits','pll','mask_i','mask_q')
                subprocess.run([str(p/'test'),str(image),*(format(profile[k] | (0x100 if k == 'pll_bits' and profile.get('pll_lsb') else 0),'x') for k in fields),str(p/'iram.bin')],check=True)
