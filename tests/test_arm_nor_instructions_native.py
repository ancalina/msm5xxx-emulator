"""Actual ARM alternate-instruction boundary; flash data stays independent."""
import subprocess
import tempfile
import unittest
from pathlib import Path


class NORInstructionViewTests(unittest.TestCase):
    def test_bounded_instruction_view_and_split_thumb_metadata(self):
        patch = (Path(__file__).resolve().parents[1] /
                 'native/qemu/qemu-10.2.1-arm-nor-instructions.patch').read_text()
        added = '\n'.join(line[1:] for line in patch.splitlines()
                          if line.startswith('+') and not line.startswith('+++'))
        helpers = []
        for name in ('translator_fake_ld_at', 'arm_ld_immutable_nor'):
            start = added.index(name + '(')
            start = added.rfind('\n', 0, start) + 1
            brace = added.index('{', start)
            end, depth = brace + 1, 1
            while depth:
                depth += (added[end] == '{') - (added[end] == '}')
                end += 1
            helpers.append(added[start:end])
        code = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
typedef uint64_t vaddr;
typedef uint64_t target_ulong;
#define SCTLR_M 1u
typedef struct {struct {uint64_t sctlr_el[4];} cp15;} CPUARMState;
typedef struct {CPUARMState env;const uint8_t *legacy_nor_instructions;
 uint32_t legacy_nor_instruction_size;} ARMCPU;
#define env_archcpu(p) ((ARMCPU *)((char *)(p)-offsetof(ARMCPU,env)))
typedef struct {void *host_addr[2];bool fake_insn;uint8_t record[8];unsigned count;vaddr next;} DisasContextBase;
static void record_save(DisasContextBase *s,vaddr pc,const void *data,unsigned size) {
 assert(pc==s->next && s->count+size<=sizeof(s->record));
 memcpy(s->record+s->count,data,size);s->count+=size;s->next+=size;
}
''' + '\n'.join(helpers) + r'''
int main(void) {
 uint8_t nor[16]={1,2,3,4,5,6,7,8};uint32_t instruction=0,status=0x80;
 ARMCPU cpu={.legacy_nor_instructions=nor,.legacy_nor_instruction_size=16};
 DisasContextBase s={0};
 assert(arm_ld_immutable_nor(&cpu.env,&s,0,false,&instruction,4));
 assert(!memcmp(&instruction,nor,4) && s.fake_insn && s.count==4 && status==0x80);
 /* Two halves of one Thumb instruction retain distinct recorded addresses. */
 memset(&s,0,sizeof(s));uint16_t half;
 assert(arm_ld_immutable_nor(&cpu.env,&s,0,false,&half,2));
 assert(arm_ld_immutable_nor(&cpu.env,&s,2,false,&half,2));
 assert(s.count==4 && !memcmp(s.record,nor,4));
 for(unsigned i=0;i<8;i++) {
  memset(&s,0,sizeof(s));cpu.env.cp15.sctlr_el[1]=0;
  cpu.legacy_nor_instructions=nor;cpu.legacy_nor_instruction_size=16;
  uint64_t at=0;unsigned size=4;bool big=false;
  if(i==0)cpu.legacy_nor_instructions=NULL;
  if(i==1)s.host_addr[0]=nor;
  if(i==2)big=true;
  if(i==3)cpu.env.cp15.sctlr_el[1]=SCTLR_M;
  if(i==4)at=14;
  if(i==5)at=UINT64_MAX;
  if(i==6)size=1;
  if(i==7)cpu.legacy_nor_instruction_size=2;
  assert(!arm_ld_immutable_nor(&cpu.env,&s,at,big,&instruction,size));
  assert(!s.fake_insn && !s.count && status==0x80);
 }
 return 0;
}
'''
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)
            (path / 'test.c').write_text(code)
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                            str(path / 'test.c'), '-o', str(path / 'test')],
                           check=True, capture_output=True)
            subprocess.run([str(path / 'test')], check=True, capture_output=True)
