"""Exercise both physical status endpoints through the actual C input parser."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

from native_source import read_native_source
from test_matrix_wires_native import _function


@unittest.skipUnless(shutil.which(os.environ.get('CC', 'cc')), 'C compiler unavailable')
class BoardInputPeerNativeTests(unittest.TestCase):
    def test_independent_peer_packets_readback_and_framing(self):
        source = read_native_source(Path(__file__).resolve().parents[1] / 'native/qemu/msm5xxx-poc.c')
        names = ('backing_read', 'backing_write', 'board_status_stream_write',
                 'board_status_peer_eeprom_shared',
                 'board_status_peer_read', 'board_status_peer_write', 'host_input_read')
        code = '\n'.join(_function(source, 'msm5xxx_poc_' + name) for name in names)
        fields = set(re.findall(r's->(\w+)', code)) - {'msm'}
        arrays = {'matrix_input_ack': 16, 'matrix_input_buffer': 4}
        declarations = '\n'.join(('uint8_t ' if name in arrays else 'uint32_t ') + name +
            (f'[{arrays[name]}]' if name in arrays else '') + ';' for name in sorted(fields))
        macros = '\n'.join(re.search(r'^#define ' + name + r'\s+.+$', source, re.M).group(0)
            for name in ('MSM5XXX_POC_EEPROM_GPIO_SIZE', 'MSM5XXX_POC_HOST_INPUT_SIZE', 'MSM5XXX_POC_HOST_INPUT',
                'MSM5XXX_POC_HOST_BOARD_STATUS', 'MSM5XXX_POC_HOST_INPUT_SIDEBAND_ROW',
                'MSM5XXX_POC_BOARD_STATUS_TELEMETRY', 'MSM5XXX_POC_LCD_STREAM_RECORD_SIZE'))
        program = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#define MIN(a,b) ((a)<(b)?(a):(b))
#define G_IO_OUT 4
#define MSM5XXX_POC_MSM_BASE 0x03000000U
typedef uint64_t hwaddr;
typedef struct { uint8_t bytes[4096]; } MemoryRegion;
''' + macros + '\ntypedef struct { MemoryRegion msm;\n' + declarations + r'''
} MSM5xxxPOCMachineState;
static uint8_t last[16];
static uint8_t eeprom_bytes[MSM5XXX_POC_EEPROM_GPIO_SIZE];
static unsigned eeprom_reads, eeprom_writes;
static uint64_t msm5xxx_poc_eeprom_gpio_read(void *s, hwaddr offset, unsigned size)
{ (void)s; assert(offset<sizeof(eeprom_bytes) && size==1); eeprom_reads++; return eeprom_bytes[offset]; }
static void msm5xxx_poc_eeprom_gpio_write(void *s, hwaddr offset, uint64_t value, unsigned size)
{ (void)s; assert(offset<sizeof(eeprom_bytes) && size==1); eeprom_writes++; eeprom_bytes[offset]=value; }
static unsigned input_acks, fold_edges;
static uint8_t *memory_region_get_ram_ptr(MemoryRegion *m) { return m->bytes; }
static void msm5xxx_poc_input_stream_flush(void *p, int events, MSM5xxxPOCMachineState *s)
{ (void)p; (void)events; memcpy(last,s->matrix_input_ack,16); s->matrix_input_ack_length=0; }
static void msm5xxx_poc_input_stream_write(MSM5xxxPOCMachineState *s)
{ (void)s; input_acks++; }
static void msm5xxx_poc_gpio_status_edge_irq(MSM5xxxPOCMachineState *s, unsigned before, unsigned after)
{ (void)s; (void)before; (void)after; fold_edges++; }
static void msm5xxx_poc_board_status_gpio_edge(MSM5xxxPOCMachineState *s, unsigned before, unsigned after)
{ (void)s; (void)before; (void)after; }
static void msm5xxx_poc_matrix_key_irq(MSM5xxxPOCMachineState *s) { (void)s; }
''' + code + r'''
static void send(MSM5xxxPOCMachineState *s, uint8_t kind, uint8_t value, uint8_t endpoint)
{ uint8_t p[4]={kind,value,endpoint,0}; msm5xxx_poc_host_input_read(s,p,4); assert(!s->matrix_input_buffer_length); }
int main(void) {
    MSM5xxxPOCMachineState s={0};
    s.board_status_input_enabled=true;
    s.board_status_input_address=0x300072c; s.board_status_input_mask=16;
    s.board_status_input_level=16; s.board_status_input_backing=0x9f;
    s.board_status_peer_address=0x3000728; s.board_status_peer_mask=2; s.board_status_peer_level=2;
    s.msm.bytes[0x728]=0xa1; s.msm.bytes[0x729]=0x7a;
    s.matrix_input_host_enabled=true; s.matrix_input_rows=7;
    s.matrix_input_wires=true; s.matrix_input_no_key=15; s.matrix_input_sense_bitmap=1U<<14;
    uint8_t press[4]={MSM5XXX_POC_HOST_INPUT,1,3,14};
    msm5xxx_poc_host_input_read(&s,press,4);
    assert(s.matrix_input_pressed && s.matrix_input_row==3 && s.matrix_input_host_events==1);
    assert(input_acks==1);
    uint8_t partial[4]={MSM5XXX_POC_HOST_BOARD_STATUS,0,1,0};
    msm5xxx_poc_host_input_read(&s,partial,2);
    assert(s.board_status_peer_level==2 && s.board_status_peer_events==0);
    msm5xxx_poc_host_input_read(&s,partial+2,2);
    assert(!s.matrix_input_buffer_length && s.board_status_peer_level==0 && s.board_status_peer_events==1);
    assert(s.board_status_input_level==16 && s.board_status_input_events==0 && fold_edges==0);
    assert(last[0]==MSM5XXX_POC_BOARD_STATUS_TELEMETRY && last[1]==0 && last[2]==2 && last[3]==1);
    assert(msm5xxx_poc_backing_read(last,4,4)==0x3000728 && msm5xxx_poc_backing_read(last,8,4)==1);
    assert(msm5xxx_poc_board_status_peer_read(&s,0,1)==0xa1);
    send(&s,MSM5XXX_POC_HOST_BOARD_STATUS,4,1);
    assert(s.board_status_peer_rejections==1 && s.board_status_peer_events==1);
    assert(s.board_status_input_rejections==0 && s.board_status_peer_level==0);
    send(&s,MSM5XXX_POC_HOST_BOARD_STATUS,2,1);
    assert(s.board_status_peer_level==2 && s.board_status_peer_events==2);
    assert(msm5xxx_poc_board_status_peer_read(&s,0,1)==0xa3);
    send(&s,MSM5XXX_POC_HOST_BOARD_STATUS,0,0);
    assert(s.board_status_input_level==0 && s.board_status_input_backing==0x8f);
    assert(s.board_status_input_events==1 && s.board_status_peer_events==2 && fold_edges==1);
    assert(last[3]==0 && last[2]==16 && msm5xxx_poc_backing_read(last,4,4)==0x300072c);
    send(&s,MSM5XXX_POC_HOST_BOARD_STATUS,0,2);
    assert(s.board_status_input_rejections==1 && s.board_status_peer_rejections==1);
    s.board_status_peer_address=0;
    send(&s,MSM5XXX_POC_HOST_BOARD_STATUS,2,1);
    assert(s.board_status_input_rejections==2 && s.board_status_peer_events==2);
    s.board_status_peer_address=0x3000728;
    msm5xxx_poc_board_status_peer_write(&s,0,0x0f,1);
    assert(msm5xxx_poc_board_status_peer_read(&s,0,1)==0x0f && s.msm.bytes[0x729]==0x7a);
    s.eeprom_gpio_enabled=true; s.eeprom_gpio_base=0x3000720;
    s.eeprom_data_offset=8; s.eeprom_data_mask=8;
    s.eeprom_direction_offset=14; s.eeprom_clock_offset=8; s.eeprom_clock_mask=4;
    eeprom_bytes[8]=0x81;
    assert(msm5xxx_poc_board_status_peer_eeprom_shared(&s));
    assert(msm5xxx_poc_board_status_peer_read(&s,0,1)==0x83 && eeprom_reads==1);
    msm5xxx_poc_board_status_peer_write(&s,0,0x91,1);
    assert(eeprom_bytes[8]==0x91 && eeprom_writes==1 && s.msm.bytes[0x728]==0x0f);
    for (unsigned i=0; i<2; i++) {
        s.board_status_peer_mask=i ? 4 : 8;
        assert(!msm5xxx_poc_board_status_peer_eeprom_shared(&s));
    }
    s.board_status_peer_address=0x300072e;
    s.board_status_peer_mask=8;
    assert(!msm5xxx_poc_board_status_peer_eeprom_shared(&s));
    s.board_status_peer_mask=2;
    assert(msm5xxx_poc_board_status_peer_eeprom_shared(&s));
    s.board_status_peer_address=0x3000740;
    assert(!msm5xxx_poc_board_status_peer_eeprom_shared(&s));
    assert(s.matrix_input_pressed && s.matrix_input_row==3 && s.matrix_input_host_events==1);
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'check.c').write_text(program)
            subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-Wall', '-Wextra', '-Werror',
                            str(root / 'check.c'), '-o', str(root / 'check')], check=True)
            subprocess.run([str(root / 'check')], check=True)


if __name__ == '__main__':
    unittest.main()
