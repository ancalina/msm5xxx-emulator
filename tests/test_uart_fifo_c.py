"""Exercise the UART core with explicit receive input and virtual elapsed time."""
import subprocess
import tempfile
import unittest
from pathlib import Path


class UARTFIFOTests(unittest.TestCase):
    def test_fifo_clock_reset_errors_and_level_irq(self):
        root = Path(__file__).resolve().parents[1] / 'native/qemu'
        harness = r'''
#include <assert.h>
#include "msm5xxx-uart.h"
static unsigned read_reg(MSM5xxxUART *s, unsigned offset) {
    uint16_t v;assert(msm5xxx_uart_read(s, offset, &v));return v;
}
int main(void) {
    MSM5xxxUART s;
    msm5xxx_uart_reset(&s);
    assert(read_reg(&s,8)==8 && read_reg(&s,12)==0 && !s.rx_count);
    assert(msm5xxx_uart_write(&s,8,255));
    assert(read_reg(&s,8)==8); /* CSR never echoes into SR. */
    assert(!msm5xxx_uart_write(&s,8,0x100) && s.csr==255);
    assert(msm5xxx_uart_write(&s,16,5));
    assert(msm5xxx_uart_write(&s,4,0x34));
    assert(msm5xxx_uart_write(&s,20,0x11));
    assert(read_reg(&s,8)==12 && msm5xxx_uart_irq(&s));
    assert(msm5xxx_uart_write(&s,12,0x55));
    assert(!(read_reg(&s,8)&8) && !msm5xxx_uart_irq(&s));
    MSM5xxxUART other;
    msm5xxx_uart_reset(&other);
    for(unsigned i=0;i<100;i++)assert(!(read_reg(&s,8)&8));
    assert(read_reg(&other,8)==8 && !other.tx_count);
    msm5xxx_uart_advance(&s,86805); /* Unknown clock uses the fallback period. */
    assert(s.tx_busy && s.rx_count==0 && !(read_reg(&s,8)&8));
    msm5xxx_uart_advance(&s,1);assert(!s.tx_busy && read_reg(&s,8)==12);
    assert(msm5xxx_uart_write(&s,12,0x55));
    unsigned clock[]={0xc0,0xaf,0x80,0x19};
    for(unsigned i=0;i<4;i++)assert(msm5xxx_uart_write(&s,40+4*i,clock[i]));
    msm5xxx_uart_advance(&s,86805);assert(!s.tx_count && s.tx_busy);
    assert(msm5xxx_uart_irq(&s) && !(read_reg(&s,8)&8));
    msm5xxx_uart_advance(&s,1);assert(!s.tx_count && !s.tx_busy && read_reg(&s,8)==12);
    assert(msm5xxx_uart_irq(&s) && read_reg(&s,12)==0);
    unsigned divided_clock[]={0xc0,0xb2,0x7d,0x1c};
    for(unsigned i=0;i<4;i++)assert(msm5xxx_uart_write(&s,40+4*i,divided_clock[i]));
    assert(msm5xxx_uart_write(&s,12,0x7e));
    msm5xxx_uart_advance(&s,86805);assert(s.tx_busy && !(read_reg(&s,8)&8));
    msm5xxx_uart_advance(&s,1);assert(!s.tx_busy && read_reg(&s,8)==12 && !s.rx_count);
    assert(msm5xxx_uart_write(&s,44,0xb3)); /* An unknown tuple uses the fallback. */
    assert(msm5xxx_uart_write(&s,12,0x7d));
    msm5xxx_uart_advance(&s,86805);assert(s.tx_busy && !s.rx_count);
    msm5xxx_uart_advance(&s,1);assert(!s.tx_busy);
    assert(msm5xxx_uart_write(&s,44,0xb2));
    assert(msm5xxx_uart_write(&s,0,0x40)); /* No CTS source: TX pauses. */
    assert(msm5xxx_uart_write(&s,12,0x33));
    msm5xxx_uart_advance(&s,1000000000);assert(s.tx_count==1);
    assert(msm5xxx_uart_write(&s,0,0));
    msm5xxx_uart_advance(&s,86806);assert(!s.tx_count);

    assert(msm5xxx_uart_write(&s,20,0));assert(!msm5xxx_uart_irq(&s));
    assert(read_reg(&s,20)==1 && read_reg(&s,16)==0); /* Mask does not clear ISR. */
    assert(msm5xxx_uart_write(&s,20,0x10));
    for(unsigned i=0;i<MSM5XXX_UART_FIFO_SIZE;i++)msm5xxx_uart_receive(&s,i);
    msm5xxx_uart_receive(&s,255);assert(s.overrun && (read_reg(&s,8)&0x13)==0x13);
    assert(msm5xxx_uart_irq(&s));
    assert(read_reg(&s,16)==0x10 && read_reg(&s,16)==0x10);
    assert(msm5xxx_uart_irq(&s)); /* MISR reads do not acknowledge a level. */
    for(unsigned i=0;i<MSM5XXX_UART_FIFO_SIZE;i++)assert(read_reg(&s,12)==i);
    assert(!msm5xxx_uart_irq(&s) && read_reg(&s,12)==0 && s.overrun);
    assert(msm5xxx_uart_write(&s,16,0x30) && !s.overrun);
    assert(msm5xxx_uart_write(&s,32,2));
    msm5xxx_uart_receive(&s,0xa5);msm5xxx_uart_receive(&s,0xa6);
    assert(!msm5xxx_uart_irq(&s));
    msm5xxx_uart_receive(&s,0xa7);assert(msm5xxx_uart_irq(&s));
    assert(read_reg(&s,12)==0xa5 && !msm5xxx_uart_irq(&s));
    msm5xxx_uart_receive(&s,0xa8);assert(msm5xxx_uart_irq(&s));
    assert(msm5xxx_uart_write(&s,16,0x10));assert(!s.rx_count && !msm5xxx_uart_irq(&s));
    for(unsigned i=0;i<MSM5XXX_UART_FIFO_SIZE;i++)assert(msm5xxx_uart_write(&s,12,i));
    assert(!(read_reg(&s,8)&12));
    assert(!msm5xxx_uart_write(&s,12,255));assert(s.tx_count==MSM5XXX_UART_FIFO_SIZE);
    assert(msm5xxx_uart_write(&s,16,0x20));assert(!s.tx_count && !s.remaining_ns);
    msm5xxx_uart_reset(&s);assert(read_reg(&s,8)==8 && !msm5xxx_uart_irq(&s));
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory)
            (p / 'test.c').write_text(harness)
            subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-I',str(root),
                            str(p/'test.c'),str(root/'msm5xxx-uart.c'),'-o',str(p/'test')],
                           check=True,capture_output=True)
            subprocess.run([str(p/'test')],check=True,capture_output=True)
