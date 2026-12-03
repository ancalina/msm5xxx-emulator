import unittest
from msm5xxx_emulator.detection.devices.external_bus.boot_upload import find_boot_upload

class BootUploadSourceTests(unittest.TestCase):
    def test_closed_upload_producers(self):
        image = bytearray(0x2100)
        image[0x0:0x4] = bytes.fromhex(
            '4d0700ea'
        )
        image[0x1548:0x1608] = bytes.fromhex(
            '80b52d488089022108432b4988812a488089096808802848c089022108432649c8812548'
            'c0898968088023488089022108432149888120488089096808801e48808d01235b029843'
            '1b4988851a48808d096a08801848c08d191c08431649c8851548c08d896a08801348808d'
            '9843124988851148808d096a088000270f4b9f4209d802e0781c071cf8e701200c490870'
            '00200870f6e70848808d012149020843054988850448808d096a088000f0b0f880bc08bc'
            '1847000050f60f01a0860100'
        )
        image[0x162c:0x1848] = bytes.fromhex(
            '0e4a002a17dd02e0501e021cf9e780200b4b9870181c01784806f5d0181c8179062901d1'
            '00207047152902d104480178eae70120f7e70220f5e700001027000000008202b0b5071c'
            '0c1cfff7d9ff021c03d0101cb0bc08bc1847082c04d0102c06d0202c0cd107e0ac20174d'
            'a87109e0ad20154da87105e0ae20134da87101e00620e7e710488771380a0f4da871380c'
            'a871380ea8710d49002913dd02e0481e011cf9e7084800784006f8d006488379062b01d1'
            '0020cde7152b01d10320c9e70420c7e70520c5e70000820210270000b0b5051c0f1c141c'
            '211c281cfff7b2ff011c03d0081cb0bc08bc1847082c04d0102c05d0202c13d108e00b48'
            '877111e009488771380a084a90710be006488771380a054a9071380c9071380e907101e0'
            '0620e0e70020dee700008202f8b50124002c00d15fe0082200213048fff7c8ff10222f49'
            '2d487e30fff7c2ff102220212a48be30fff7bcff082201212748fc30fff7b6ff08220021'
            '2648fff7b1ff0822032124484030fff7abff0822012121488030fff7a5ff202202211e48'
            'c030fff79fff0822012119483c30fff799ff20210020fff74fff041c174d0027402f09da'
            '02e0781c071cf9e72878691c0d1c13498871f6e7124e00271248806887420ed202e0781c'
            '071cf7e73178721c161c0e4ab8180822fff774ff0019041cf1e78020064908709ce7f8bc'
            '08bc184700f9ffffc0ff00003cfafffffcef0f010000820240f00f013cf60f010000c0ff'
        )
        image[0x1d3c:0x1e0c] = bytes.fromhex(
            'b4429fe5010014e3b0e29f15b0e29f0514ff2fe178470000a8429fe5010014e3a4e29f15'
            'a4e29f0514ff2fe1784700009c429fe5010014e398e29f1598e29f0514ff2fe178470000'
            '90429fe5010014e38ce29f158ce29f0514ff2fe178470000d7f021e32cd29fe5dbf021e3'
            '78d29fe5d3f021e374d29fe574429fe5010014e370e29f1570e29f0514ff2fe178470000'
            '68429fe5010014e364e29f1564e29f0514ff2fe178470000000050e30070a0112a00001a'
            '50429fe5010014e34ce29f154ce29f0514ff2fe1784700007c3800ea'
        )
        image[0x1fd4:0x2054] = bytes.fromhex(
            '10fb0f01ba1f00005d000000e11c0000e41c0000591400002d1d0000301d0000bd1e0000'
            '7d070000511d0000541d000049180000691d00006c1d00004d060000811d0000841d0000'
            'a1060000991d00009c1d000010fc0f0180f90f01e5180000c91d0000cc1d000045090000'
            'e11d0000e41d000049150000051e0000081e0000'
        )
        evidence = find_boot_upload(image)
        self.assertEqual(len(evidence), 5)
        from msm5xxx_emulator.detection.registry import device_domain
        domain = device_domain('external_bus.rules')
        projection = device_domain('external_bus.projection')
        plan, reason = domain.detect_external_bus(bytes(image), ram_base=0x1000000, ram_size=0x100000)
        self.assertEqual(reason, 'accepted')
        self.assertTrue(plan['machine_properties']['experimental-boot-upload'])
        wire, reason = projection.external_bus_property(plan, bytes(image), ram_base=0x1000000, ram_size=0x100000)
        self.assertIsNone(reason)
        self.assertIn('experimental-boot-upload=on', wire)
        for item in evidence:
            changed = bytearray(image)
            start, size = item['span']
            changed[start + size - 1] ^= 1
            self.assertIsNone(find_boot_upload(changed))

    def test_native_upload_framing_backing_and_nack(self):
        import subprocess
        import tempfile
        from pathlib import Path
        header = Path(__file__).resolve().parents[1] / 'native/qemu'
        code = r'''
#include <assert.h>
#include "msm5xxx-boot-upload.h"
static unsigned char program[0x400000];
static void begin(MSM5xxxBootUpload *p, unsigned command, uint32_t address) {
 msm5xxx_boot_upload_write(p,2,0x80);
 assert(msm5xxx_boot_upload_read(p,0)==0x40);
 assert(msm5xxx_boot_upload_read(p,6)==6);
 assert(msm5xxx_boot_upload_read(p,0)==0);
 msm5xxx_boot_upload_write(p,6,command);
 for(unsigned i=0;i<4;i++)msm5xxx_boot_upload_write(p,6,address>>(8*i));
 assert(msm5xxx_boot_upload_read(p,6)==6);
}
int main(void) {
 MSM5xxxBootUpload p={.program=program};msm5xxx_boot_upload_reset(&p);
 begin(&p,0xac,0xfffff900);msm5xxx_boot_upload_write(&p,6,0x53);
 assert(p.registers[0]==0x53);
 begin(&p,0xae,0);for(unsigned i=0;i<64;i++)msm5xxx_boot_upload_write(&p,6,i);
 for(unsigned i=0;i<64;i++)assert(p.vectors[i]==i);
 begin(&p,0xad,0xffc00000);msm5xxx_boot_upload_write(&p,6,0x34);msm5xxx_boot_upload_write(&p,6,0x12);
 assert(program[0]==0x34 && program[1]==0x12 && program[2]==0xff);
 msm5xxx_boot_upload_write(&p,0,0x80);assert(p.released);
 msm5xxx_boot_upload_reset(&p);begin(&p,0xad,0);
 msm5xxx_boot_upload_write(&p,6,1);msm5xxx_boot_upload_write(&p,2,0x80);
 assert(msm5xxx_boot_upload_read(&p,6)==0x15);
 msm5xxx_boot_upload_reset(&p);assert(msm5xxx_boot_upload_read(&p,6)==6);
 msm5xxx_boot_upload_write(&p,6,0xaa);assert(msm5xxx_boot_upload_read(&p,6)==0x15);
 msm5xxx_boot_upload_reset(&p);assert(msm5xxx_boot_upload_read(&p,6)==6);
 msm5xxx_boot_upload_write(&p,6,0xac);
 for(unsigned i=0;i<4;i++)msm5xxx_boot_upload_write(&p,6,0xff);
 assert(msm5xxx_boot_upload_read(&p,6)==0x15 && !p.released);
 return 0;
}
'''
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)
            (path / 'test.c').write_text(code)
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-I', str(header),
                            str(path / 'test.c'), '-o', str(path / 'test')], check=True, capture_output=True)
            subprocess.run([str(path / 'test')], check=True, capture_output=True)
