"""External filesystem NOR source closure and persistent-media validation."""
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from corpus import firmware_path
from msm5xxx_emulator.detection.devices.storage.external_intel import find_external_intel, prepare

class ExternalIntelTests(unittest.TestCase):
    def test_descriptors_loader_and_persistent_state(self):
        cases = (
            ('CDM-8615/T111BM1M01_0.174_JTAG/T111BM1M01_0.174_JTAG.bin', 0x00400000, 0xb1),
            ('CDM-8910/T115VM3M01C2.169_JTAG/T115VM3M01C2.169_JTAG.bin', 0x12000000, 0xb0),
            ('CDM-8615/T111BW1M06_2.180_JTAG/T111BW1M06_2.180_JTAG.bin', 0x00400000, 0xb1),
            ('CDM-8910/T115BM3M06_0.194_JTAG/T115BM3M06_0.194_JTAG.bin', 0x00400000, 0xb1),
        )
        for name, query, ident in cases:
            with self.subTest(name=name):
                image = firmware_path('incoming-msm5xxx-all-manufacturers-20260726/Audiovox', name).read_bytes()
                p = find_external_intel(image)
                self.assertIsNotNone(p)
                self.assertEqual(tuple(p[k] for k in ('base','size','sector','query','id0','id1')),
                                 (0x12000000,0x600000,0x10000,query,0xb0,ident))
                for at in (p['init']+8,p['probe']+0x20,p['ram_probe']+0x14,p['descriptor']+8,p['program']+0x5e):
                    changed=bytearray(image);changed[at]^=1
                    self.assertIsNone(find_external_intel(bytes(changed)))
                cfg=SimpleNamespace(load_address=0,flash_size=len(image),secondary_flash_address=None,
                                    upper_flash_address=None,nand_image=None,detection_notes=[])
                with tempfile.TemporaryDirectory() as directory:
                    root=Path(directory)
                    fragment,args=prepare(cfg,image,image,root,root,0)
                    self.assertIn('external-intel-nv=',fragment)
                    state=root/'external-intel.raw'
                    self.assertEqual(state.read_bytes(),image[0x800000:0x1000000])
                    with state.open('r+b') as stream:stream.write(b'preserved')
                    self.assertEqual(prepare(cfg,image,image,root,root,0),(fragment,args))
                    self.assertEqual(state.read_bytes()[:9],b'preserved')
                    self.assertEqual(prepare(cfg,image,image,root,root,1),('',()))
                    changed=bytearray(image);changed[p['probe']+0x20]^=1
                    self.assertEqual(prepare(cfg,image,bytes(changed),root,root,0),('',()))
                    state.write_bytes(b'bad size')
                    with self.assertRaisesRegex(ValueError,'size mismatch'):prepare(cfg,image,image,root,root,0)
                    self.assertEqual(state.read_bytes(),b'bad size')
        self.assertIsNone(find_external_intel(bytes(1024)))
