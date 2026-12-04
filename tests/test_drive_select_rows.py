"""Copied-prefix store ownership, independent of key labels."""
from types import SimpleNamespace
import struct
import unittest
from unittest.mock import patch

from msm5xxx_emulator.detection.devices.input.drive_select_rows import _prefix_clear, _settle, _status, _event_table


class DriveSelectRowsTests(unittest.TestCase):
    def test_event_table_metadata_can_be_missing_without_a_geometry_dependency(self):
        image=bytearray(0x280)
        struct.pack_into('<H',image,0x20,0x4907)
        struct.pack_into('<I',image,0x40,0x244)
        self.assertEqual(_event_table(bytes(image),0x20,30,4,len(image)),
                         (0x240,{(0x40,4),(0x240,30)}))
        for pointer in(0x1000100,0xffffffff,0):
            struct.pack_into('<I',image,0x40,pointer)
            self.assertEqual(_event_table(bytes(image),0x20,30,4,len(image)),(None,set()))
        self.assertEqual(_event_table(bytes(image),0x20,30,4,0x40),(None,set()))

    def test_status_state_byte_offsets_keep_the_same_physical_contact(self):
        from msm5xxx_emulator.detection.facts import CodeAddress
        image=bytearray(0x200);pc=0x40;x=0x140
        words={0:0x6871,2:0x201f,4:0x8809,6:0x08c9,8:0xd207,10:0x4c0d,
               12:0x7861,14:0x2975,16:0xd101,18:0x2775,22:0x2751}
        for off,value in words.items():struct.pack_into('<H',image,pc+off,value)
        for off in(20,24):struct.pack_into('<H',image,pc+off,0xe000|((x-14-(pc+off+4))//2))
        struct.pack_into('<I',image,0x80,0x1000010)
        struct.pack_into('<I',image,0x104,0x03000660)
        config=SimpleNamespace(ram_base=0x1000000,ram_size=0x100)
        profile=dict(descriptor=0x1000020,descriptor_source=0x100,sense_address=0x0300066c,row_loop=x-4)
        prefix=SimpleNamespace(instructions=(CodeAddress(pc),))
        for load in(0x7861,0x7921):
            struct.pack_into('<H',image,pc+12,load)
            result=_status(bytes(image),config,profile,prefix)
            self.assertEqual((result['address'],result['mask'],result['active_level']),(0x03000660,4,0))
        struct.pack_into('<I',image,0x80,0x10000fc)
        self.assertIsNone(_status(bytes(image),config,profile,prefix))
        struct.pack_into('<H',image,pc+12,0x79e1)
        self.assertIsNone(_status(bytes(image),config,profile,prefix))

    def test_short_settle_writes_only_timer_and_uses_readonly_clock_leaf(self):
        image=bytearray(0x100)
        image[0x20:0x48]=bytes.fromhex('80b5071c00f02cf80749002804d11320784304d53f3002e04c207843fad48011088080bc08bc1847')
        struct.pack_into('<I',image,0x48,0x04800020)
        image[0x80:0x86]=bytes.fromhex('0148c0787047')
        struct.pack_into('<I',image,0x88,0x1000010)
        config=SimpleNamespace(ram_base=0x1000000,ram_size=0x100,flash_size=len(image))
        self.assertIn((0x80,6),_settle(bytes(image),config,0x20))
        for offset in (0x40,0x48,0x82,0x8b):
            bad=image.copy();bad[offset]^=0x80
            with self.subTest(offset=offset),self.assertRaises(ValueError):
                _settle(bytes(bad),config,0x20)

    def test_signal_clear_proves_copy_body_irq_and_nonaliasing_store(self):
        image = bytearray(0x800)
        image[0x40:0x4c] = bytes.fromhex('7847c04604f01fe500008003')
        body = bytearray.fromhex('30402de90150a0e10040a0e1d91d00eb0510e0e10c5094e5011005e00c1084e5000050e3d61d000b0500a0e13040bde81eff2fe1')
        for offset, target in ((12, 0x300), (36, 0x30c)):
            opcode = struct.unpack_from('<I', body, offset)[0]
            struct.pack_into('<I', body, offset, (opcode & 0xff000000) |
                (((target-(0x100+offset+8))//4) & 0xffffff))
            image[target:target+12] = bytes.fromhex('00c09fe51cff2fe101040000')
        image[0x100:0x134] = body
        config = SimpleNamespace(ram_base=0x1000000, ram_size=0x10000, flash_size=len(image))
        facts = SimpleNamespace(register_value=lambda *args:
            SimpleNamespace(kind='const', value=0x1000800))
        copies = ((0x100, 0x03800000, 0x100, ((0x20, 4),)),)
        def check(data=image, protected=((0x1001000, 0x38),)):
            return _prefix_clear(bytes(data), config, None, None, 0x40, protected)
        with patch('msm5xxx_emulator.detection.startup_reset_counter_copy.reset_counter_copy_rows', return_value=copies), \
             patch('msm5xxx_emulator.detection.devices.input.drive_select_rows.facts_for', return_value=facts), \
             patch('msm5xxx_emulator.detection.devices.input.drive_select_rows._irq', return_value=((0x400, 24),)):
            self.assertIn((0x100,52), check())
            for offset in (0x40, 0x108, 0x11c, 0x124, 0x300):
                bad=image.copy();bad[offset]^=1
                with self.subTest(offset=offset), self.assertRaises(ValueError):
                    check(bad)
            with self.assertRaises(ValueError):
                check(protected=((0x100080c,4),))
        with patch('msm5xxx_emulator.detection.startup_reset_counter_copy.reset_counter_copy_rows', return_value=()):
            with self.assertRaises(ValueError):
                check()
