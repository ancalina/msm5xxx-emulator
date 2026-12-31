"""Synthetic source and bus tests. No ROM, firmware fixture or external file.

The tiny assembler below builds test programs from ARM Thumb instruction
semantics; its images contain only synthetic controller transactions and zeros.
"""
import re
import struct
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from msm5xxx_emulator.detection.devices.display import binding, boot_page, boot_page_indirect
from msm5xxx_emulator.detection.devices.display.inline_boot_page import find_inline_boot_page_profile
from msm5xxx_emulator.detection.devices.display.inline_gram_writer import find_inline_gram_windows
from msm5xxx_emulator.detection.fact_cache import fact_scope, bind_facts
from msm5xxx_emulator.detection.image_view import ImageView
from msm5xxx_emulator.devices.display.boot_page_panel import BootPagePanel
from msm5xxx_emulator.devices.display.gram_window import GramWindow


class Thumb:
    def __init__(self, image, start):self.image,self.pc=image,start
    def word(self,value):struct.pack_into('<H',self.image,self.pc,value);self.pc+=2
    def op(self,s):
        op,*fields=s.replace(',',' ').replace('[',' ').replace(']',' ').replace('{',' ').replace('}',' ').split()
        def reg(s):return {'lr':14,'pc':15}.get(s,int(s[1:]) if s.startswith('r') else -1)
        def imm(s):return int(s.removeprefix('#'),0)
        if op=='bl':
            delta=imm(fields[0])-self.pc-4
            self.word(0xf000|((delta>>12)&0x7ff));self.word(0xf800|((delta>>1)&0x7ff));return
        if op=='blt':self.word(0xdb00|(((imm(fields[0])-self.pc-4)//2)&255));return
        if op in ('push','pop'):
            regs=[reg(s) for s in fields];self.word((0xb400 if op=='push' else 0xbc00)|sum(1<<r for r in regs if r<8)|(0x100 if any(r>=8 for r in regs) else 0));return
        if op=='bx':self.word(0x4700|reg(fields[0])<<3);return
        rd=reg(fields[0])
        if op=='movs':self.word(0x2000|rd<<8|imm(fields[1]));return
        if op=='cmp':
            self.word((0x4280|reg(fields[1])<<3|rd) if fields[1].startswith('r') else (0x2800|rd<<8|imm(fields[1])));return
        if op=='adds':
            self.word((0x3000|rd<<8|imm(fields[1])) if len(fields)==2 else (0x1c00|imm(fields[2])<<6|reg(fields[1])<<3|rd));return
        if op in ('lsls','lsrs','asrs'):
            self.word({'lsls':0,'lsrs':0x800,'asrs':0x1000}[op]|imm(fields[2])<<6|reg(fields[1])<<3|rd);return
        if op=='orrs':self.word(0x4300|reg(fields[1])<<3|rd);return
        if op=='ldr':
            target=imm(fields[2]);self.word(0x4800|rd<<8|((target-((self.pc+4)&~3))//4));return
        if op in ('strh','ldrh'):
            off=imm(fields[2]) if len(fields)>2 else 0
            self.word((0x8000 if op=='strh' else 0x8800)|(off//2)<<6|reg(fields[1])<<3|rd);return
        raise ValueError(s)
    def lines(self,lines):
        for line in lines:self.op(line)


def mono_fixture(start=0x200):
    image=bytearray(max(0x1000,start+0x200));t=Thumb(image,start)
    t.lines(['movs r0,#0x40','lsls r2,r0,#19','push {r4,r5}','strh r0,[r2]',
             'movs r1,#0','movs r3,#16','movs r4,#0','adds r0,r1,#0','adds r0,#176',
             'strh r0,[r2]','movs r0,#0','asrs r5,r0,#4','orrs r5,r3',
             'strh r5,[r2]','lsls r5,r0,#28','lsrs r5,r5,#28','strh r5,[r2]',
             'strh r4,[r2,#2]','adds r0,#1','cmp r0,#128',f'blt #{start+22}',
             'adds r1,#1','cmp r1,#8',f'blt #{start+14}','pop {r4,r5}','bx lr'])
    t.lines(['push {r4,r5,r6,lr}','movs r4,#1','movs r0,#174','lsls r4,r4,#25','strh r0,[r4]'])
    for val in (0x40,0xa0,0x10):t.lines([f'movs r0,#{val}','strh r0,[r4]'])
    t.op('movs r6,#0')
    for val in (0,0xa6,0xa2,0xc0,0x2c):t.lines([f'movs r0,#{val}','strh r0,[r4]'])
    t.lines(['movs r0,#125','lsls r0,r0,#3','bl #0xe00','movs r5,#46','strh r5,[r4]',
             'movs r0,#125','lsls r0,r0,#3','bl #0xe00','movs r0,#47','strh r0,[r4]',
             'movs r0,#125','lsls r0,r0,#3','bl #0xe00','movs r0,#37','strh r0,[r4]',
             'movs r0,#129','strh r0,[r4]','strh r5,[r4]',f'bl #{start}'])
    tail=t.pc
    t.lines(['movs r0,#184','strh r0,[r4]','movs r0,#0','movs r2,#16','lsls r1,r2,#21',
             'asrs r3,r0,#4','orrs r3,r2','strh r3,[r1]','lsls r3,r0,#28',
             'lsrs r3,r3,#28','strh r3,[r1]','strh r6,[r1,#2]','adds r0,#1',
             'cmp r0,#128',f'blt #{tail+10}','movs r0,#175','strh r0,[r1]',
             'pop {r4,r5,r6}','pop {r3}','bx r3'])
    Thumb(image,0xe00).op('bx lr')
    return bytes(image)


def gram_fixture(start=0x200,helper=0x500):
    image=bytearray(0x1000);t=Thumb(image,start);pool=start+64
    t.lines(['push {r7}','movs r7,#5','movs r2,#1','lsls r2,r2,#25',f'ldr r1,[pc,#{pool}]',
             'strh r7,[r2,#8]','movs r0,#35','lsls r0,r0,#4','strh r0,[r2,#10]',
             'movs r0,#33','strh r0,[r2,#8]','movs r0,#0','strh r0,[r2,#10]',
             'movs r0,#34','strh r0,[r2,#8]','movs r0,#0','ldrh r3,[r1]',
             'adds r1,#2','strh r3,[r2,#10]','adds r0,#1','movs r3,#143',
             'lsls r3,r3,#7','cmp r0,r3',f'blt #{start+32}',
             'strh r7,[r2,#8]','movs r0,#48','strh r0,[r2,#10]','pop {r7}','bx lr'])
    struct.pack_into('<I',image,pool,0x01000000)
    t=Thumb(image,helper)
    for off in (10,8):t.lines(['movs r1,#1','lsls r1,r1,#25',f'strh r0,[r1,#{off}]','bx lr'])
    t.op('push {lr}')
    for n,(index,value) in enumerate(((1,0x311),(5,0x230),(0x16,0x7f00),(0x17,0x8e00),(0x21,0))):
        t.lines([f'movs r0,#{index}',f'bl #{helper+8}',f'ldr r0,[pc,#{helper+128+n*4}]',f'bl #{helper}'])
        struct.pack_into('<I',image,helper+128+n*4,value)
    t.lines(['movs r0,#34',f'bl #{helper+8}','pop {r3}','bx r3'])
    return bytes(image)


class SourceAdmissionTests(unittest.TestCase):
    def test_mono_positive_and_relocation(self):
        for at in (0x200,0x400):
            with fact_scope():p,_=find_inline_boot_page_profile(mono_fixture(at))
            self.assertIsNotNone(p);self.assertEqual(p['source_pcs']['clear'],at)
            self.assertEqual((p['width'],p['height']),(128,72))
    def test_mono_relocated_and_straddling_cutoff(self):
        for at in (0xffe0,0x10000,0x10400):
            image=mono_fixture(at).ljust(0x20000,b'\0')
            with fact_scope():p,_=find_inline_boot_page_profile(image)
            self.assertIsNotNone(p);self.assertEqual(p['source_pcs']['clear'],at)
        lo=mono_fixture(0x200).ljust(0x20000,b'\0');hi=mono_fixture(0x10400).ljust(0x20000,b'\0')
        with fact_scope():p,_=find_inline_boot_page_profile(bytes(a|b for a,b in zip(lo,hi)))
        self.assertIsNone(p)
    def test_mono_relocated_missing_supplied_instruction(self):
        start=0x10000;image=mono_fixture(start).ljust(0x20000,b'\0')
        hole=start+24
        with fact_scope():
            bind_facts(image,ImageView.sparse(((0,image[:hole]),(hole+2,image[hole+2:]))))
            self.assertIsNone(find_inline_boot_page_profile(image)[0])
    def test_mono_structural_negatives(self):
        for off,word in ((38,0x287f),(44,0x2907),(34,0x7094),(2,0x0482)):
            image=bytearray(mono_fixture());struct.pack_into('<H',image,0x200+off,word)
            with fact_scope():p,_=find_inline_boot_page_profile(bytes(image))
            self.assertIsNone(p)
    @staticmethod
    def mono_config(image, chipset='MSM5000'):
        return SimpleNamespace(chipset=chipset, image_kind='firmware',
            load_address=0, image_offset=0, entry=0, flash_size=len(image),
            ram_base=0x01000000, ram_size=0x00800000, width=176, height=220,
            display_geometry_source='auto-default', detection_notes=[])

    def test_mono_selected_inline_grammar_allows_nonstandard_chipset(self):
        image = mono_fixture()
        with fact_scope():
            selected, _ = boot_page.find_boot_page_profile(image)
            p, _ = binding.bind_source('boot_page', image, image, self.mono_config(image))
        self.assertTrue(selected['inline_page_grammar'])
        self.assertEqual(p, selected)

    def test_mono_mixed_legacy_priority_does_not_inherit_inline_exception(self):
        image = mono_fixture()
        with fact_scope():
            inline, _ = find_inline_boot_page_profile(image)
            self.assertTrue(inline['inline_page_grammar'])
            # Synthetic older proof at the higher-priority detector boundary.
            # No legacy ROM fixture is needed to test selector/admission policy.
            older = dict(inline)
            del older['inline_page_grammar']
            with patch.object(boot_page_indirect, 'find_indirect_boot_page_profile',
                              return_value=(older, 'synthetic-legacy-proof')):
                selected, _ = boot_page.find_boot_page_profile(image)
                self.assertEqual(selected, older)
                p, reason = binding.bind_source('boot_page', image, image, self.mono_config(image))
                self.assertIsNone(p)
                self.assertIn('chipset', reason)
                p, _ = binding.bind_source('boot_page', image, image,
                                          self.mono_config(image, 'MSM5100'))
                self.assertEqual(p, older)

    def test_mono_duplicate_inline_proofs_fail_closed(self):
        # Both relocated synthetic bodies are valid independently. Sharing the
        # same delay stub still leaves two possible source owners.
        image = bytes(a | b for a, b in zip(mono_fixture(0x200), mono_fixture(0x400)))
        with fact_scope():
            self.assertIsNone(find_inline_boot_page_profile(image)[0])
            p, reason = binding.bind_source('boot_page', image, image, self.mono_config(image))
        self.assertIsNone(p)
        self.assertIn('chipset', reason)

    def test_gram_positive_and_relocation(self):
        for at,helper in ((0x200,0x500),(0x400,0x700)):
            with fact_scope():p=find_inline_gram_windows(gram_fixture(at,helper))
            self.assertEqual(len(p),1)
            self.assertEqual(tuple(p[0][k] for k in ('width','height','columns','rows')),(128,143,128,144))
    def test_gram_conditionally_skipped_required_pair(self):
        image=bytearray(gram_fixture());t=Thumb(image,0x510);t.op('push {lr}')
        for index,value_at in ((1,0x580),(5,0x584)):
            t.lines([f'movs r0,#{index}', 'bl #0x508',f'ldr r0,[pc,#{value_at}]','bl #0x500'])
        branch=t.pc;t.word(0xd100)
        t.lines(['movs r0,#22','bl #0x508','ldr r0,[pc,#0x588]','bl #0x500'])
        after=t.pc
        for index,value_at in ((0x17,0x58c),(0x21,0x590)):
            t.lines([f'movs r0,#{index}', 'bl #0x508',f'ldr r0,[pc,#{value_at}]','bl #0x500'])
        t.lines(['movs r0,#34','bl #0x508','pop {r3}','bx r3'])
        struct.pack_into('<H',image,branch,0xd100|(((after-branch-4)//2)&255))
        with fact_scope():self.assertEqual(find_inline_gram_windows(bytes(image)),[])
    def test_gram_mutually_exclusive_required_pairs(self):
        image=bytearray(gram_fixture())
        # Make one branch skip the 0x16 pair and the other skip 0x17.
        # The all-sites dictionary may contain both, but no forward path does.
        t=Thumb(image,0x510);t.op('push {lr}')
        for n,(index,value) in enumerate(((1,0x311),(5,0x230))):
            t.lines([f'movs r0,#{index}', 'bl #0x508',f'ldr r0,[pc,#{0x580+n*4}]','bl #0x500'])
        branch=t.pc;t.word(0xd000);t.lines(['movs r0,#22','bl #0x508','ldr r0,[pc,#0x588]','bl #0x500'])
        jump=t.pc;t.word(0xe000);other=t.pc;t.lines(['movs r0,#23','bl #0x508','ldr r0,[pc,#0x58c]','bl #0x500'])
        rest=t.pc;t.lines(['movs r0,#33','bl #0x508','ldr r0,[pc,#0x590]','bl #0x500','movs r0,#34','bl #0x508','pop {r3}','bx r3'])
        struct.pack_into('<H',image,branch,0xd000|(((other-branch-4)//2)&255))
        struct.pack_into('<H',image,jump,0xe000|(((rest-jump-4)//2)&2047))
        with fact_scope():self.assertEqual(find_inline_gram_windows(bytes(image)),[])
    def test_gram_structural_negatives(self):
        for off,word in ((42,0x019b),(40,0x238e),(32,0x780b),(36,0x8193),(12,0x2022),(46,0xdbf6)):
            image=bytearray(gram_fixture());struct.pack_into('<H',image,0x200+off,word)
            with fact_scope():p=find_inline_gram_windows(bytes(image))
            self.assertEqual(p,[])


class MonoBusTests(unittest.TestCase):
    def clear(self,p,pages=9):
        p.write(0x02000000,2,0xae)
        for page in range(pages):
            for command in (0xb0+page,0x10,0):p.write(0x02000000,2,command)
            for _ in range(128):p.write(0x02000002,2,0)
    def test_full_coverage_then_enable(self):
        p=BootPagePanel(9,1);self.clear(p)
        self.assertFalse(p.qualified)
        p.write(0x02000000,2,0xaf)
        self.assertTrue(p.qualified);self.assertEqual(p.frame,bytes([255])*128*72*3)
    def test_incomplete_clear_does_not_qualify(self):
        p=BootPagePanel(9,1);self.clear(p,8);p.write(0x02000000,2,0xaf)
        self.assertFalse(p.qualified)
    def test_wrong_width_and_unrelated_port(self):
        p=BootPagePanel(9,1)
        self.assertFalse(p.write(0x02800000,2,0xae));self.assertIsNone(p.rejection)
        p.write(0x02000000,1,0xae);self.assertIsNotNone(p.rejection)
    def test_actual_clear_can_replace_visible_text(self):
        p=BootPagePanel(9,1);self.clear(p);p.write(0x02000000,2,0xaf)
        for c in (0xb0,0x10,0):p.write(0x02000000,2,c)
        p.write(0x02000002,2,1);self.assertEqual(p.frame[:3],bytes(3))
        self.clear(p);p.write(0x02000000,2,0xaf)
        self.assertEqual(p.frame,bytes([255])*128*72*3)


class GramBusTests(unittest.TestCase):
    C,D=0x02000008,0x0200000a
    def reg(self,p,index,value):p.write(self.C,2,index);return p.write(self.D,2,value)[1]
    def test_port_ownership_and_invalid_width(self):
        p=GramWindow(2,2,2,2,self.C,self.D)
        self.assertEqual(p.write(self.C+4,2,0),(False,None))
        self.assertEqual(p.write(self.D,1,0),(True,None))
        self.assertEqual(p.rgb,bytes(12))
    def test_rgb565_row_order(self):
        p=GramWindow(2,2,2,2,self.C,self.D);self.reg(p,0x21,0);p.write(self.C,2,0x22)
        for value in (0xf800,0x07e0,0x001f,0xffff):_,frame=p.write(self.D,2,value)
        self.assertEqual(frame,bytes((255,0,0,0,255,0,0,0,255,255,255,255)))
    def test_column_order_and_negative_directions(self):
        for mode,start,expected in ((0x38,0,(1,3,2,4)),(0,0x0101,(4,3,2,1))):
            p=GramWindow(2,2,2,2,self.C,self.D);self.reg(p,5,mode);self.reg(p,0x21,start);p.write(self.C,2,0x22)
            for value in (1,2,3,4):_,frame=p.write(self.D,2,value<<11)
            self.assertEqual(tuple(frame[i]>>3 for i in range(0,len(frame),3)),expected)
    def test_backing_rows_outside_visible_canvas(self):
        p=GramWindow(2,1,2,2,self.C,self.D);self.reg(p,0x21,0);p.write(self.C,2,0x22)
        for value in (0xf800,0xf800,0xffff,0xffff):_,frame=p.write(self.D,2,value)
        self.assertEqual(frame,bytes((255,0,0))*2)


if __name__=='__main__':unittest.main()
