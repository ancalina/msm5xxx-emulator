"""Generated instruction grammar and invented pixels, no firmware fixtures."""
import struct
import threading
import unittest
from types import SimpleNamespace
from msm5xxx_emulator.detection.devices.display.inline_window43 import find_inline_window43
from msm5xxx_emulator.detection.fact_cache import fact_scope, bind_facts
from msm5xxx_emulator.detection.image_view import ImageView
from msm5xxx_emulator.devices.display.inline_window43 import InlineWindow43
from msm5xxx_emulator.devices.display.controller import DisplayControllerMixin


def source_fixture(*, origin=0x100, width=4, height=3, loop_width=None, loop_height=None, caller=True, command=0x43):
    image=bytearray(max(0x10000,origin+0x200));words=[];labels={};fixups=[];pc=origin;pool=origin+0x100
    def emit(word):
        nonlocal pc
        struct.pack_into('<H',image,pc,word);pc+=2
    def label(name):labels[name]=pc
    def branch(op,name):fixups.append((pc,op,name));emit(op)
    emit(0xb480) # push r7
    emit(0x4a00|((pool-((pc+4)&~3))//4)) # known fill word
    emit(0x2000|command);emit(0x2101);emit(0x0649);emit(0x7008)
    for value in [0,width-1,0x42,0,height-1]:emit(0x2000|value);emit(0x7008)
    emit(0x2000);label('outer');emit(0x2800|(height if loop_height is None else loop_height));branch(0xda00,'end');branch(0xe000,'inner_init')
    label('outer_inc');emit(0x1c43);emit(0x1c18);branch(0xe000,'outer')
    label('inner_init');emit(0x2100);label('inner');emit(0x2900|(width if loop_width is None else loop_width));branch(0xda00,'outer_inc');branch(0xe000,'pixel')
    label('inner_inc');emit(0x1c4b);emit(0x1c19);branch(0xe000,'inner')
    label('pixel');emit(0x2301);emit(0x065b);emit(0x809a);branch(0xe000,'inner_inc')
    label('end');emit(0xbc80);emit(0x4770)
    for at,op,target in fixups:
        delta=(labels[target]-at-4)//2;mask=0xff if op&0xf000==0xd000 else 0x7ff
        struct.pack_into('<H',image,at,op|(delta&mask))
    struct.pack_into('<I',image,pool,0xffff)
    if caller:
        at=0x80;delta=origin-(at+2)-4
        struct.pack_into('<4H',image,at,0xb500,0xf000|(delta>>12&0x7ff),0xf800|(delta>>1&0x7ff),0xbd00)
    return bytes(image)



def wrapped_fixture(*, origin=0x200, stack=False, constant_command=False,
                    constant_pixel=False, conditional_command=False):
    """Invent a 2x2 clear and tiny argument-forwarding or faulty helpers."""
    image=bytearray(max(0x10000,origin+0x300));pc=origin
    command_helper=origin+0x100;pixel_helper=origin+0x140;pool=origin+0x180
    def emit(word):
        nonlocal pc
        struct.pack_into('<H',image,pc,word);pc+=2
    def call(target):
        delta=target-pc-4
        emit(0xf000|((delta>>12)&0x7ff));emit(0xf800|((delta>>1)&0x7ff))
    def branch(op,target):
        mask=0xff if op&0xf000==0xd000 else 0x7ff
        emit(op|(((target-pc-4)//2)&mask))
    emit(0xb500)
    if stack:emit(0xb085)
    for value in (0x43,0,1,0x42,0,1):
        emit(0x2000|value);call(command_helper)
    if stack:
        emit(0x2000);start=pc
        for w in (0x9004,0x9804,0x2301,0x009b,0x4298):emit(w)
        branch(0xda00,start+30);branch(0xe000,start+22)
        for w in (0x9804,0x3001,0x9004):emit(w)
        branch(0xe000,start+2)
        emit(0x4800|((pool-((pc+4)&~3))//4));call(pixel_helper)
        branch(0xe000,start+14);emit(0xb005)
    else:
        start=pc
        for w in (0x2000,0x2101,0x0649,0x2200,0x804a,0x3001,0x2301,0x009b,0x4298):emit(w)
        branch(0xdb00,start+8)
    emit(0xbd00)
    pc=command_helper
    if constant_command:emit(0x205a)
    if conditional_command:
        emit(0x2a00);branch(0xd000,command_helper+10)
    for w in (0x2101,0x0649,0x8008,0x4770):emit(w)
    pc=pixel_helper
    if constant_pixel:
        emit(0x4800|((pool+4-((pc+4)&~3))//4))
        struct.pack_into('<I',image,pool+4,0x5678)
    for w in (0x2101,0x0649,0x8048,0x4770):emit(w)
    struct.pack_into('<I',image,pool,0x1234)
    pc=0x80;emit(0xb500);call(origin);emit(0xbd00)
    return bytes(image)

def command(panel,*values):
    for value in values:panel.write(panel.command_port,panel.command_size,value)


class EvidenceTests(unittest.TestCase):
    def test_generated_called_fill_geometry(self):
        panel=find_inline_window43(source_fixture())
        self.assertIsNotNone(panel)
        self.assertEqual((panel['width'],panel['height'],panel['command_size'],panel['data_port']),(4,3,1,0x02000004))
    def test_relocated_function(self):
        for origin in (0x100,0x800,0x1400):
            with self.subTest(origin=origin):self.assertEqual(find_inline_window43(source_fixture(origin=origin).ljust(0x20000,b'\0'))['width'],4)
    def test_wrapped_register_and_stack_clear_forward_argument(self):
        for stack in (False,True):
            with self.subTest(stack=stack):
                panel=find_inline_window43(wrapped_fixture(stack=stack))
                self.assertIsNotNone(panel)
                self.assertEqual((panel['width'],panel['height'],panel['command_size']),(2,2,2))
    def test_wrapped_helpers_must_forward_the_actual_argument(self):
        for kwargs in ({'constant_command':True},{'stack':True,'constant_pixel':True},
                       {'conditional_command':True}):
            with self.subTest(kwargs=kwargs):
                self.assertIsNone(find_inline_window43(wrapped_fixture(**kwargs)))
    def test_relocated_inline_bodies_cross_old_cutoff(self):
        for origin in (0x200,0xffe0,0x10000,0x10400):
            with self.subTest(origin=origin):
                self.assertEqual(find_inline_window43(source_fixture(origin=origin).ljust(0x20000,b'\0'))['width'],4)
                self.assertEqual(find_inline_window43(wrapped_fixture(origin=origin).ljust(0x20000,b'\0'))['width'],2)
    def test_relocated_missing_supplied_instruction(self):
        image=source_fixture(origin=0x10000).ljust(0x20000,b'\0')
        hole=0x10020
        with fact_scope():
            bind_facts(image,ImageView.sparse(((0,image[:hole]),(hole+2,image[hole+2:]))))
            self.assertIsNone(find_inline_window43(image))
    def test_conflicting_relocated_proof_is_not_ignored(self):
        lo=source_fixture(origin=0x200).ljust(0x11000,b'\0')
        hi=source_fixture(origin=0x10400,width=5).ljust(0x11000,b'\0')
        image=bytearray(lo);image[0x10400:]=hi[0x10400:]
        # The second wrapper is independently called from another site.
        at=0x90;delta=0x10400-(at+2)-4
        struct.pack_into('<4H',image,at,0xb500,0xf000|(delta>>12&0x7ff),0xf800|(delta>>1&0x7ff),0xbd00)
        self.assertIsNone(find_inline_window43(bytes(image)))
    def test_geometry_boundary_matches_consumer(self):
        for width,height in ((255,3),(3,255)):
            with self.subTest(width=width,height=height):
                panel=find_inline_window43(source_fixture(width=width,height=height))
                self.assertIsNotNone(panel)
                self.assertEqual((panel['width'],panel['height']),(width,height))
                self.assertIsInstance(InlineWindow43(width,height,0,0,0x02000000,0x02000004,1),InlineWindow43)
        for width,height in ((256,3),(3,256)):
            with self.subTest(width=width,height=height):
                self.assertIsNone(find_inline_window43(source_fixture(width=width,height=height)))
                with self.assertRaises(ValueError):InlineWindow43(width,height,0,0,0x02000000,0x02000004,1)
    def test_reject_incomplete_proofs(self):
        for kwargs in ({'caller':False},{'command':0x41},{'loop_width':5},{'loop_height':4}):
            with self.subTest(kwargs=kwargs):self.assertIsNone(find_inline_window43(source_fixture(**kwargs)))


class PixelTests(unittest.TestCase):
    def test_invalid_geometry(self):
        for args in [(1,2,0,0,0x02000000,0x02000002,2),(2,2,255,0,0x02000000,0x02000002,2),(2,2,0,0,0x03000000,0x02000002,2),(2,2,0,0,0x02000000,0x02000002,4)]:
            with self.subTest(args=args),self.assertRaises(ValueError):InlineWindow43(*args)
    def test_known_rgb565_and_origin(self):
        p=InlineWindow43(2,2,2,2,0x02000000,0x02000002,2);command(p,0x43,2,3,0x42,2,3)
        emitted=[]
        for value in (0xf800,0x07e0,0x001f,0xffff):
            _,frame=p.write(p.data_port,2,value)
            if frame is not None:emitted.append(frame)
        self.assertEqual(emitted,[bytes((255,0,0,0,255,0,0,0,255,255,255,255))])
    def test_partial_initial_frame_never_promotes(self):
        p=InlineWindow43(8,16,0,0,0x02000000,0x02000004,2);command(p,0x43,0,7,0x42,0,15)
        for _ in range(3):self.assertIsNone(p.write(p.data_port,2,0xffff)[1])
        self.assertIsNone(p.scanout_snapshot());self.assertIsNone(p.write(p.command_port,2,0x43)[1])
    def test_complete_coverage_before_current_window_wrap(self):
        p=InlineWindow43(2,2,0,0,0x02000000,0x02000002,2)
        q=InlineWindow43(2,2,0,0,0x02000000,0x02000002,2)
        for panel in (p,q):
            command(panel,0x43,0,1,0x42,1,1)
            for value in (0xf800,0x07e0):panel.write(panel.data_port,2,value)
        command(p,0x43,0,1,0x42,0,1)
        command(q,0x43,0,1,0x42,0,0)
        for panel in (p,q):
            self.assertIsNone(panel.write(panel.data_port,2,0x001f)[1]);self.assertIsNone(panel.scanout_snapshot())
        self.assertIsNone(p.write(p.data_port,2,0xffff)[1])
        _,expected=q.write(q.data_port,2,0xffff)
        self.assertEqual(p.scanout_snapshot(),expected)
        self.assertEqual(p.write(p.command_port,1,0x43),(True,None))
        self.assertTrue(p.dirty)
        self.assertEqual(p.write(p.command_port,2,0x43),(True,expected))
        self.assertIsNone(p.write(p.command_port,2,0)[1])
    def test_partial_glyph_after_initialization(self):
        p=InlineWindow43(8,16,0,0,0x02000000,0x02000004,2);command(p,0x43,0,7,0x42,0,15)
        for _ in range(128):p.write(p.data_port,2,0xffff)
        command(p,0x43,0,5,0x42,0,14)
        for _ in range(84):p.write(p.data_port,2,0)
        snap=p.scanout_snapshot()
        self.assertEqual(sum(snap[i:i+3]==bytes(3) for i in range(0,len(snap),3)),84)
        self.assertEqual(p.write(p.command_port,2,0x43)[1],snap)
        self.assertEqual(snap[14*8*3:],b'\xff'*(2*8*3))
    def test_unrelated_port_and_invalid_pixel_width(self):
        p=InlineWindow43(2,2,0,0,0x02000000,0x02000002,1)
        self.assertEqual(p.write(0x02800002,2,0),(False,None));command(p,0x43,0,1,0x42,0,1)
        self.assertEqual(p.write(p.data_port,1,0),(True,None));self.assertIsNone(p.scanout_snapshot())
    def test_invalid_command_is_not_a_dirty_publication_boundary(self):
        for command_size,data_port in ((1,0x02000004),(2,0x02000002)):
            with self.subTest(command_size=command_size):
                p=InlineWindow43(2,2,0,0,0x02000000,data_port,command_size)
                command(p,0x43,0,1,0x42,0,1)
                for _ in range(4):p.write(p.data_port,2,0xffff)
                command(p,0x43,0,1,0x42,0,1);p.write(p.data_port,2,0)
                snap=p.scanout_snapshot();self.assertTrue(p.dirty)
                for size,value in ((4,0x43),(3-command_size,0x43),(command_size,0x100 if command_size==1 else 0x10000)):
                    self.assertEqual(p.write(p.command_port,size,value),(True,None))
                    self.assertTrue(p.dirty);self.assertEqual(p.scanout_snapshot(),snap)
                self.assertEqual(p.write(0x02800000,command_size,0x43),(False,None))
                self.assertTrue(p.dirty)
                # A real valid command can publish the earlier retained update.
                self.assertEqual(p.write(p.command_port,command_size,0x43),(True,snap))
                self.assertFalse(p.dirty)
                # Repeated commands/parameters without a new pixel do not emit.
                self.assertEqual(p.write(p.command_port,command_size,0),(True,None))
                self.assertEqual(p.write(p.command_port,command_size,1),(True,None))
                self.assertEqual(p.write(p.command_port,command_size,0x51),(True,None))
    def test_controller_opt_in_snapshot_does_not_invent_frame_event(self):
        p=InlineWindow43(2,2,0,0,0x02000000,0x02000002,2);command(p,0x43,0,1,0x42,0,1)
        for _ in range(4):p.write(p.data_port,2,0xffff)
        command(p,0x43,0,1,0x42,0,1);p.write(p.data_port,2,0)
        d=DisplayControllerMixin();d._display_lock=threading.RLock();d.config=SimpleNamespace(width=2,height=2,display_geometry_source=p.geometry_source)
        d._lcd_b0_source_page=p;d.display_frame=b'\xff'*12;d.frame_sequence=7
        self.assertEqual(d.display_snapshot(),(2,2,p.scanout_snapshot()));self.assertEqual(d.frame_sequence,7)
        d.config.display_geometry_source='other-owner';self.assertEqual(d.display_snapshot(),(2,2,b'\xff'*12))

if __name__=='__main__':unittest.main()
