"""Synthetic tests of the indirect serial source proof; no firmware fixture."""
import struct
import unittest
from types import SimpleNamespace
from unittest.mock import DEFAULT, patch

from msm5xxx_emulator.detection.devices.baseband import rf_synth_indirect as model
from msm5xxx_emulator.detection.devices.baseband.rf_serial_copy import (
    _Unclosed, copy_region, copied_callback,
)


def half(data, at, *words):
    struct.pack_into('<'+'H'*len(words),data,at,*words)


def word(data, at, value):
    struct.pack_into('<I',data,at,value)


def mov(r, n): return 0x2000|r<<8|n
def adds(r,n): return 0x3000|r<<8|n
def subs(r,n): return 0x3800|r<<8|n
def cmp(r,n): return 0x2800|r<<8|n
def addi(rd,rs,n=0): return 0x1c00|n<<6|rs<<3|rd
def lsls(rd,rs,n): return n<<6|rs<<3|rd
def lsrs(rd,rs,n): return 0x0800|n<<6|rs<<3|rd
def ldr(rd,rn,n=0): return 0x6800|(n//4)<<6|rn<<3|rd
def strw(rd,rn,n=0): return 0x6000|(n//4)<<6|rn<<3|rd
def strb(rd,rn): return 0x7000|rn<<3|rd
def ldm(r,mask): return 0xc800|r<<8|mask
def stm(r,mask): return 0xc000|r<<8|mask
def ands(rd,rs):return 0x4000|rs<<3|rd
def bics(rd,rs):return 0x4380|rs<<3|rd
def orrs(rd,rs):return 0x4300|rs<<3|rd
def ldr_idx(rd,rn,rm):return 0x5800|rm<<6|rn<<3|rd


def lit(data,at,reg,pool,value):
    half(data,at,0x4800|reg<<8|((pool-((at+4)&~3))//4))
    word(data,pool,value)


def call(data,at,target):
    d=(target-at-4)&0x7fffff
    half(data,at,0xf000|d>>12,0xf800|(d>>1)&0x7ff)


def branch(data,at,target,cond=None):
    d=(target-at-4)//2
    half(data,at,(0xe000|(d&0x7ff)) if cond is None else
         (0xd000|cond<<8|(d&255)))


def copy_fixture(shift=0):
    """Construct reset interworking and four ordered copy/zero loops."""
    data=bytearray(0x10000)
    root,entry,copy,table,pool,src=(x+shift for x in (0x100,0x300,0x600,0x1000,0x800,0x2000))
    ram=0x20000000; length=0x124
    def arm_b(at,target): word(data,at,0xea000000|(((target-at-8)//4)&0xffffff))
    def arm_lit(at,rd,where,cond=14):word(data,at,(cond<<28)|0x059f0000|(rd<<12)|(where-at-8))
    arm_b(0,root);arm_b(root+0x20,entry)
    word(data,root,0xe321f0d3);arm_lit(root+4,13,root+0x40);word(data,root+0x40,ram+0x7000)
    for off,v in ((0,0xe321f0d2),(8,0xe321f0df),(16,0xe321f0d1),(20,0xe02dd00d),(28,0xe321f0d3)):
        word(data,entry+off,v)
    for off in (4,12,24):arm_lit(entry+off,13,entry+0x80)
    word(data,entry+0x80,ram+0x8000)
    arm_lit(entry+32,0,entry+0x84);word(data,entry+0x84,copy|1)
    word(data,entry+36,0xe3100001)
    arm_lit(entry+40,14,entry+0x88,1);word(data,entry+0x88,(entry+0x34)|1)
    arm_lit(entry+44,14,entry+0x8c,0);word(data,entry+0x8c,entry+0x38)
    word(data,entry+48,0xe12fff10)
    ops=[0,0xb480,mov(0,1),strb(0,1),mov(2,0),strb(2,1),0,0,ldr(0,0),ldr(5,4),0,0,
        lsrs(0,0,5),mov(2,1),ldr(4,4),strw(0,3),addi(7,3),0]+[ldm(5,1),stm(4,1)]*8+[
        strb(2,1),mov(0,0),strb(0,1),ldr(0,7),subs(0,1),strw(0,7),addi(3,0,1),0]
    tail=[0,ldr(0,0),lsls(0,0,27),lsrs(0,0,29),strw(0,7),0,ldm(5,1),stm(4,1),
        strb(2,1),mov(3,0),strb(3,1),ldr(0,7),subs(0,1),strw(0,7),addi(3,0,1),0,
        strb(2,1),strb(3,1),0,ldr(0,0),strw(0,7),0,ldr(4,0)]
    half(data,copy,*(ops+tail))
    for n,rd,value in ((0,1,0x3000100),(6,0,table+8),(7,4,table),(10,4,table+4),
        (11,3,ram+0x9000),(42,0,table+8),(60,0,table+16),(63,0,table+12)):
        lit(data,copy+2*n,rd,pool+4*n,value)
    branch(data,copy+34,copy+74);branch(data,copy+82,copy+36,1)
    branch(data,copy+94,copy+106);branch(data,copy+114,copy+96,1)
    first=[ldr(0,7),lsrs(0,0,5),strw(0,7),0,mov(0,0)]+[stm(4,1)]*8+[
        strb(2,1),strb(0,1),ldr(0,7),subs(0,1),strw(0,7),addi(3,0,1),0,
        0,ldr(0,0),lsls(0,0,27),lsrs(0,0,29),strw(0,7),0,mov(0,0),stm(4,1),
        strb(2,1),strb(0,1),ldr(0,7),subs(0,1),strw(0,7),addi(3,0,1),0,strb(2,1),strb(3,1)]
    second=[0,ldr(0,0),strw(0,7),0,ldr(5,0),0,ldr(4,0),ldr(0,7),lsrs(0,0,5),strw(0,7),0]+[
        ldm(5,1),stm(4,1)]*8+[strb(2,1),mov(3,0),strb(3,1),ldr(0,7),subs(0,1),
        strw(0,7),addi(3,0,1),0,0,ldr(0,0),lsls(0,0,27),lsrs(0,0,29),strw(0,7),0,
        ldm(5,1),stm(4,1),strb(2,1),mov(3,0),strb(3,1),ldr(0,7),subs(0,1),strw(0,7),
        addi(3,0,1),0,strb(2,1),strb(3,1)]
    third=[0,ldr(0,0),strw(0,7),0,ldr(4,0),ldr(0,7),lsrs(0,0,5),strw(0,7),0,mov(0,0)]+[
        stm(4,1)]*8+[strb(2,1),strb(0,1),ldr(0,7),subs(0,1),strw(0,7),addi(3,0,1),0,
        0,ldr(0,0),lsls(0,0,27),lsrs(0,0,29),strw(0,7),mov(0,0),0,stm(4,1),
        strb(2,1),strb(0,1),0,ldr(7,3),subs(7,1),strw(7,3),addi(3,7,1),0,
        strb(2,1),strb(0,1),0xbc80,0x4770]
    assert len(first)*2==0xcc-0x82 and len(second)*2==0x136-0xcc and len(third)*2==0x190-0x136
    for off,seq in ((0x82,first),(0xcc,second),(0x136,third)):half(data,copy+off,*seq)
    for a,b,cond in ((0x88,0xa0,None),(0xa8,0x8a,1),(0xb4,0xbe,None),(0xc6,0xb6,1),
                     (0xe0,0x108,None),(0x110,0xe2,1),(0x11c,0x128,None),(0x130,0x11e,1),
                     (0x146,0x15e,None),(0x166,0x148,1),(0x174,0x17c,None),(0x186,0x176,1)):
        branch(data,copy+a,copy+b,cond)
    for idx,(off,rd,value) in enumerate(((0xaa,0,table+16),(0xcc,0,table+20),(0xd2,0,table+24),
        (0xd6,0,table+28),(0x112,0,table+20),(0x136,0,table+32),(0x13c,0,table+36),
        (0x168,0,table+32),(0x17c,3,ram+0x9000))):
        lit(data,copy+off,rd,pool+0x140+4*idx,value)
    for idx,v in enumerate((src,ram,length,ram+length,0x200,0x24,0x3000,ram+0x400,4,ram+0x500)):
        word(data,table+4*idx,v)
    slot=ram+0x40;selector=ram+0x38;descriptor=ram+0x600
    word(data,src+0x40,0x3501);data[src+0x38]=0x44
    return data,slot,selector,descriptor,copy,table,src


class IndirectRFSynthTests(unittest.TestCase):
    def test_public_finder_accepts_a_copied_callback(self):
        data, slot, selector, descriptor, _copy, table, _src = copy_fixture()
        reader, writer = 0x20, 0x3500
        half(data, writer + 0x2c, 0x2101, 22 << 6 | 1 << 3 | 1)

        def writer_probe(_image, at, _guards):
            if at != writer:
                raise _Unclosed('unexpected synthetic writer')
            return selector, descriptor, table

        with patch.multiple(
                model, _body=DEFAULT, _edges=DEFAULT, _fn=DEFAULT, _decode=DEFAULT,
                _program_owner=DEFAULT, _writer=DEFAULT, _routing=DEFAULT,
                _task_registration=DEFAULT, _closed_call_owner=DEFAULT,
                _slot_references=DEFAULT, _direct_slot_overlap=DEFAULT,
                facts_for=DEFAULT) as stubs, \
             patch('msm5xxx_emulator.detection.devices.baseband.rf_synth._literal',
                   return_value=0x03000720), \
             patch('msm5xxx_emulator.detection.devices.baseband.rf_synth._selector_linkage',
                   return_value=(0x900, 0x920, 0x940, (0x960,))), \
             patch.object(model, 'copied_callback', wraps=copied_callback) as callback:
            stubs['_decode'].return_value = [SimpleNamespace(mnemonic='blt')]
            stubs['_program_owner'].return_value = (slot, 0x800, 0x100)
            stubs['_writer'].side_effect = writer_probe
            stubs['_routing'].return_value = (0x880, 0x8a0)
            stubs['facts_for'].return_value = SimpleNamespace(
                call_candidates=lambda _isa: ())

            profile = model.find_indirect_serial_rf_synth(bytes(data), reader)

        self.assertIsNotNone(profile)
        self.assertEqual(profile['consumer'], reader)
        self.assertEqual(profile['writer'], writer)
        self.assertEqual(profile['signature'], 'indirect-same-port-serial-v1')
        callback.assert_called_once()

    def test_copied_pointer_and_reset_mutations(self):
        for shift in (0,0x80):
            img,slot,selector,desc,copy,table,src=copy_fixture(shift)
            with self.subTest(shift=shift):
                self.assertEqual(copied_callback(bytes(img),slot,selector,desc,[])[0],0x3500)
                for off,val in ((src+0x40,0x3500), (table+28,slot), (table+36,slot)):
                    bad=bytearray(img);word(bad,off,val)
                    with self.assertRaises(_Unclosed):copied_callback(bytes(bad),slot,selector,desc,[])
                bad=bytearray(img);bad[src+0x38]=0
                with self.assertRaises(_Unclosed):copied_callback(bytes(bad),slot,selector,desc,[])
                bad=bytearray(img);half(bad,copy+0xe0,0x4770)
                with self.assertRaises(_Unclosed):copied_callback(bytes(bad),slot,selector,desc,[])
                with self.assertRaises(_Unclosed):copied_callback(bytes(img),slot,selector,slot,[])
                bad=bytearray(img);word(bad,0x120+shift,0xe1a00000)
                with self.assertRaises(_Unclosed):copied_callback(bytes(bad),slot,selector,desc,[])

    def test_same_port_frame_semantics(self):
        data=bytearray(0x800);writer=0x100;at=writer+0xb8
        seq=[lsls(2,6,3),0,ldr_idx(2,6,2),bics(2,3),addi(6,2),orrs(6,3),
             strw(6,0),mov(7,8),lsls(6,1,8),0,orrs(2,4),0,bics(2,4),addi(6,2),
             orrs(6,3),strw(6,0),strw(2,0),lsls(1,1,1),strw(6,0),subs(7,1),0,
             strw(2,0),subs(5,1),0,orrs(2,4),addi(1,2),orrs(1,3),strw(1,0)]
        half(data,at,*seq);lit(data,writer+0xba,6,0x300,0x20000100)
        for a,b,c in ((0xca,0xd0,5),(0xce,0xd2,None),(0xe0,0xc8,1),(0xe6,0xc0,1)):
            branch(data,writer+a,writer+b,c)
        model._wire_frame(bytes(data),writer)
        for off,opcode in ((0xc6,mov(7,7)),(0xda,lsls(1,1,2)),(0xc4,strw(6,1)),(0xe2,0x46c0)):
            bad=bytearray(data);half(bad,writer+off,opcode)
            with self.assertRaises(_Unclosed):model._wire_frame(bytes(bad),writer)
        bad=bytearray(data);branch(bad,writer+0xe0,writer+0xca,1)
        with self.assertRaises(_Unclosed):model._wire_frame(bytes(bad),writer)

    def test_route_field_order(self):
        data=bytearray(0x500);at=0x100;desc=0x20000100
        seq=[0xb410,mov(4,0),cmp(0,0),0,0,cmp(0,1),0,cmp(0,2),0,
             stm(3,6),subs(3,8),adds(3,8),stm(3,0x14),0xbc10,0x4770,
             strw(1,3,0x10),strw(2,3,0x14),adds(3,0x18),stm(3,0x14),0,
             strw(1,3,0x20),strw(2,3,0x24),adds(3,0x28),stm(3,0x14),0]
        half(data,at,*seq);lit(data,at+6,3,0x200,desc)
        for a,b,c in ((8,0x1e,0),(12,0x28,0),(16,0x1a,1),(0x26,0x1a,None),(0x30,0x1a,None)):
            branch(data,at+a,at+b,c)
        model._route_setter(bytes(data),at,desc,[])
        for off,op in ((0x12,stm(3,2)),(0x1e,strw(1,3,0x14)),(0x2e,stm(3,0x12))):
            bad=bytearray(data);half(bad,at+off,op)
            with self.assertRaises(_Unclosed):model._route_setter(bytes(bad),at,desc,[])
        bad=bytearray(data);branch(bad,at+8,at+0x1a,0)
        with self.assertRaises(_Unclosed):model._route_setter(bytes(bad),at,desc,[])

    def test_ordered_divider_callback(self):
        data=bytearray(0x500);at=0x100;slot=0x20000100;veneer=0x200;dest=0x280
        half(data,at,0,lsrs(2,0,24),mov(1,15),mov(0,18),ldr(3,5))
        lit(data,at,5,0x180,slot)
        half(data,at+14,lsls(0,4,16),lsrs(2,0,24),mov(1,255),mov(0,19),ldr(3,5))
        half(data,at+28,lsls(2,4,24),lsrs(2,2,24),mov(1,255),mov(0,20),ldr(3,5))
        for off in (10,24,38):call(data,at+off,veneer)
        half(data,veneer,0x4778,0x46c0);word(data,veneer+4,0xe59fc000)
        word(data,veneer+8,0xe12fff1c);word(data,veneer+12,dest);word(data,dest,0xe12fff13)
        self.assertEqual(model._program_sequence(bytes(data),at,[]),(slot,veneer))
        for offset,opcode in ((6,mov(0,20)),(20,mov(0,18)),(36,strw(3,5))):
            bad=bytearray(data);half(bad,at+offset,opcode)
            with self.assertRaises(_Unclosed):model._program_sequence(bytes(bad),at,[])
        bad=bytearray(data);call(bad,at+24,veneer+4)
        with self.assertRaises(_Unclosed):model._program_sequence(bytes(bad),at,[])
        bad=bytearray(data);word(bad,dest,0xe12fff12)
        with self.assertRaises(_Unclosed):model._program_sequence(bytes(bad),at,[])

    def test_closed_call_and_ordered_path_reject_disconnect_and_skip(self):
        from msm5xxx_emulator.detection.facts import facts_for, CodeAddress
        data=bytearray(0x400);entry=0x100;target=0x220
        half(data,entry,0xb500)
        call(data,entry+2,target);call(data,entry+6,target)
        half(data,entry+10,0xbc08,0x4718)
        half(data,target,0x4770)
        model._closed_call_owner(bytes(data),entry+2,target,[])
        fn=facts_for(bytes(data)).function(CodeAddress(entry,'thumb'))
        model._ordered(fn,[entry+2,entry+6])
        bad=bytearray(data);branch(bad,entry+2,entry+6,0);half(bad,entry+4,0x46c0)
        with self.assertRaises(_Unclosed):model._closed_call_owner(bytes(bad),entry+2,target,[])
        fn=facts_for(bytes(bad)).function(CodeAddress(entry,'thumb'))
        # First call no longer exists on the conditional path.
        self.assertFalse(any(p.address==entry+2 for p,t in fn.calls))
        bad=bytearray(data);branch(bad,entry+2,entry+6)
        with self.assertRaises(_Unclosed):model._closed_call_owner(bytes(bad),entry+2,target,[])
        # Separate branch bypass of the first live call while the latter is reachable.
        bad=bytearray(0x400);half(bad,entry,0xb500,cmp(0,0))
        branch(bad,entry+4,entry+10,0);call(bad,entry+6,target)
        call(bad,entry+10,target);half(bad,entry+14,0xbc08,0x4718)
        half(bad,target,0x4770)
        fn=facts_for(bytes(bad)).function(CodeAddress(entry,'thumb'))
        with self.assertRaises(_Unclosed):model._ordered(fn,[entry+6,entry+10])

    def test_nearby_concrete_alias_store(self):
        data=bytearray(0x500);at=0x100;slot=0x20000100
        lit(data,at,2,0x180,slot-4);half(data,at+2,strw(1,2),0x4770)
        model._direct_slot_overlap(bytes(data),slot,[])
        bad=bytearray(data);half(bad,at+2,strw(1,2,4))
        with self.assertRaises(_Unclosed):model._direct_slot_overlap(bytes(bad),slot,[])
        bad=bytearray(data);half(bad,at+2,mov(3,4),0x5000|3<<6|2<<3|1,0x4770)
        with self.assertRaises(_Unclosed):model._direct_slot_overlap(bytes(bad),slot,[])
        bad=bytearray(data);half(bad,at+2,stm(2,3))
        with self.assertRaises(_Unclosed):model._direct_slot_overlap(bytes(bad),slot,[])

    def test_thumb_register_dispatch_requires_exact_bx_r3(self):
        data=bytearray(0x400);at=0x100;target=0x200
        half(data,at,0x4778,0x46c0);word(data,at+4,0xe59fc000)
        word(data,at+8,0xe12fff1c);word(data,at+12,target|1);half(data,target,0x4718)
        model._indirect_veneer(bytes(data),at,[])
        bad=bytearray(data);half(bad,target,0x4720)
        with self.assertRaises(_Unclosed):model._indirect_veneer(bytes(bad),at,[])

    def test_direct_slot_store_is_not_a_callback_load(self):
        data=bytearray(0x400);at=0x100;slot=0x20000100
        lit(data,at,3,0x180,slot);half(data,at+2,ldr(3,3),0x4770)
        model._slot_references(bytes(data),slot,0,[])
        bad=bytearray(data);half(bad,at+2,strw(3,3))
        with self.assertRaises(_Unclosed):model._slot_references(bytes(bad),slot,0,[])
        bad=bytearray(data);lit(bad,0x200,2,0x240,slot);half(bad,0x202,strw(1,2),0x4770)
        with self.assertRaises(_Unclosed):model._slot_references(bytes(bad),slot,0,[])


if __name__=='__main__':
    unittest.main()
