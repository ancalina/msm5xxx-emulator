"""Independent synthetic structures for the bounded NOR source admission."""
import struct
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from msm5xxx_emulator.detection.devices.storage import copied_word_amd as model
from msm5xxx_emulator.detection.facts import bind_facts, fact_scope, facts_for
from msm5xxx_emulator.detection.image_view import ImageView
from msm5xxx_emulator.detection.devices.storage.transport_projection import qemu_amd_bank_profile


def descriptor_fixture(count=3, sector=0x1000):
    image = bytearray(0x20000)
    desc, base = 0x4100, 0x10000
    def put(at, *words):
        struct.pack_into('<'+'I'*len(words),image,at,*words)
    put(desc,0x100,count)
    put(desc+8,*([sector]*count))
    put(desc+0xa4,0x123400ab,0,1,base//2,count*sector//2)
    put(desc+0xb8,*[0x2001+4*i for i in range(6)])
    return image,desc,base


def copy_fixture(shift=0,length=0x124):
    """Assemble a tiny independent ARM/Thumb copy loop using ISA fields."""
    image=bytearray(0x10000)
    root,entry,copy,table,pool,src=(x+shift for x in (0x100,0x300,0x600,0x1000,0x800,0x2000))
    ram=0x20000000
    def word(at,v): struct.pack_into('<I',image,at,v)
    def half(at,v): struct.pack_into('<H',image,at,v)
    def arm_b(at,target): word(at,0xea000000|(((target-at-8)//4)&0xffffff))
    def arm_lit(at,rd,where,cond=14): word(at,(cond<<28)|0x059f0000|(rd<<12)|(where-at-8))
    def th_lit(at,rd,where): half(at,0x4800|rd<<8|((where-((at+4)&~3))//4))
    def branch(at,dest,conditional=False):
        half(at,(0xd100 if conditional else 0xe000)|(((dest-at-4)//2)&(0xff if conditional else 0x7ff)))
    arm_b(0,root);arm_b(root+0x20,entry)
    word(root,0xe321f0d3)
    arm_lit(root+4,13,root+0x40);word(root+0x40,ram+0x7000)
    # Hand-off with explicit processor-mode and stack setup; addresses are synthetic.
    for off,v in ((0,0xe321f0d2),(8,0xe321f0df),(16,0xe321f0d1),(20,0xe02dd00d),(28,0xe321f0d3)):
        word(entry+off,v)
    for offset in (4,12,24): arm_lit(entry+offset,13,entry+0x80)
    word(entry+0x80,ram+0x8000)
    arm_lit(entry+32,0,entry+0x84);word(entry+0x84,copy|1)
    word(entry+36,0xe3100001)
    arm_lit(entry+40,14,entry+0x88,1);word(entry+0x88,(entry+0x34)|1)
    arm_lit(entry+44,14,entry+0x8c,0);word(entry+0x8c,entry+0x38)
    word(entry+48,0xe12fff10)
    # Tiny instruction encoders use independent base opcodes, not ROM bytes.
    mov=lambda r,imm:0x2000|(r<<8)|imm
    ldr=lambda r,b,imm=0:0x6800|((imm//4)<<6)|(b<<3)|r
    strw=lambda r,b,imm=0:0x6000|((imm//4)<<6)|(b<<3)|r
    strb=lambda r,b:0x7000|(b<<3)|r
    lsrs=lambda rd,rs,imm:0x0800|(imm<<6)|(rs<<3)|rd
    lsls=lambda rd,rs,imm:0x0000|(imm<<6)|(rs<<3)|rd
    addi=lambda rd,rs,imm:0x1c00|(imm<<6)|(rs<<3)|rd
    ldm=lambda r,m:0xc800|(r<<8)|m
    stm=lambda r,m:0xc000|(r<<8)|m
    ops=[0,0xb480,mov(0,1),strb(0,1),mov(2,0),strb(2,1),0,0,ldr(0,0),ldr(5,4),0,0,
        lsrs(0,0,5),mov(2,1),ldr(4,4),strw(0,3),addi(7,3,0),0]+[ldm(5,1),stm(4,1)]*8+[strb(2,1),mov(0,0),strb(0,1),ldr(0,7),0x3801,strw(0,7),addi(3,0,1),0]
    tail=[0,ldr(0,0),lsls(0,0,27),lsrs(0,0,29),strw(0,7),0,ldm(5,1),stm(4,1),strb(2,1),mov(3,0),strb(3,1),ldr(0,7),0x3801,strw(0,7),addi(3,0,1),0,strb(2,1),strb(3,1),0,ldr(0,0),strw(0,7),0,ldr(4,0)]
    for j,v in enumerate(ops+tail): half(copy+2*j,v)
    for n,rd,value in ((0,1,0x3000100),(6,0,table+8),(7,4,table),(10,4,table+4),(11,3,ram+0x9000),
                       (42,0,table+8),(60,0,table+16),(63,0,table+12)):
        where=pool+4*n;th_lit(copy+2*n,rd,where);word(where,value)
    branch(copy+34,copy+74);branch(copy+82,copy+36,True)
    branch(copy+84+10,copy+84+22);branch(copy+84+30,copy+84+12,True)
    for k,v in enumerate((src,ram,length,ram+length,0x200)):word(table+4*k,v)
    return bytes(image),ram,src,length


class CopiedWordAmdTests(unittest.TestCase):
    def test_geometry_is_derived_not_fixed(self):
        for count,sector in ((2,0x2000),(5,0x1000)):
            image,desc,base=descriptor_fixture(count,sector)
            self.assertEqual(model._descriptor(bytes(image),0x4000,0x800,len(image),[])[1:4],
                             (base,count*sector,sector))

    def test_descriptor_last_complete_record_and_boundary_ambiguity(self):
        image, desc, _ = descriptor_fixture()
        src = 0x4000
        length = desc + 0xd0 - src
        self.assertEqual(model._descriptor(bytes(image), src, length, len(image), [])[0], desc)
        with self.assertRaisesRegex(model._Unclosed, 'descriptor-unclosed'):
            model._descriptor(bytes(image), src, length - 4, len(image), [])
        second = desc + 0x200
        image[second:second + 0xd0] = image[desc:desc + 0xd0]
        with self.assertRaisesRegex(model._Unclosed, 'descriptor-ambiguous'):
            model._descriptor(bytes(image), src, second + 0xd0 - src, len(image), [])

    def test_copied_literal_complete_boundary_alignment_and_outside_pool(self):
        src, dst = 0x100, 0x20001000
        data = bytearray(0x400)
        # The runtime LDR at dst loads a word at dst+0x3c.
        def literal(off):
            struct.pack_into('<H', data, src, 0x4800 | ((off - 4) // 4))
            struct.pack_into('<I', data, src + off, 0x12345678)
            return model._decode(bytes(data), src, 2, address=dst)[0]
        guards = []
        ins = literal(0x3c)
        self.assertEqual(model._literal(bytes(data), ins, guards,
                         source_delta=src-dst, runtime_copy=(dst, dst+0x40)), 0x12345678)
        self.assertEqual(guards, [(src+0x3c, src+0x40)])
        # A straddling word, a misaligned source translation, and each of
        # six words after the copied span have no runtime backing.
        for end, delta in ((dst+0x3e, src-dst), (dst+0x40, src-dst+1)):
            with self.assertRaisesRegex(model._Unclosed, 'literal-outside-runtime-copy'):
                model._literal(bytes(data), ins, [], source_delta=delta,
                               runtime_copy=(dst, end))
        for off in range(0x80, 0x98, 4):
            ins = literal(off)
            with self.assertRaisesRegex(model._Unclosed, 'literal-outside-runtime-copy'):
                model._literal(bytes(data), ins, [], source_delta=src-dst,
                               runtime_copy=(dst, dst+0x48))

    def test_state_full_span_inside_straddling_aligned_adjacency(self):
        ram, dst, n = 0x20000000, 0x20001000, 0x400
        for state in (dst-4, dst, dst+n-4, dst-17, ram+0xffff):
            self.assertFalse(model._state_disjoint_from_copy(state, dst, n, ram, 0x10000))
        for state in (dst-16, dst+n, ram):
            self.assertTrue(model._state_disjoint_from_copy(state, dst, n, ram, 0x10000))

    def test_partial_capture_and_sector_mismatch_rejected(self):
        image,desc,base=descriptor_fixture()
        with self.assertRaises(model._Unclosed):
            model._descriptor(bytes(image[:base+0x1000]),0x4000,0x800,len(image),[])
        struct.pack_into('<I',image,desc+12,0x2000)
        with self.assertRaises(model._Unclosed):
            model._descriptor(bytes(image),0x4000,0x800,len(image),[])

    def test_relocated_copy_tail_and_reset_handoff(self):
        for shift in (0,0x80):
            image,ram,src,length=copy_fixture(shift)
            self.assertEqual(model._copy(image,ram,0x10000,[])[:3],(src,ram,length))
            broken=bytearray(image);struct.pack_into('<H',broken,0x600+shift+82,0xe000)
            with self.assertRaises(model._Unclosed): model._copy(bytes(broken),ram,0x10000,[])
            broken=bytearray(image);struct.pack_into('<I',broken,0x120+shift,0xe1a00000)
            with self.assertRaises(model._Unclosed): model._copy(bytes(broken),ram,0x10000,[])

    def test_dead_reset_handoff_cannot_admit_copy_owner(self):
        for shift in (0,0x80):
            image,ram,_,_=copy_fixture(shift)
            for replacement in (0xe12fff1e, 0xea00000e):  # early LR return; branch over handoff
                broken=bytearray(image)
                struct.pack_into('<I',broken,0x100+shift,replacement)
                with self.assertRaises(model._Unclosed):
                    model._copy(bytes(broken),ram,0x10000,[])

    def test_copy_trampoline_and_pulse_alias_rejected(self):
        for shift in (0,0x80):
            image,ram,_,_=copy_fixture(shift)
            entry=0x300+shift
            # Early return, loop, and a literal destination not feeding BX.
            for offset,value in ((4,0xe12fff1e),(20,0xeafffffe),
                                 (32,struct.unpack_from('<I',image,entry+32)[0]|0x4000),
                                 (0x80,0)):
                changed=bytearray(image);struct.pack_into('<I',changed,entry+offset,value)
                with self.assertRaises(model._Unclosed):
                    model._copy(bytes(changed),ram,0x10000,[])
            changed=bytearray(image);struct.pack_into('<I',changed,0x800+shift,ram)
            with self.assertRaises(model._Unclosed):
                model._copy(bytes(changed),ram,0x10000,[])

    def test_direct_root_unproved_call_or_stack_rejected(self):
        image,ram,_,_=copy_fixture()
        for address,value in ((0x104,0xe1a00000),(0x140,ram),
                              (0x108,0xeb00003c)):
            changed=bytearray(image);struct.pack_into('<I',changed,address,value)
            # Raw BL's return edge must not substitute for a proved callee.
            struct.pack_into('<I',changed,0x200,0xe12fff1e)
            with self.assertRaises(model._Unclosed):
                model._copy(bytes(changed),ram,0x10000,[])

    def test_unproved_helper_return_chain_rejected(self):
        # No ordinary call-chain fallback: an architectural BX alone, a
        # clobbered LR, and a saved-link overwrite cannot establish a leaf.
        for ops in ((0x4770,), (0x4686,0x4770),
                    (0xb500,0x9000,0xbc08,0x4718),
                    (0xb500,0x6001,0xbc08,0x4718)):
            image=bytes(32)+struct.pack('<'+'H'*len(ops),*ops)+bytes(128)
            with self.assertRaises(model._Unclosed):
                model._bounded_zero_helper(image,model.facts_for(image),32,[])

    def test_descriptor_data_alone_cannot_admit(self):
        image,_,_=descriptor_fixture()
        self.assertIsNone(model.find_copied_word_amd_profile(bytes(image),0,len(image),0x20000000,0x10000))

    def test_disconnected_method_bytes_do_not_establish_command_grammar(self):
        # Synthetic method with an early architectural return and an otherwise
        # plausible command behind it. Changing the return to a branch also
        # must not establish a skipped command as reachable.
        image=bytearray(0x80);entry=0x20
        def put(at,*words): struct.pack_into('<'+'H'*len(words),image,at,*words)
        put(entry,0x2000,0x4770,0x21aa,0x4770)  # mov r0,0; return; mov r1,AA; return
        for redirect in (False,True):
            if redirect:put(entry+2,0xe000)  # skip the command and return
            data=bytes(image);reachable=model._closed_function(data,entry,[])
            instructions=model._decode(data,entry,8)
            self.assertFalse(model._semantic_contains(instructions,['movs r1, #0xaa'],reachable))
            self.assertTrue(model._semantic_contains(instructions,['movs r0, #0'],reachable))
            with self.assertRaises(model._Unclosed):model._reachable_all(reachable,instructions[2])

    def test_projection_guard_mismatch_and_ownership(self):
        image,_,base=descriptor_fixture()
        config=SimpleNamespace(image_kind='firmware',load_address=0,entry=0,flash_size=len(image),ram_base=0x20000000,ram_size=0x10000)
        profile=dict(signature='copied-word-amd-x16-bank-v1',admission='temporary-evidence-gated',base=base,size=0x3000,
                     sector_size=0x1000,backing_size=0x4000,id0=0xab,id1=0x1234,guard_intervals=[[0x100,0x104]])
        with patch.object(model,'find_copied_word_amd_profile',return_value=profile):
            self.assertEqual(qemu_amd_bank_profile(bytes(image),bytes(image),config)[0],profile)
            changed=bytearray(image);changed[base]^=1
            self.assertEqual(qemu_amd_bank_profile(bytes(image),bytes(changed),config)[1],'amd-bank-loaded-backing-mismatch')
            changed=bytearray(image);changed[0x101]^=1
            self.assertEqual(qemu_amd_bank_profile(bytes(image),bytes(changed),config)[1],'amd-bank-loaded-source-mismatch')
            self.assertIsNone(qemu_amd_bank_profile(bytes(image),bytes(image),config,nor_claimed=True)[0])
            self.assertIsNone(qemu_amd_bank_profile(bytes(image[:-1]),bytes(image),config)[0])


    def test_program_service_predicates_not_only_targets(self):
        # Independent Thumb CMP/conditional encodings. Same displacement,
        # inverted predicate must not be accepted merely by its destination.
        for variant,reg,index in ((True,4,12),(False,1,15)):
            words=[0x46c0]*index
            words[index-1]=0x2800|(reg<<8)
            words += [0xd002,0x2802|(reg<<8),0xd105]
            image=struct.pack('<'+'H'*len(words),*words)
            ops=model._decode(image,0,len(image)); reachable={op.address for op in ops}
            model._program_predicates(ops,reachable,variant)
            broken=bytearray(image); struct.pack_into('<H',broken,index*2,0xd102)
            with self.assertRaises(model._Unclosed):
                model._program_predicates(model._decode(bytes(broken),0,len(broken)),reachable,variant)

    def test_selector_irq_save_must_reach_real_return(self):
        # Thumb-to-ARM interworking followed by conventional CPSR mask/save.
        image=bytearray(0x100); at=0x20
        struct.pack_into('<HH5I',image,at,0x4778,0x46c0,0xe10f0000,0xe38010c0,
                         0xe121f001,0xe20000c0,0xe12fff1e)
        guards=[];model._selector_irq_save(bytes(image),at,guards)
        self.assertIn((at+20,at+24),guards)
        struct.pack_into('<H',image,at,0xe7fe)  # no returning path
        with self.assertRaises(model._Unclosed): model._selector_irq_save(bytes(image),at,[])

    def test_erase_sequence_needs_ordered_sector_command_sink(self):
        # Construct command arithmetic from architectural field encoders.
        mov=lambda r,n:0x2000|(r<<8)|n
        add=lambda d,a,b:0x1800|(b<<6)|(a<<3)|d
        addi=lambda r,n:0x3000|(r<<8)|n
        ldr=lambda r,b,n=0:0x6800|((n//4)<<6)|(b<<3)|r
        strw=lambda r,b:0x6000|(b<<3)|r
        strh=lambda r,b,n:0x8000|((n//2)<<6)|(b<<3)|r
        shift=lambda d,r,n,right=False:(0x0800 if right else 0)|(n<<6)|(r<<3)|d
        image=bytearray(0x180); at=0x20; state=0x20000100
        # Fill irrelevant early slots with NOPs; test the isolated geometry
        # and command contract, not a fabricated full initializer.
        words=[0x46c0]*19
        words[2]=0x1c05  # adds r5,r0,#0
        words += [0,shift(1,5,1,True),ldr(0,0),mov(5,0xaa),addi(0,0x80),
                  ldr(0,0,0x30),add(0,0,1),0,strw(0,1),0,shift(0,0,1),ldr(1,1),add(0,0,1),
                  shift(1,5,4),add(1,0,1),strh(5,1,0xa),mov(2,0x15),shift(2,2,6),
                  mov(3,0x55),add(2,0,2),strh(3,2,0x14),mov(6,0x80),strh(6,1,0xa),
                  strh(5,1,0xa),strh(3,2,0x14),mov(2,0x30),strh(2,1,0xa)]
        struct.pack_into('<'+'H'*len(words),image,at,*words)
        for k,(slot,reg,val) in enumerate(((1,4,state),(19,0,state+4),(26,1,state+12),(28,1,state+8))):
            site=at+2*slot;pool=0x100+4*k
            struct.pack_into('<H',image,site,0x4800|(reg<<8)|((pool-((site+4)&~3))//4))
            struct.pack_into('<I',image,pool,val)
        def verify(data):
            ops=model._decode(data,at,len(words)*2)
            model._erase_command_proof(data,ops,{op.address for op in ops},state,True,[])
        verify(bytes(image))
        for bad in (0x46c0,strh(2,1,8)):  # NOP or wrong sink offset
            changed=bytearray(image);struct.pack_into('<H',changed,at+2*(len(words)-1),bad)
            with self.assertRaises(model._Unclosed): verify(bytes(changed))

    def test_sparse_interior_holes_rejected_even_if_materialized(self):
        image,_,base=descriptor_fixture(); data=bytes(image)
        guards=[(0x100,0x104),(0x4100,0x4200)]
        for missing in (base+16,0x4108):
            view=ImageView.sparse(((0,data[:missing]),(missing+16,data[missing+16:])))
            with fact_scope():
                bind_facts(data,view)
                self.assertFalse(model.supplied_intervals(data,[(base,base+0x3000),*guards]))
        # Run the complete finder plumbing with independently mocked
        # recognition; coverage must inspect the scoped backing view.
        view=ImageView.sparse(((0,data[:base+16]),(base+32,data[base+32:])))
        with fact_scope():
            bind_facts(data,view)
            with patch.object(model,'_copy',return_value=(0x4000,0x20000000,0x800)), \
                 patch.object(model,'_descriptor',return_value=(0x4100,base,0x3000,0x1000,0x123400ab,())), \
                 patch.object(model,'_callback_proof',return_value=0x20000100), \
                 patch.object(model,'_selection'):
                self.assertIsNone(model.find_copied_word_amd_profile(data,0,len(data),0x20000000,0x10000))

    def test_projection_preserves_scoped_coverage_and_ambiguity(self):
        image,_,base=descriptor_fixture();data=bytes(image); extended=data+b'\xff'*0x100
        config=SimpleNamespace(image_kind='firmware',load_address=0,entry=0,flash_size=len(data),ram_base=0x20000000,ram_size=0x10000)
        profile=dict(signature='copied-word-amd-x16-bank-v1',admission='temporary-evidence-gated',
            base=base,size=0x3000,sector_size=0x1000,backing_size=0x4000,id0=0xab,id1=0x1234,guard_intervals=[[0x100,0x104]])
        view=ImageView.sparse(((0,extended[:base+16]),(base+32,extended[base+32:])))
        with fact_scope(), patch.object(model,'find_copied_word_amd_profile',return_value=profile) as finder:
            bind_facts(extended,view)
            self.assertEqual(qemu_amd_bank_profile(extended,data,config)[1],'amd-bank-source-hole')
            prefix=finder.call_args_list[0].args[0]
            self.assertFalse(facts_for(prefix).view.covers(base,0x3000,phase='reset',bank='primary'))
        from msm5xxx_emulator.detection.devices.storage import amd_bank,efs_nor
        for old_reason,inline_reason in (('amd-bank-profile-ambiguous',None),('amd-bank-copy-layout','inline-efs-initializers-ambiguous')):
            with patch.object(amd_bank,'find_amd_bank_profile',return_value=(None,old_reason)), \
                 patch.object(efs_nor,'find_inline_efs_nor_profile',return_value=(None,inline_reason)), \
                 patch.object(model,'find_copied_word_amd_profile',return_value=profile) as find:
                self.assertEqual(qemu_amd_bank_profile(data,data,config),(None,inline_reason or old_reason))
                find.assert_not_called()
