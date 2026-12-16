"""Synthetic instruction/link tests for the copied formatter search."""
import struct
import unittest
from unittest import mock
from msm5xxx_emulator.detection.devices.storage import boot_format_nor as source
from msm5xxx_emulator.detection.facts import fact_scope

QUERY=struct.pack('<2H',0xb510,0xbd10)

def fixture(delta=0):
    image=bytearray(0x2800+delta)
    at=lambda value:value+delta
    ram=0x01200000+delta*16
    init_ram=0x01002000+delta*32
    copy,fields,wrapper=at(0x200),at(0x100),at(0x40)
    copied,formatter,erase,record=at(0x600),at(0x700),at(0x850),at(0xd00)
    ctor,part,header=at(0x1400),at(0x1800),at(0x1d00)
    service,consumer,thunk=at(0x2000),at(0x2200),at(0x2400)
    def h(address,word):struct.pack_into('<H',image,address,word)
    def w(address,value):struct.pack_into('<I',image,address,value)
    def literal(address,register,pool,value):
        offset=pool-((address+4)&~3)
        assert offset>=0 and offset%4==0 and offset<=1020
        h(address,0x4800|(register<<8)|(offset//4));w(pool,value)
    def call(address,target):
        offset=(target-address-4)//2
        struct.pack_into('<2H',image,address,0xf000|((offset>>11)&2047),0xf800|(offset&2047))
    def body(entry,spec,pools,values,targets):
        for off,word,mask in spec.words:
            assert mask==65535
            h(entry+off,word)
        for index,(off,register)in enumerate(spec.literals):literal(entry+off,register,pools+4*index,values[off])
        for off in spec.calls:call(entry+off,targets[off])
    # The complete source-linked pulsed copy and zero loops.
    words={2:0xb480,4:0x2001,6:0x7008,8:0x2200,0xa:0x700a,0x10:0x6803,
           0x12:0x683f,0x14:0x19de,0x18:0x681d,0x1a:0x6804,
           0x1c:source._branch(0x1c,0x22),0x1e:0xcd01,0x20:0xc401,
           0x22:0x42b4,0x24:source._conditional_branch(3,0x24,0x1e),0x26:0x2001,
           0x28:0x7008,0x2a:0x700a,0x30:0x6801,0x32:0x681b,0x34:0x18ce,
           0x36:0x1c0c,0x38:source._branch(0x38,0x3c),0x3a:0xc404,
           0x3c:0x42b4,0x3e:source._conditional_branch(3,0x3e,0x3a),0x40:0xbc80,0x42:0x4770}
    for off,word in words.items():h(copy+off,word)
    for off,register,pool,value in [(0,1,0x44,0x03001080),(0xc,0,0x48,fields+4),
            (0xe,7,0x4c,fields+8),(0x16,3,0x50,fields),(0x2c,0,0x54,fields+12),(0x2e,3,0x58,fields+16)]:
        literal(copy+off,register,copy+pool,value)
    struct.pack_into('<5I',image,fields,copied,ram,0x800,ram+0x800,0)
    # ARM conditional-return interworking wrapper and its two real returns.
    w(0,0xea000000|(((wrapper-8)//4)&0xffffff))
    for off,opcode,pool,value in [(0,0xe59f4000,0x80,copy|1),
            (8,0x159fe000,0x84,(wrapper+20)|1),(12,0x059fe000,0x88,wrapper+24)]:
        w(wrapper+off,opcode|(at(pool)-wrapper-off-8));w(at(pool),value)
    w(wrapper+4,0xe3140001);w(wrapper+16,0xe12fff14)
    h(wrapper+20,0x4778);w(wrapper+24,0xe12fff1e)
    body(formatter,source._FORMAT_SPEC,formatter+0x100,
         {0x14:0x01810000,0x2c:0x01ff0000},{off:erase for off in source._FORMAT_SPEC.calls})
    for off,word in {2:source.mov(7,3),4:source.lsl(7,7,23),6:source.mov(4,1),8:source.lsl(4,4,13),
            0x1e:source.mov(5,1),0x20:source.lsl(5,5,16),0x4a:source.mov(3,1),0x4c:source.lsl(3,3,25),
            0xd2:source.cmp_imm(0,0),0xd6:source.mov(0,1),0xe6:source._branch(0xe6,0xe6)}.items():h(formatter+off,word)
    state=0x01010000
    body(erase,source._ERASE_SPEC,erase+0x90,
         {0xa:state,0x14:state,0x16:0xaaa,0x20:state,0x22:0x554,0x34:state,0x3e:state},{0x10:at(0xc00)})
    h(at(0x1700),0x4770);h(at(0xc00),0x4770);h(at(0xc10),0x4770)
    body(at(0xa00),source._READ_SPEC,at(0xa80),{},{4:at(0xc00),0x10:at(0xc10)})
    body(ctor,source._CTOR_SPEC,ctor+0x60,
         {4:part,0xa:0x01005000,0x1e:(init_ram+0x88)|1,0x2e:init_ram+0x80},
         {off:at(0x1700)for off in source._CTOR_SPEC.calls})
    h(ctor+2,source.mov(5,9));h(ctor+6,source.lsl(5,5,6))
    sectors=(0x2000,)*8+(0x10000,)*126+(0x2000,)*8
    struct.pack_into('<2I',image,part,at(0x1b00),len(sectors))
    struct.pack_into('<142I',image,part+8,*sectors)
    struct.pack_into('<5I',image,part+8+4*len(sectors),0x00420023,0,1,0,0x800000)
    struct.pack_into('<2I',image,header,part,0);image[header+8:header+8+len(QUERY)]=QUERY
    struct.pack_into('<5I',image,at(0x120),at(0x1c80),init_ram,0x100,init_ram+0x100,0x100)
    marker_values=tuple(0x00800000+i*0x1000 for i in range(9))
    struct.pack_into('<9I',image,record,*marker_values)
    owner=ram+record-copied
    h(consumer,0xb5f8);h(consumer+4,0x6a00);h(consumer+6,0x0840)
    literal(consumer+2,0,consumer+0x100,owner)
    literal(consumer+0xc,3,consumer+0x104,0xfff0)
    literal(consumer+0x14,0,consumer+0x108,owner)
    h(consumer+0x1e,source.mov(3,15));h(consumer+0x20,source.lsl(3,3,12))
    call(consumer+8,at(0x2480));call(consumer+0x1a,at(0x2480));call(consumer+0x86,thunk)
    for off,word in {0xe:0x4298,0x10:source._conditional_branch(1,0x10,0x14),0x16:0x6a00,0x18:0x0840,0x22:0x4298,0x24:source._conditional_branch(1,0x24,0x28)}.items():h(consumer+off,word)
    struct.pack_into('<2H3I',image,at(0x2480),0x4778,0x46c0,0xe59fc000,0xe12fff1c,(ram+at(0xa00)-copied)|1)
    struct.pack_into('<2H3I',image,thunk,0x4778,0x46c0,0xe59fc000,0xe12fff1c,(ram+formatter-copied)|1)
    body(service,source._SERVICE_SPEC,service+0x60,{0:0x01006000,8:0x03001080},{})
    h(service+0x40,source.mov(2,1));h(service+0x42,source.lsl(2,2,11))
    expected={'signature':'copied-boot-format-amd-x16-v1','base':0x01800000,'size':0x800000,'id0':0x23,'id1':0x42,
              'part_descriptor':part,'erase_regions':((8,0x2000),(126,0x10000),(8,0x2000)),
              'overlay_source':copied,'overlay_target':ram,'overlay_size':0x800,
              'formatter':ram+formatter-copied,'erase':ram+erase-copied,'marker_address':marker_values[8],
              'marker_values':(0xfff0,0xf000),'watchdog_register':0x03001080,'watchdog_mask':1,
              'watchdog_service':service,'watchdog_reset_wait':ram+formatter+0xe6-copied}
    return image,expected,{'fields':fields,'wrapper':wrapper,'formatter':formatter,'part':part,'record':record,'consumer':consumer,'thunk':thunk,'service':service}


class FormatterSearchTests(unittest.TestCase):
    def find(self,image):
        with mock.patch.object(source,'PRIMARY_FSD_AMD_X16_ID_ROUTINE',QUERY),fact_scope():
            return source.find_boot_format_nor(bytes(image),0x01000000,0x800000)

    def test_relocated_instructions_and_copied_objects(self):
        for delta in (0,0x200):
            image,expected,_=fixture(delta)
            self.assertEqual(self.find(image),expected,hex(delta))

    def test_missing_or_crossed_source_links_reject(self):
        image,_,sites=fixture()
        for at,value,fmt in [(sites['fields']+16,4,'<I'),(sites['wrapper']+0x48,0,'<I'),
                (sites['formatter']+0xc,0,'<H'),(sites['part']+8,0x4000,'<I'),
                (sites['thunk']+12,0x01200301,'<I'),(sites['record']+32,0x01001000,'<I'),
                (sites['service']+0x64,0x03001084,'<I')]:
            changed=bytearray(image);struct.pack_into(fmt,changed,at,value)
            self.assertIsNone(self.find(changed),hex(at))
        self.assertIsNone(self.find(image[:0x2300]))
        self.assertIsNone(self.find(bytes(len(image))))

if __name__=='__main__':unittest.main()
