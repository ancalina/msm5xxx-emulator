"""Table-driven active-high row enables, independent of key labels."""
from __future__ import annotations

import re
import struct
from capstone import arm as a
from msm5xxx_emulator.detection.arm import _thumb_function_start
from msm5xxx_emulator.detection.facts import facts_for,CodeAddress
from msm5xxx_emulator.detection.contracts import require_source as _need
from .row_execution import _row_outputs,_Bits,_irq
from .table_rows import _literal,_word,_branch
from .startup_copy import reset_linked_input_copy
from .source_flow import closed_input_region
from .transport_projection.contacts import qemu_halfword_wire_property

GRAMMAR='descriptor-drive-select-low5-v1'



def _copied_signal_clear(image, config, target):
    """Close the copied ARM signal clear: its sole data store is TCB+12."""
    from msm5xxx_emulator.detection.startup_reset_counter_copy import reset_counter_copy_rows
    _need(image[target:target+8] == bytes.fromhex('7847c04604f01fe5'), 'signal-veneer')
    runtime = struct.unpack_from('<I', image, target+8)[0]
    copies = reset_counter_copy_rows(image, ram_base=config.ram_base,
        ram_size=config.ram_size, flash_size=config.flash_size)
    matches = [(source+runtime-dest, evidence) for source,dest,size,evidence in copies
               if dest <= runtime <= dest+size-52 and not runtime&3]
    _need(len(matches)==1, 'signal-copy')
    source, evidence = matches[0]
    code = bytearray(image[source:source+52])
    expected = bytearray.fromhex('30402de90150a0e10040a0e1d91d00eb0510e0e10c5094e5011005e00c1084e5000050e3d61d000b0500a0e13040bde81eff2fe1')
    dependencies = set(evidence)|{(target,12),(source,52)}
    for offset in (12,36):
        word = struct.unpack_from('<I',code,offset)[0]
        delta = (word&0xffffff)<<2
        branch = source+offset+8+(delta-(1<<26) if delta&(1<<25) else delta)
        _need(0<=branch<=min(len(image),config.flash_size)-12, 'signal-irq-bound')
        _need(image[branch:branch+8]==bytes.fromhex('00c09fe51cff2fe1'), 'signal-irq-veneer')
        irq = struct.unpack_from('<I',image,branch+8)[0]
        spans = _irq(image,irq&~1) if irq&1 else None
        _need(spans is not None, 'signal-irq')
        dependencies.update(spans); dependencies.add((branch,12))
        code[offset:offset+3]=expected[offset:offset+3]=b'\0'*3
    _need(code==expected, 'signal-body')
    return dependencies


def _prefix_clear(image, config, prefix, site, target, protected):
    facts = facts_for(image)
    if _word(image,target)==0xb590:
        patterns=('90b5071c0c1c83f1a9fbe143fc682140f960002801d183f1adfb201c90bc08bc1847',)
        matches=[]
        for pattern in patterns:
            expected=bytearray.fromhex(pattern);code=bytearray(image[target:target+len(expected)])
            for offset in (6,22):code[offset:offset+4]=expected[offset:offset+4]=b'\0'*4
            if code==expected:matches.append(len(expected))
        _need(len(matches)==1,'signal-body')
        dependencies={(target,matches[0])}
        for offset in (6,22):
            spans=_irq(image,facts.thumb_call_target(target+offset))
            _need(spans is not None,'signal-irq')
            dependencies.update(spans)
    else:
        dependencies=_copied_signal_clear(image,config,target)
    tcb = facts.register_value(prefix,site,a.ARM_REG_R0)
    _need(tcb is not None and tcb.kind=='const' and not tcb.value&3
          and config.ram_base<=tcb.value<=config.ram_base+config.ram_size-16, 'signal-tcb')
    _need(all(not(address<tcb.value+16 and tcb.value+12<address+size)
              for address,size in protected), 'signal-object-alias')
    return dependencies



def _settle(image,config,entry):
    from .row734 import _shape,_SPECS
    facts=facts_for(image)
    if _shape(image,entry,'delay'):
        dependencies={(entry,len(bytes.fromhex(_SPECS['delay'][0])))}
        for offset,(register,_value) in _SPECS['delay'][1].items():
            literal=facts.literal(CodeAddress(entry+offset))
            _need(literal is not None and (literal.value==0x04800020 if register==7 else
                config.ram_base<=literal.value<=config.ram_base+config.ram_size-4),'delay-domain')
            dependencies.add((literal.pool,4))
        return dependencies
    raw=bytearray(image[entry:entry+40])
    expected=bytearray.fromhex('80b5071c00f023f80749002804d11320784304d53f3002e04c207843fad48011088080bc08bc1847')
    raw[4:8]=expected[4:8]=b'\0'*4
    if len(raw)==40:raw[8]=expected[8]=0
    _need(raw==expected,'delay-body')
    timer=facts.literal(CodeAddress(entry+8))
    _need(timer is not None and timer.value==0x04800020,'delay-domain')
    clock=facts.thumb_call_target(entry+4)
    _need(clock is not None and 0<=clock<=min(len(image),config.flash_size)-6,'delay-clock-bound')
    _need(_word(image,clock)&0xff00==0x4800 and image[clock+2:clock+6]==bytes.fromhex('c0787047'),'delay-clock-body')
    state=facts.literal(CodeAddress(clock))
    _need(state is not None and config.ram_base<=state.value<=config.ram_base+config.ram_size-4,'delay-clock-state')
    return {(entry,40),(timer.pool,4),(clock,6),(state.pool,4)}


def _status(image,config,profile,prefix):
 descriptor=profile['descriptor'];expected=profile['sense_address']-12
 if struct.unpack_from('<I',image,profile['descriptor_source']+4)[0]!=expected:return None
 x=profile['row_loop']+4;found=[]
 for site in prefix.instructions:
  pc=site.address
  if any(_word(image,pc+off)!=value for off,value in {0:0x6871,2:0x201f,4:0x8809,6:0x08c9,14:0x2975,18:0x2775,22:0x2751}.items()):continue
  state_load=_word(image,pc+12)
  if state_load not in(0x7861,0x7921):continue
  if (_word(image,pc+10)&0xff00!=0x4c00 or _branch(image,pc+8,2)!=pc+26 or _branch(image,pc+16,1)!=pc+22):continue
  targets=[]
  for off in(20,24):
   op=_word(image,pc+off)
   if op&0xf800!=0xe000:break
   delta=(op&2047)*2;targets.append(pc+off+4+(delta-4096 if delta&2048 else delta))
  if targets!=[x-14,x-14]:continue
  state=_literal(image,pc+10,4)
  if state is None or not config.ram_base<=state<=config.ram_base+config.ram_size-1-(state_load>>6&31):continue
  pool=facts_for(image).literal(CodeAddress(pc+10))
  if pool is None:continue
  found.append(dict(address=expected,mask=4,level=4,width=1,sample_width=2,active_level=0,
   physical_identity='unverified',candidate_codes=[0x51,0x75],source='drive-select-bit2-status-v1',
   read_sites=[pc+4],dependencies=[(pc,26),(pool.pool,4)]))
 return found[0]if len(found)==1 else None


def drive_select_property(image,config):
 if (getattr(config,'load_address',None)!=0 or not isinstance(image,bytes)
   or any(type(getattr(config,key,None))is not int for key in('ram_base','ram_size','flash_size'))):return None,None
 bound=min(len(image),config.flash_size);found=[]
 for match in re.finditer(b'\xf1\x8d',image[:bound]):
  x=match.start()
  if x&1 or not 14<=x<=bound-102:continue
  try:
   profile=_at(image,config,x)
   if any(not 0<=at<=bound-size for at,size in profile['dependencies']):continue
   found.append(profile)
  except(ValueError,struct.error,IndexError,TypeError):continue
 if len(found)!=1:return None,None
 profile=found[0]
 value=qemu_halfword_wire_property(profile['row_ports'],profile['row_masks'],
  five_columns=True,row_wire_order=profile['row_wire_order'],
  senses=profile['single_key_column_sense'])
 from .released_contact import append_row_contact_properties
 return append_row_contact_properties(value,profile,config),profile
def _event_table(image,site,size,subtract,limit):
    """Keep event-table metadata optional; electrical geometry does not use it."""
    literal=facts_for(image).literal(CodeAddress(site))
    value=_literal(image,site,1)
    if literal is None or value is None or not 0<=literal.pool<=limit-4:
        return None,set()
    address=value-subtract
    if not 0<=address<=limit-size:
        return None,set()
    return address,{(literal.pool,4),(address,size)}


def _at(image,config,x):
 words={0:0x8df1,4:0x4019,8:0x0062,12:0x5a9a,16:0x439a,18:0x4311,20:0x85f1,22:0x8df1,24:0x6ab2,26:0x8011,28:0x2800,30:0xd101,36:0x2014,42:0x6b70,44:0x8800,46:0x06c0,48:0x0ec0,50:0x281f,54:0x2100,56:0x466a,58:0x5c52,60:0x4282,64:0x3101,66:0x0609,68:0x0e09,70:0x2905,76:0x4348,82:0x1840,84:0x5d07,86:0x3501,88:0x062d,90:0x0e2d,92:0x3401,94:0x0624,96:0x0e24}
 shifted = _word(image,x+4)==0x0949
 short = shifted and _word(image,x+80)==0x1840
 tail = -2 if short else 0
 if shifted:
  words.update({4:0x0949,6:0x0149,14:0x06d2,16:0x0ed2,74:0x0088,76:0x1840})
 if short:
  words={off+tail if off>=82 else off:value for off,value in words.items()}
 _need(all(_word(image,x+off)==v for off,v in words.items()),'writer-shape')
 literals=(2,) if shifted else (2,6,14)
 _need(all(_word(image,x+off)&0xff00==0x4b00 for off in literals),'writer-literals')
 _need(_word(image,x+78)&0xff00==0x4900 and (short or _word(image,x+80)&0xff00==0x3900),'event-load-shape')
 count=_word(image,x+98+tail)&255
 _need(_word(image,x+98+tail)&0xff00==0x2c00 and count in(5,6),'row-count')
 _need(count==5 if shifted else _word(image,x+74)==0x2000|count,'row-multiply')
 _need(_branch(image,x+52,0)==x+92+tail and _branch(image,x+62,0)==x+74 and _branch(image,x+72,11)==x+56 and _branch(image,x+100+tail,11)==x-4,'loop-branches')
 _need(_word(image,x-14)==0x2500 and _word(image,x-6)==0x2400 and _word(image,x-12)==0x281f and _branch(image,x-10,1)==x-6,'row-initializer')
 op=_word(image,x-8);_need(op&0xf800==0xe000,'postscan-branch');d=(op&2047)*2;post=x-4+(d-4096 if d&2048 else d)
 _need(x+102+tail<=post<x+0x200,'postscan-bound')
 mask=31 if shifted else (~_literal(image,x+2,3))&0xffff
 _need(mask.bit_count()==count and (shifted or _literal(image,x+14,3)&0xffff==(~mask)&0xffff),'row-mask')
 _need(_word(image,x+10)&0xff00==0x3300,'row-table-add')
 table=_literal(image,x+(2 if shifted else 6),3)+(_word(image,x+10)&255)
 entry=_thumb_function_start(image,x);prefix=closed_input_region(image,entry,(x-4,post),budget=4096);_need(prefix is not None,'entry-prefix')
 facts=facts_for(image);v=facts.register_value(prefix,CodeAddress(x-4),a.ARM_REG_R6);_need(v is not None and v.kind=='const','descriptor-source');descriptor=v.value
 copy=reset_linked_input_copy(image,((descriptor,0x38),),ram_base=config.ram_base,ram_size=config.ram_size,flash_size=config.flash_size)
 _need(copy is not None,'reset-descriptor-copy')
 rowcopy=reset_linked_input_copy(image,((table,count*2),),ram_base=config.ram_base,ram_size=config.ram_size,flash_size=config.flash_size);_need(rowcopy is not None,'reset-row-copy')
 descrom=copy.source_address(descriptor,0x38);tabrom=rowcopy.source_address(table,count*2);_need(descrom is not None and tabrom is not None,'copied-objects')
 drive,select,sense=(struct.unpack_from('<I',image,descrom+off)[0]for off in(0x20,0x28,0x34));_need((drive,select,sense)in((0x3000728,0x3000734,0x300072c),(0x3000668,0x3000674,0x300066c)),'gpio-roles')
 values=struct.unpack_from('<'+'H'*count,image,tabrom);bits=[1<<i for i in range(16)if mask&1<<i];_need(sorted(value&mask for value in values)==bits,'row-table')
 column_call=None
 if _word(image,entry+2)==0x2205 and _word(image,entry+4)==0x4668:
  _need(_word(image,entry)==0xb5fc,'column-frame')
  column_call=entry+8;columns_at=_literal(image,entry+6,1)
  from .source_flow import _stack_memcpy
  regs={a.ARM_REG_SP:('sp',-28),a.ARM_REG_R0:('sp',-28),a.ARM_REG_R1:columns_at,a.ARM_REG_R2:5}
  _need(_stack_memcpy(facts,CodeAddress(column_call),regs)==(-28,5),'column-copy-body')
 else:
  _need(_word(image,entry)==0xb5fc and _word(image,entry+4)==0x4668 and _word(image,entry+6)==0xc90c and _word(image,entry+8)==0xc00c,'column-copy')
  columns_at=_literal(image,entry+2,1)
 events,event_dependencies=_event_table(image,x+78,count*5,0 if short else _word(image,x+80)&255,min(len(image),config.flash_size))
 _need(columns_at is not None and 0<=columns_at<=min(len(image),config.flash_size)-8,'column-table');columns=list(image[columns_at:columns_at+5]);_need(sorted(columns)==[15,23,27,29,30],'column-senses')
 _need(all(_irq(image,facts.thumb_call_target(pc))is not None for pc in(x-4,x+32)),'row-irqs')
 delay=facts.thumb_call_target(x+38);_need(delay is not None,'delay-call')
 delay_evidence=_settle(image,config,delay)
 outputs=[]
 for row in range(count):
  initial={a.ARM_REG_R6:_Bits.constant(descriptor),a.ARM_REG_R4:_Bits.constant(row)}
  result=_row_outputs(image,x-4,x+36,initial,descriptor,descrom,preserved_registers={a.ARM_REG_R4:row},copied_row=(None,rowcopy.source,rowcopy.target,rowcopy.size))
  _need(result is not None,'row-execution-'+str(row));out=result[0];_need(select in out and out[select].one&mask==values[row]and out[select].zero&mask==(mask^values[row]),'row-selection-'+str(row));outputs.append(out)
 pres=[]
 for pc in sorted(s.address for s in prefix.instructions):
  if pc>=x-4 or _word(image,pc-2)!=0x6b70 or _word(image,pc)!=0x8800:continue
  begin=pc-28
  if _irq(image,facts.thumb_call_target(begin))is None:continue
  result=_row_outputs(image,begin,pc,{a.ARM_REG_R6:_Bits.constant(descriptor)},descriptor,descrom)
  if result is not None and drive in result[0]and result[0][drive].zero&mask==mask:pres.append(pc)
 _need(len(pres)==1,'drive-clear-presence')
 profile = dict(entry=entry,rows=count,row_ports=[select,0],row_masks=[mask,0],row_wire_order=[bits.index(v&mask)for v in values],row_active_level=1,sense_address=sense,columns=5,no_key=31,senses=columns,descriptor=descriptor,descriptor_source=descrom,table=table,table_source=tabrom,presence_site=pres[0],sense_site=x+44,row_loop=x-4,postscan=post,copy_source=copy.source,copy_target=copy.target,copy_size=copy.size)
 dependencies=set(copy.evidence)|set(rowcopy.evidence)|delay_evidence|event_dependencies
 dependencies.update(((descrom,0x38),(tabrom,count*2),(columns_at,8),(x-14,116)))
 dependencies.update((site.address,facts.decode(site).size)for site in prefix.instructions)
 dependencies.update((literal.pool,4)for literal in prefix.literals)
 for pc in (entry+6 if column_call is not None else entry+2,*[x+off for off in literals]):
  literal=facts.literal(CodeAddress(pc));_need(literal is not None,'literal-pool');dependencies.add((literal.pool,4))
 for pc in(x-4,x+32,pres[0]-28):dependencies.update(_irq(image,facts.thumb_call_target(pc)))
 protected=((descriptor,0x38),(table,count*2))
 for site,target in prefix.calls:
  if site.address==column_call:
   dependencies.add((target.address,296));continue
  irq=_irq(image,target.address)
  if irq is not None:dependencies.update(irq)
  elif _word(image,target.address)==0x4770:dependencies.add((target.address,2))
  else:dependencies.update(_prefix_clear(image,config,prefix,site,target.address,protected))
 for access in prefix.accesses:
  if access.operation!='write':continue
  for address,size in protected:
   if address<access.address+access.width and access.address<address+size:
    _need(address==descriptor and access.width==2 and access.address-descriptor in(0xc,0x1c,0x2c,0x2e),'prefix-object-write')
 for access in prefix.symbolic_accesses:
  if access.operation=='write'and access.address.kind!='const':
   _need(access.instruction.address in(entry,entry+8,pres[0]-12),'prefix-write-alias')
 profile.update(grammar=GRAMMAR,admission='electrical-wiring-only',row_output=drive,row_select=select,row_mask=mask,row_output_level=0,
  single_key_column_sense=profile.pop('senses'),read_sites=[pres[0],x+44],event_load_site=x+84+tail,event_register=7,
  event_table=events,event_codes=[],token_cells=[],labels_verified=False,settle={'argument':20,'helper':delay,'io_address':0x04800020,'units':'driver-scaled; clock unverified'},
  dependencies=sorted(dependencies))
 auxiliary=_status(image,config,profile,prefix)
 if auxiliary is not None:
  profile['auxiliary_status']=auxiliary
  profile['status_input_contract']={'grammar':'drive-select-bit2-status-v1'}
  profile['dependencies']=sorted(set(profile['dependencies'])|set(auxiliary['dependencies']))
 return profile
