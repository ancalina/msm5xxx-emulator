/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "msm5xxx-ma3-hw-translate.h"
#include "msm5xxx-ma5-audio.h"

static struct {uint64_t ns; unsigned port,value;} bus[32768];
static unsigned count, index_reg;
static MSM5xxxMA5Readback receiver;
static MSM5xxxMAHwTranslate target;
static MSM5xxxMA3HwTranslate translator;
static MSM5xxxMA3Audio source;

static void emit(void *opaque, uint64_t ns, unsigned port, unsigned size,
                 unsigned value, bool write)
{
    (void)opaque;
    assert(write && size == 1 && value <= 255 && count < 32768);
    assert(port == 0 || port == 0x80);
    bus[count].ns=ns; bus[count].port=port; bus[count++].value=value;
    if (!port) {
        index_reg=value & 63;
        assert(msm5xxx_ma5_readback_index(&receiver, value));
    } else if (index_reg == 2) {
        assert(msm5xxx_ma5_readback_consume(&receiver, 2, value));
    }
}

static void operation(unsigned address, uint8_t value, uint64_t ns)
{
    MSM5xxxMA3Audio before;
    MSM5xxxMA3Operation op={.kind=MSM5XXX_MA3_OP_REGISTER_WRITE,
        .timestamp_ns=ns,.address=(uint16_t)address,.value=value};
    source.reg[address]=value;
    before=source;
    assert(msm5xxx_ma3_hw_translate_operation(&translator,&source,&op));
    assert(!memcmp(&before,&source,sizeof(source)));
}

static void tail(uint64_t ns,const uint8_t *bytes,const uint8_t *ports,unsigned n)
{
    assert(count>=n);
    for(unsigned i=0;i<n;i++) {
        assert(bus[count-n+i].ns==ns);
        assert(bus[count-n+i].value==bytes[i]);
        assert(bus[count-n+i].port==ports[i]);
    }
}

static void after(bool status,uint8_t value,uint64_t ns)
{
    MSM5xxxMA3Audio before;
    assert(status ? msm5xxx_ma3_status_write(&source,value,ns) :
                    msm5xxx_ma3_data_write(&source,value,ns));
    before=source;
    assert(msm5xxx_ma3_hw_translate_after_write(&translator,&source,ns,status,value));
    assert(!memcmp(&before,&source,sizeof(source)));
}

int main(void)
{
    static const uint8_t fm[16]={0x79,1,0,0xf0,0xf0,0,0,0x10,0,
                                           0,0xf0,0xf0,0,0,0x10,0};
    static const uint8_t wt[13]={0x78,0,8,0xf0,0xf0,0,0,0x42,0,0,0,0,8};
    static const uint8_t pcm[4]={0x11,0x28,0x79,0xfa};
    static const uint8_t pitch_golden[]={2,0x83,0xaa,2,0x84,0xca};
    static const uint8_t pitch_ports[]={0,0x80,0x80,0,0x80,0x80};
    static const uint8_t ext_golden[]={2,0x6f,0x82,0xb2};
    static const uint8_t ext_ports[]={0,0x80,0x80,0x80};
    static const uint8_t wt_key_golden[]={2,0xe5,0xc2};
    static const uint8_t wt_off_golden[]={2,0xe5,0xb2};
    static const uint8_t key_ports[]={0,0x80,0x80};
    msm5xxx_ma5_readback_init(&receiver);
    msm5xxx_ma_hw_translate_init(&target,emit,NULL);
    msm5xxx_ma3_hw_translate_init(&translator,&target);
    msm5xxx_ma3_reset(&source);
    assert(msm5xxx_ma_hw_translate_start(&target,100));
    count=0;
    memcpy(source.memory+0x4000,fm,sizeof(fm));
    source.reg[0]=0x40;source.reg[1]=0;source.reg[2]=0x7c;
    source.reg[3]=0x2a;source.reg[4]=0x4a;
    source.reg[0x90+9]=0x7c;source.reg[0xa0+9]=0x40;
    source.reg[0xc0+18]=8;source.reg[0xc1+18]=0;
    operation(5,0x49,100);
    /* Full eight-bit patch bytes, including bit7-clear pan header, survive. */
    assert(count>=21 && bus[0].port==0 && bus[0].value==2);
    assert(bus[1].value==0 && bus[2].value==0 && bus[3].value==0x81);
    assert(bus[4].value==0x90);
    for(unsigned i=0;i<16;i++)assert(bus[5+i].value==fm[i]);
    assert(!memcmp(receiver.sram,fm,sizeof(fm)));
    assert(receiver.control[5]==0x49 && target.note_on==1);
    assert(receiver.control[0xf0+18]==8 && receiver.control[0xf1+18]==0);
    operation(3,0x2a,200);operation(4,0x4a,200);
    tail(200,pitch_golden,pitch_ports,sizeof(pitch_golden));
    translator.fm_active[31]=true;translator.fm_channel[31]=2;
    operation(0x13f,0x32,201);
    tail(201,ext_golden,ext_ports,sizeof(ext_golden));
    /* Source sequencer 0x161 must never become target FM register 0x161. */
    unsigned before=count;
    operation(0x161,1,202);
    assert(count==before && translator.skipped_controls==1);
    memcpy(source.memory+0x4100,wt,sizeof(wt));
    memcpy(source.memory+0x4200,pcm,sizeof(pcm));
    source.reg[0x60]=0x41;source.reg[0x61]=0;source.reg[0x62]=0x7c;
    source.reg[0x63]=0x28;source.reg[0x64]=0;
    source.reg[0x92]=0x7c;source.reg[0xa2]=0x40;
    source.reg[0xc4]=8;
    operation(0x65,0x42,300);
    tail(300,wt_key_golden,key_ports,sizeof(wt_key_golden));
    assert(target.adpcm_starts==1 && translator.wt_active[0]);
    assert(!memcmp(receiver.sram+0x100,wt,sizeof(wt)));
    assert(!memcmp(receiver.sram+0x200,pcm,sizeof(pcm)));
    /* Live ADPCM payload refill reaches the target only after upload completes. */
    after(true,2,310);after(false,0,310);after(false,4,310);
    after(false,0x81,310);after(false,0x84,310);
    before=count;
    for(unsigned i=0;i<3;i++)after(false,0x40+i,310);
    assert(count==before);
    after(false,0x43,310);
    for(unsigned i=0;i<4;i++)assert(receiver.sram[0x200+i]==0x40+i);
    operation(0x65,0x32,400);
    tail(400,wt_off_golden,key_ports,sizeof(wt_off_golden));
    assert(target.adpcm_stops>=1 && !translator.wt_active[0]);
    after(true,4,500);after(false,0x80,500);
    assert(translator.resets==1 && !translator.fm_active[0]);
    assert(target.max_packet_bytes<=64 && target.timestamp_regressions==0);
    printf("MA3 golden checks passed: FM upload/key/pitch, secondary bank, source control exclusion, WT/ADPCM start/refill/stop, reset, source immutability.\n");
    return 0;
}
