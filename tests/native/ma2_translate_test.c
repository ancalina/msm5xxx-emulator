#include "msm5xxx-ma2-hw-translate.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

typedef struct Bus {
    unsigned port[16384], value[16384], count;
    uint64_t ns[16384];
} Bus;

static void emit(void *opaque, uint64_t ns, unsigned port,
                 unsigned size, unsigned value, bool write)
{
    Bus *b = opaque;
    assert(size == 1 && write && value < 256 && b->count < 16384);
    assert(port == 0 || port == 0x80);
    b->port[b->count] = port;
    b->value[b->count] = value;
    b->ns[b->count++] = ns;
}

static void golden(Bus *b, const unsigned char pairs[][2], size_t count, uint64_t ns)
{
    assert(b->count == count);
    for (size_t i = 0; i < count; ++i) {
        if (b->port[i] != pairs[i][0] || b->value[i] != pairs[i][1])
            fprintf(stderr, "golden byte %zu: got %x:%x expected %x:%x\n",
                i, b->port[i], b->value[i], pairs[i][0], pairs[i][1]);
        assert(b->port[i] == pairs[i][0] && b->value[i] == pairs[i][1]);
        assert(b->ns[i] == ns);
    }
    b->count = 0;
}

int main(void)
{
    static const unsigned char packed[] =
        {1,0,0x81,0x42,0xf3,0x25,0x54,0x10,0x1e,0,0x71,0xe1,4,0,0x20,0x28};
    static const unsigned char note_on[][2] = {
        {0,2},{128,0},{128,0},{128,0x81},{128,0x90},
        {128,1},{128,0},{128,0x81},{128,0x42},{128,0xf3},{128,0x25},
        {128,0x54},{128,0x10},{128,0x1e},{128,0},{128,0x71},{128,0xe1},
        {128,4},{128,0},{128,0x20},{128,0x28},
        {0,2},{128,0x80},{128,0xc0}, {0,2},{128,0x81},{128,0x80},
        {0,2},{128,0x40},{128,0x81},{128,0xfc},
        {0,2},{128,0x50},{128,0x81},{128,0xc0},
        {0,2},{128,0x82},{128,0xfc},
        {0,2},{128,0x83},{128,0xa4}, {0,2},{128,0x84},{128,0xd9},
        {0,2},{128,0x85},{128,0xc0}
    };
    static const unsigned char bend[][2] = {
        {0,2},{128,0x40},{128,0x81},{128,0xfc},
        {0,2},{128,0x50},{128,0x81},{128,0xc0},
        {0,2},{128,0x83},{128,0xa4}, {0,2},{128,0x84},{128,0xfc}
    };
    static const unsigned char off[][2] = {{0,2},{128,0x85},{128,0x80}};
    MSM5xxxMAHwTranslate target;
    MSM5xxxMA2HwTranslate h;
    MSM5xxxMA2Audio a, before;
    MSM5xxxMA2Output out = {.kind=MSM5XXX_MA2_OUTPUT_EVENT,
        .timestamp_ns=1000000, .voice_id=1, .channel=0, .note=69,
        .event={.kind=MSM5XXX_MA2_COMPACT_NOTE}};
    Bus bus = {0};
    uint8_t data[30];
    msm5xxx_ma2_reset(&a);
    a.fm_voice[0] = (MSM5xxxMA2FMVoice){.valid=true,.info=0x30,.operator_count=2,
        .operation={{{0x13,0x82,0xf3,0x25,0xab}},{{0x24,0x71,0xe1,4,5}}}};
    a.fm_channel[0].active_voice_slot=0;
    a.fm_channel[0].volume=127;
    assert(msm5xxx_ma2_hw_voice(&a.fm_voice[0],data)==sizeof(packed));
    assert(!memcmp(data,packed,sizeof(packed)));
    msm5xxx_ma_hw_translate_init(&target,emit,&bus);
    target.initialized=true; /* Initialization has its own golden test. */
    msm5xxx_ma2_hw_init(&h,&target);
    memcpy(&before,&a,sizeof(a));
    assert(msm5xxx_ma2_hw_output(&h,&a,&out));
    assert(!memcmp(&before,&a,sizeof(a)));
    golden(&bus,note_on,sizeof(note_on)/sizeof(note_on[0]),1000000);
    a.fm_channel[0].pitch_bend=96;
    out.event.kind=MSM5XXX_MA2_COMPACT_CONTROL;
    out.event.control_family=3;
    out.event.control_code=4;
    out.timestamp_ns=2000000;
    assert(msm5xxx_ma2_hw_output(&h,&a,&out));
    golden(&bus,bend,sizeof(bend)/sizeof(bend[0]),2000000);
    out.kind=MSM5XXX_MA2_OUTPUT_GATE_OFF;
    out.timestamp_ns=3000000;
    assert(msm5xxx_ma2_hw_output(&h,&a,&out));
    golden(&bus,off,sizeof(off)/sizeof(off[0]),3000000);
    assert(target.note_on==1 && target.note_off==1 && target.voice_uploads==1);
    a.fm_channel[0].direct_fnum=0x234;
    a.fm_channel[0].direct_block=2;
    a.fm_channel[0].key_on=true;
    assert(msm5xxx_ma2_hw_direct(&h,&a,4000000,0xc0,false));
    assert(h.active[0] && h.direct[0] && target.note_on==2);
    assert(bus.value[bus.count-5]==0x84 && bus.value[bus.count-4]==0xb4);
    assert(msm5xxx_ma2_hw_after_write(&h,&a,5000000,1,4,0x20,0));
    assert(!h.active[0] && target.note_off==2);
    bus.count=0;
    a.adpcm_gate.deadline_ns=26000000;
    a.fifo_count[5]=2;
    a.adpcm_wave_fifo[0]=0x78;
    a.adpcm_wave_fifo[1]=0x12;
    a.register_shadow[1][0x20]=a.register_shadow[1][0x21]=31;
    out=(MSM5xxxMA2Output){.kind=MSM5XXX_MA2_OUTPUT_EVENT,
        .stream=MSM5XXX_MA2_FIFO_ADPCM_SEQUENCE,.timestamp_ns=6000000,
        .event={.kind=MSM5XXX_MA2_COMPACT_WAVE}};
    memcpy(&before,&a,sizeof(a));
    assert(msm5xxx_ma2_hw_output(&h,&a,&out));
    assert(!memcmp(&before,&a,sizeof(a)));
    assert(h.adpcm_active && h.wave_capacity==40 && h.wave_written==2);
    assert(target.adpcm_starts==1);
    static const unsigned char wave_header[][2] =
        {{0,2},{128,0},{128,0x20},{128,0x81},{128,0xa8},{128,0x78},{128,0x12}};
    for(unsigned i=0;i<sizeof(wave_header)/sizeof(wave_header[0]);++i)
        assert(bus.port[i]==wave_header[i][0] && bus.value[i]==wave_header[i][1]);
    for(unsigned i=7;i<45;++i) assert(bus.port[i]==128 && bus.value[i]==8);
    assert(bus.value[bus.count-3]==0x4f && bus.value[bus.count-2]==0x83 &&
           bus.value[bus.count-1]==0xcf);
    bus.count=0;
    assert(msm5xxx_ma2_hw_after_write(&h,&a,6100000,0,5,0x34,0));
    static const unsigned char append[][2] =
        {{0,2},{128,2},{128,0x20},{128,0x81},{128,0x81},{128,0x34}};
    golden(&bus,append,sizeof(append)/sizeof(append[0]),6100000);
    out.kind=MSM5XXX_MA2_OUTPUT_GATE_OFF;
    out.timestamp_ns=26000000;
    assert(msm5xxx_ma2_hw_output(&h,&a,&out));
    static const unsigned char wave_off[][2] =
        {{0,2},{128,0x4f},{128,0x83},{128,0x8f}};
    golden(&bus,wave_off,sizeof(wave_off)/sizeof(wave_off[0]),26000000);
    assert(!h.adpcm_active && target.adpcm_stops==1);
    a.control=MSM5XXX_MA2_DIRECT_START | MSM5XXX_MA2_SAMPLE_RATE_8KHZ;
    memcpy(&before,&a,sizeof(a));
    assert(msm5xxx_ma2_hw_after_write(&h,&a,30000000,1,1,a.control,0));
    assert(!memcmp(&before,&a,sizeof(a)));
    assert(h.adpcm_active && h.wave_capacity==4096 && h.adpcm_rate==8000);
    assert(bus.count<5000 && target.max_packet_bytes<=64);
    assert(msm5xxx_ma2_hw_after_write(&h,&a,30010000,1,4,0x20,a.control));
    assert(h.adpcm_active); /* FM reset must not turn off unrelated PCM. */
    bus.count=0;
    assert(msm5xxx_ma2_hw_after_write(&h,&a,30020000,1,4,4,a.control));
    static const unsigned char clear[][2] =
        {{0,2},{128,0},{128,0x20},{128,0x81},{128,0x82},{128,8},{128,8}};
    golden(&bus,clear,sizeof(clear)/sizeof(clear[0]),30020000);
    assert(h.adpcm_active && h.wave_written==0);
    assert(msm5xxx_ma2_hw_after_write(&h,&a,32000000,1,1,4,a.control));
    a.control=4;
    assert(h.adpcm_rate==4000 && h.adpcm_elapsed_samples==16);
    assert(msm5xxx_ma2_hw_after_write(&h,&a,40000000,1,1,0,a.control));
    assert(!h.adpcm_active && target.adpcm_starts==2 && target.adpcm_stops==2);
    bus.count=0;
    a.fm_channel[0].volume=63;
    out=(MSM5xxxMA2Output){.kind=MSM5XXX_MA2_OUTPUT_EVENT,
        .timestamp_ns=50000000,.channel=0,
        .event={.kind=MSM5XXX_MA2_COMPACT_CONTROL,.control_family=3,.control_code=7}};
    assert(msm5xxx_ma2_hw_output(&h,&a,&out));
    /* At volume 63 the logarithmic curve rounds to gain code 16, not 15. */
    assert(bus.count==8 && bus.value[3]==0xc0);
    a.fm_channel[0].modulation=2;
    out.timestamp_ns=51000000;
    out.event.control_family=2;
    out.event.control_code=2;
    assert(msm5xxx_ma2_hw_output(&h,&a,&out));
    assert(h.modulation_drops==1 && target.unsupported==1);
    a.fm_channel[0].modulation=1;
    out.timestamp_ns=52000000;
    out.event.control_code=1;
    assert(msm5xxx_ma2_hw_output(&h,&a,&out));
    assert(h.modulation_drops==1 && target.unsupported==1);
    assert(target.invalid==0 && target.timestamp_regressions==0);
    puts("PASS: MA2 golden voice/note/bend/off, direct mode, reset, ADPCM sequenced/direct start/append/stop, gain boundary, source immutability");
    return 0;
}
