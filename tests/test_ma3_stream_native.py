import subprocess
import tempfile
import unittest
from pathlib import Path


class TestMA3StreamNative(unittest.TestCase):
    def test_guest_ram_pcm_adpcm_and_page_readback(self):
        repo = Path(__file__).resolve().parents[1]
        native = repo / "native" / "qemu"
        harness = r"""
#include <assert.h>
#include <string.h>
#include "msm5xxx-ma3-stream.h"

typedef struct Capture {
    uint64_t next_frame;
    size_t frames;
    bool have_chunk;
    bool nonzero;
} Capture;

static bool capture(void *opaque, uint64_t first_frame,
                    const int16_t *pcm, size_t frames)
{
    Capture *c = opaque;
    size_t i;
    if (c->have_chunk) assert(first_frame == c->next_frame);
    else c->have_chunk = true;
    for (i = 0; i < frames * 2; i++) c->nonzero |= pcm[i] != 0;
    c->frames += frames;
    c->next_frame = first_frame + frames;
    return true;
}

static void run_format(unsigned format, uint16_t pitch,
                       unsigned expected_page, uint64_t duration_ns,
                       size_t expected_frames)
{
    MSM5xxxMA3Audio device;
    MSM5xxxMA3StreamEngine engine;
    MSM5xxxMA3Operation op = {
        .kind = MSM5XXX_MA3_OP_REGISTER_WRITE,
        .timestamp_ns = 0,
        .address = 101,
        .value = 0x40,
    };
    Capture captured = {0};
    uint8_t *descriptor;
    unsigned i;

    memset(&device, 0, sizeof(device));
    descriptor = device.memory + 0x4000;
    descriptor[0] = 0x83; /* stream and pan enabled */
    descriptor[1] = (uint8_t)format;
    descriptor[7] = 0x40;
    descriptor[8] = 0x20;
    descriptor[11] = 0x03;
    descriptor[12] = 0xe0;
    device.reg[96] = 0x40;
    device.reg[97] = 0;
    device.reg[98] = 0x7c;
    device.reg[99] = (uint8_t)(pitch >> 7);
    device.reg[100] = (uint8_t)(pitch & 0x7f);
    device.reg[144] = 0x60;
    for (i = 0; i < 992; i++) {
        device.memory[0x4020 + i] = format == 1 ? (i % 2 ? 0x92 : 0x34) :
                                    format == 3 ? 0x40 : 0xff;
    }
    msm5xxx_ma3_stream_init(&engine, capture, &captured);
    assert(msm5xxx_ma3_stream_operation(&engine, &device, &op));
    assert(engine.voice[0].active);
    assert(msm5xxx_ma3_stream_advance(&engine, &device, duration_ns));
    assert(captured.frames == expected_frames);
    assert(captured.nonzero);
    if (format == 1) assert(engine.voice[0].current_sample == (int16_t)0x9234);
    assert(device.reg[330] == expected_page);
}

static size_t loud_frames(MSM5xxxMA3StreamEngine *engine,
                          MSM5xxxMA3Audio *device, uint64_t from_ms,
                          uint64_t to_ms)
{
    Capture *c = engine->emit_opaque;
    size_t loud = 0;
    for (uint64_t ms = from_ms; ms < to_ms; ms++) {
        c->nonzero = false;
        assert(msm5xxx_ma3_stream_advance(engine, device, ms * 1000000));
        loud += c->nonzero;
    }
    return loud;
}

/* A sampled note: 400 samples at 4 kHz last 100 ms, or loop until key-off. */
static void run_note(unsigned format, bool loops, bool ignore_key_off)
{
    MSM5xxxMA3Audio device;
    MSM5xxxMA3StreamEngine engine;
    MSM5xxxMA3Operation op = {
        .kind = MSM5XXX_MA3_OP_REGISTER_WRITE, .address = 101, .value = 0x40,
    };
    Capture captured = {0};
    uint8_t *descriptor;
    unsigned end = 400, loop = loops ? 101 : end;

    memset(&device, 0, sizeof(device));
    descriptor = device.memory + 0x4000;
    descriptor[0] = 0x79;
    descriptor[1] = (uint8_t)format;
    descriptor[2] = ignore_key_off ? 8 : 0;
    descriptor[3] = 0xf0;
    descriptor[4] = 0xf0;
    descriptor[7] = 0x40;
    descriptor[8] = 0x20;
    descriptor[9] = (uint8_t)(loop >> 8);
    descriptor[10] = (uint8_t)loop;
    descriptor[11] = (uint8_t)(end >> 8);
    descriptor[12] = (uint8_t)end;
    memset(device.memory + 0x4020, format == 0 ? 0x17 : 0x40, 800);
    device.reg[96] = 0x40;
    device.reg[98] = 0x7c;
    device.reg[99] = 0x08d5 >> 7;
    device.reg[100] = 0x55;
    device.reg[144] = 0x7c;
    device.reg[160] = 0x40;
    msm5xxx_ma3_stream_init(&engine, capture, &captured);
    assert(msm5xxx_ma3_stream_operation(&engine, &device, &op));
    assert(loud_frames(&engine, &device, 1, 90) >= 85);
    assert(device.reg[330] == 0);
    if (!loops) {
        assert(loud_frames(&engine, &device, 90, 300) <= 14);
        assert(!engine.voice[0].active);
        return;
    }
    assert(loud_frames(&engine, &device, 90, 300) >= 205);
    op.value = 0; /* key-off */
    assert(msm5xxx_ma3_stream_operation(&engine, &device, &op));
    loud_frames(&engine, &device, 300, 400);
    assert(engine.voice[0].active == ignore_key_off);
    op.value = 0x30; /* reset */
    assert(msm5xxx_ma3_stream_operation(&engine, &device, &op));
    assert(!engine.voice[0].active);
}

static void reject_note(uint16_t start, uint16_t loop, uint16_t end)
{
    MSM5xxxMA3Audio device;
    MSM5xxxMA3StreamEngine engine;
    MSM5xxxMA3Operation op = {
        .kind = MSM5XXX_MA3_OP_REGISTER_WRITE, .address = 101, .value = 0x40,
    };
    uint8_t *d;

    memset(&device, 0, sizeof(device));
    d = device.memory + 0x4000;
    d[0] = 0x79;
    d[1] = 2;
    d[7] = (uint8_t)(start >> 8); d[8] = (uint8_t)start;
    d[9] = (uint8_t)(loop >> 8); d[10] = (uint8_t)loop;
    d[11] = (uint8_t)(end >> 8); d[12] = (uint8_t)end;
    device.reg[96] = 0x40;
    msm5xxx_ma3_stream_init(&engine, NULL, NULL);
    assert(!msm5xxx_ma3_stream_operation(&engine, &device, &op));
    assert(engine.bad_descriptor_count == 1 && !engine.voice[0].active);
}

int main(void)
{
    MSM5xxxMA3Audio device;
    MSM5xxxMA3StreamEngine engine;
    MSM5xxxMA3Operation op = {
        .kind = MSM5XXX_MA3_OP_REGISTER_WRITE,
        .timestamp_ns = 0,
        .address = 101,
        .value = 0x40,
    };
    Capture captured = {0};
    run_format(2, 0x08d5, 2, 20000000, 882); /* 4 kHz offset-binary PCM */
    run_format(3, 0x08d5, 2, 20000000, 882); /* 4 kHz signed PCM */
    run_format(0, 0x0955, 4, 20000000, 882); /* 8 kHz nibble ADPCM */
    run_format(1, 0x08d5, 4, 20000000, 882); /* 4 kHz PCM16 */
    run_format(2, 0x0280, 14, 30000000, 1323); /* wraps a full PCM ring */
    for (unsigned format = 0; format < 4; format++) {
        run_note(format, false, false);
        run_note(format, true, false);
        run_note(format, true, true);
    }
    reject_note(0x2288, 100, 100); /* sample in the chip's own ROM */
    reject_note(0x4020, 0, 0);
    reject_note(0x4020, 101, 100);
    reject_note(0x5fff, 100, 100);

    memset(&device, 0, sizeof(device));
    device.memory[0x4000] = 0xfa; /* STM set, PE clear (default pan=255) */
    device.memory[0x4001] = 2;   /* offset-binary PCM */
    device.memory[0x4007] = 0x40;
    device.memory[0x4008] = 0x20;
    device.reg[96] = 0x40;
    device.reg[98] = 0x7c;
    device.reg[99] = 0x11;
    device.reg[100] = 0x55;
    msm5xxx_ma3_stream_init(&engine, capture, &captured);
    assert(msm5xxx_ma3_stream_operation(&engine, &device, &op));
    assert(engine.voice[0].active && engine.voice[0].pan == 64);

    return 0;
}
"""
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "test_ma3_stream.c"
            binary = Path(directory) / "test_ma3_stream"
            source.write_text(harness, encoding="utf-8")
            subprocess.run(
                ["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                 "-I", str(native), str(source),
                 str(native / "msm5xxx-ma3-stream.c"),
                 str(native / "msm5xxx-ma3-render.c"),
                 str(native / "msm5xxx-ma5-fm-voice.c"),
                 str(native / "msm5xxx-audio-synth.c"),
                 str(native / "msm5xxx-ma5-waveform.c"),
                 str(native / "msm5xxx-ma2-audio.c"), "-lm", "-o",
                 str(binary)],
                check=True,
                timeout=30,
            )
            subprocess.run([str(binary)], check=True, timeout=10)


if __name__ == "__main__":
    unittest.main()
