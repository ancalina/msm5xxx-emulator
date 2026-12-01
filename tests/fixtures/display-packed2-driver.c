/* Standalone synthetic self-check / byte-exact trace observer driver. */
#include "msm5xxx-display-packed2.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void packet(MSM5xxxPacked2State *s, unsigned command, unsigned word)
{
    assert(msm5xxx_packed2_write(s, s->port, 1, 0));
    assert(msm5xxx_packed2_write(s, s->port, 1, command));
    assert(msm5xxx_packed2_write(s, s->port + 2, 1, word >> 8));
    assert(msm5xxx_packed2_write(s, s->port + 2, 1, word & 255));
}

static void full(MSM5xxxPacked2State *s)
{
    packet(s, 3, 0x0504);
    packet(s, 13, 0x7f00);
    packet(s, 14, 0);
    packet(s, 5, 20);
    packet(s, 16, 0);
    for (unsigned page = 1; page <= 20; page++) {
        packet(s, 17, page);
        for (unsigned x = 0; x < 128; x++) {
            packet(s, 18, 0xffff);
        }
    }
    msm5xxx_packed2_flush(s);
}

static int selfcheck(void)
{
    MSM5xxxPacked2State *s = msm5xxx_packed2_new(MSM5XXX_PACKED2_PORT);
    MSM5xxxPacked2State *copy = msm5xxx_packed2_new(MSM5XXX_PACKED2_PORT);
    uint8_t *saved = malloc(MSM5XXX_PACKED2_STATE_BYTES);
    uint8_t *other = malloc(MSM5XXX_PACKED2_STATE_BYTES);
    uint8_t *rgb = malloc(MSM5XXX_PACKED2_RGB_BYTES);
    assert(s && copy && saved && other && rgb);
    assert(!msm5xxx_packed2_new(0));
    full(s);
    assert(s->sequence == 1 && s->qualified && s->next_page == 21);
    for (unsigned i = 0; i < MSM5XXX_PACKED2_RGB_BYTES; i++) {
        assert(s->frame[i] == 0);
    }
    packet(s, 7, 9);
    packet(s, 16, 0xfffc);
    packet(s, 17, 1);
    packet(s, 18, 0);
    msm5xxx_packed2_flush(s);
    assert(s->sequence == 2 && s->frame[0] == 255 && s->frame[128 * 3] == 0);
    packet(s, 3, 0x0506);
    assert(msm5xxx_packed2_enabled(s) == 0);
    msm5xxx_packed2_snapshot_rgb(s, rgb);
    for (unsigned i = 0; i < MSM5XXX_PACKED2_RGB_BYTES; i++) {
        assert(rgb[i] == 0);
    }
    packet(s, 3, 0x0504);
    assert(msm5xxx_packed2_enabled(s) == 1 && s->frame[0] == 255);
    packet(s, 17, 1);
    packet(s, 18, 0x1234);
    msm5xxx_packed2_write(s, s->port, 1, 0);
    msm5xxx_packed2_write(s, s->port, 1, 18);
    assert(msm5xxx_packed2_export(s, saved, MSM5XXX_PACKED2_STATE_BYTES));
    assert(msm5xxx_packed2_import(copy, saved, MSM5XXX_PACKED2_STATE_BYTES));
    assert(msm5xxx_packed2_export(copy, other, MSM5XXX_PACKED2_STATE_BYTES));
    assert(!memcmp(saved, other, MSM5XXX_PACKED2_STATE_BYTES));
    saved[32] = 4; /* packet_count cannot be four between calls. */
    assert(!msm5xxx_packed2_import(copy, saved, MSM5XXX_PACKED2_STATE_BYTES));
    saved[32] = 2;
    assert(msm5xxx_packed2_export(copy, other, MSM5XXX_PACKED2_STATE_BYTES));
    assert(!memcmp(saved, other, MSM5XXX_PACKED2_STATE_BYTES));
    assert(!msm5xxx_packed2_write(s, 0x02800002, 2, 0xffff));
    assert(msm5xxx_packed2_export(s, other, MSM5XXX_PACKED2_STATE_BYTES));
    assert(!memcmp(saved, other, MSM5XXX_PACKED2_STATE_BYTES));
    msm5xxx_packed2_write(s, s->port + 2, 1, 0xab);
    msm5xxx_packed2_write(copy, copy->port + 2, 1, 0xab);
    msm5xxx_packed2_write(s, s->port + 2, 1, 0xcd);
    msm5xxx_packed2_write(copy, copy->port + 2, 1, 0xcd);
    msm5xxx_packed2_flush(s);
    msm5xxx_packed2_flush(copy);
    assert(msm5xxx_packed2_export(s, saved, MSM5XXX_PACKED2_STATE_BYTES));
    assert(msm5xxx_packed2_export(copy, other, MSM5XXX_PACKED2_STATE_BYTES));
    assert(!memcmp(saved, other, MSM5XXX_PACKED2_STATE_BYTES));
    uint64_t sequence = s->sequence;
    uint8_t first = s->frame[0];
    msm5xxx_packed2_reset(s);
    assert(s->sequence == sequence && s->frame[0] == first && !s->qualified);
    uint8_t records[48] = {1, 1, 0, 0, 0, 0, 0, 2};
    records[16] = 5; /* Audio record: consume must stop before it. */
    assert(msm5xxx_packed2_consume(s, records, sizeof(records)) == 1);
    assert(s->packet_count == 1);
    assert(msm5xxx_packed2_consume(s, records + 16, 32) == 0);
    assert(s->packet_count == 1);
    msm5xxx_packed2_free(s);
    msm5xxx_packed2_free(copy);
    free(saved);
    free(other);
    free(rgb);
    puts("packed2 C self-check: ok");
    return 0;
}

static uint32_t read32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 |
           (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

/* --replay TRACE BATCHES: write one P2F1 + batch:u64 + status:32 + RGB block
 * for EVERY supplied batch. The caller decompresses traces; no zlib dependency.
 * Flush exactly at trace TELEMETRY records, never at an artificial batch/EOF.
 */
static int replay(const char *trace_path, const char *batch_path)
{
    FILE *trace = fopen(trace_path, "rb"), *batches = fopen(batch_path, "rb");
    MSM5xxxPacked2State *s = msm5xxx_packed2_new(MSM5XXX_PACKED2_PORT);
    uint8_t *rgb = malloc(MSM5XXX_PACKED2_RGB_BYTES);
    uint8_t buffer[4096], size[4], status[32], batch_bytes[8];
    uint64_t batch = 0;
    int result = 1;
    if (!trace || !batches || !s || !rgb) {
        fputs("cannot open input or allocate packed2 state\n", stderr);
        goto done;
    }
    size_t got;
    while ((got = fread(size, 1, 4, batches)) == 4) {
        uint64_t remaining = (uint64_t)read32(size) * 16;
        while (remaining) {
            size_t count = remaining > sizeof(buffer) ? sizeof(buffer) : (size_t)remaining;
            if (fread(buffer, 1, count, trace) != count) {
                fputs("trace ends before a recorded batch\n", stderr);
                goto done;
            }
            msm5xxx_packed2_observe(s, buffer, count);
            remaining -= count;
        }
        for (unsigned i = 0; i < 8; i++) {
            batch_bytes[i] = (uint8_t)(batch >> (8 * i));
        }
        msm5xxx_packed2_status(s, status);
        msm5xxx_packed2_snapshot_rgb(s, rgb);
        if (fwrite("P2F1", 1, 4, stdout) != 4 ||
            fwrite(batch_bytes, 1, 8, stdout) != 8 ||
            fwrite(status, 1, sizeof(status), stdout) != sizeof(status) ||
            fwrite(rgb, 1, MSM5XXX_PACKED2_RGB_BYTES, stdout) != MSM5XXX_PACKED2_RGB_BYTES) {
            fputs("cannot write frame output\n", stderr);
            goto done;
        }
        batch++;
    }
    if (got || ferror(batches) || fgetc(trace) != EOF || ferror(trace)) {
        fputs("partial batch count or trailing trace data\n", stderr);
        goto done;
    }
    if (fflush(stdout)) {
        goto done;
    }
    result = 0;
done:
    if (trace) {
        fclose(trace);
    }
    if (batches) {
        fclose(batches);
    }
    msm5xxx_packed2_free(s);
    free(rgb);
    return result;
}

int main(int argc, char **argv)
{
    if (argc == 1) {
        return selfcheck();
    }
    if (argc == 4 && !strcmp(argv[1], "--replay")) {
        return replay(argv[2], argv[3]);
    }
    fputs("usage: display-packed2-driver [--replay TRACE BATCHES]\n", stderr);
    return 2;
}
