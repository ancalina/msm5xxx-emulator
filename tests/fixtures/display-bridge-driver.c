/* Real bridge/core + real GLib; only the chardev handler registration is stubbed. */
#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include "msm5xxx-display-bridge.c"

typedef struct TestBridge {
    CharFrontend chr;
    GByteArray *out;
    MSM5xxxDisplayBridge *bridge;
} TestBridge;

TestBridge *test_bridge_new(void)
{
    TestBridge *t = g_new0(TestBridge, 1);
    t->out = g_byte_array_new();
    t->bridge = msm5xxx_display_bridge_new(&t->chr, t->out);
    return t;
}

void test_bridge_free(TestBridge *t)
{
    if (!t) { return; }
    msm5xxx_display_fast_free(t->bridge->fast);
    g_byte_array_unref(t->bridge->input);
    g_byte_array_unref(t->out);
    g_free(t->bridge);
    g_free(t);
}

int test_bridge_push(TestBridge *t, const uint8_t record[16])
{
    int consumed = msm5xxx_display_bridge_record(t->bridge, record);
    if (!consumed) { g_byte_array_append(t->out, record, 16); }
    return consumed;
}

void test_bridge_checkpoint(TestBridge *t)
{
    msm5xxx_display_bridge_checkpoint(t->bridge);
}

size_t test_bridge_output(TestBridge *t, uint8_t *data, size_t capacity)
{
    if (data && capacity >= t->out->len) {
        memcpy(data, t->out->data, t->out->len);
    }
    return t->out->len;
}

void test_bridge_sent(TestBridge *t, size_t count)
{
    assert(count <= t->out->len);
    msm5xxx_display_bridge_sent(t->bridge, count);
    g_byte_array_remove_range(t->out, 0, count);
}

void test_bridge_receive(TestBridge *t, const uint8_t *data, size_t count)
{
    assert(count <= INT_MAX);
    if (t->chr.can_read(t->chr.opaque)) {
        t->chr.read(t->chr.opaque, data, (int)count);
    }
}

int test_bridge_can_read(TestBridge *t)
{
    return t->chr.can_read(t->chr.opaque);
}

void test_bridge_reset(TestBridge *t)
{
    /* Match msm5xxx_poc_reset: the bridge owns framed-buffer trimming. */
    msm5xxx_display_bridge_reset(t->bridge);
}

#ifdef DISPLAY_BRIDGE_SELFTEST
static void put32(uint8_t *p, uint32_t value)
{
    for (unsigned i = 0; i < 4; i++) { p[i] = value >> (8 * i); }
}
int main(void)
{
    for (unsigned split = 1; split <= 112; split++) {
        TestBridge *t = test_bridge_new();
        uint8_t message[112] = { 'M', '5', 'H', '1' };
        uint8_t rec[16] = {1, 2, 0, 0, 2, 0, 0x80, 2, 0xff, 0xff};
        put32(message + 4, 96); put32(message + 8, 1);
        put32(message + 16, 0x3144354d); put32(message + 20, 1);
        put32(message + 24, 2); put32(message + 28, 0x02800002);
        put32(message + 32, 2); put32(message + 36, 64); put32(message + 40, 64);
        put32(message + 48, 63); put32(message + 56, 63);
        test_bridge_checkpoint(t);
        assert(test_bridge_output(t, NULL, 0) == 16);
        test_bridge_sent(t, 16);
        test_bridge_receive(t, message, split);
        test_bridge_receive(t, message + split, sizeof(message) - split);
        for (unsigned i = 0; i < 128; i++) { assert(test_bridge_push(t, rec)); }
        rec[0] = 2;
        assert(!test_bridge_push(t, rec));
        assert(test_bridge_output(t, NULL, 0) > 16);
        test_bridge_reset(t);
        assert(test_bridge_output(t, NULL, 0) == 0);
        assert(!test_bridge_push(t, rec));
        test_bridge_free(t);
    }
    puts("display bridge C self-check: ok");
    return 0;
}
#endif
