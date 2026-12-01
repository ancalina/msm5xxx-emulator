/* Optional ordered handoff on the existing full-duplex LCD chardev.
 * Unknown records are forwarded verbatim, after the native state packet.
 * A stale seed is ignored: a seed can only cover bytes still owned by QEMU. */
#include "qemu/osdep.h"
#include "msm5xxx-display-bridge.h"
#if !defined(MSM5XXX_DISPLAY_NO_ZLIB)
/* QEMU requires zlib. The pure C pixel core has no compression dependency. */
#include <zlib.h>
#endif

struct MSM5xxxDisplayBridge {
    GByteArray *out, *input;
    MSM5xxxDisplayFast *fast;
    uint32_t anchor, active_anchor;
    size_t boundary_pending;
    size_t tx_remaining;
    bool offered, disabled;
};
static uint32_t read32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 |
           (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static void write32(uint8_t *p, uint32_t v)
{
    p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24;
}
static GByteArray *finish(MSM5xxxDisplayBridge *b)
{
    GByteArray *packet = g_byte_array_new();
    size_t length, padded;
    if (!b->fast) { return packet; }
    if (msm5xxx_display_fast_count(b->fast)) {
        length = msm5xxx_display_fast_result(b->fast, NULL, 0);
        g_assert(length <= MSM5XXX_DISPLAY_MAX_MESSAGE);
        padded = (length + 15u) & ~(size_t)15;
        g_byte_array_set_size(packet, 16 + padded);
        memset(packet->data, 0, packet->len);
        packet->data[0] = MSM5XXX_DISPLAY_RESULT;
        packet->data[1] = 1;
        write32(packet->data + 4, length);
        write32(packet->data + 8, b->active_anchor);
        g_assert(msm5xxx_display_fast_result(b->fast, packet->data + 16,
                                            length) == length);
#if !defined(MSM5XXX_DISPLAY_NO_ZLIB)
        {
            uLongf compressed_length = compressBound(length);
            uint8_t *compressed = g_try_malloc(compressed_length);
            if (compressed &&
                compress2(compressed, &compressed_length, packet->data + 16,
                          length, Z_BEST_SPEED) == Z_OK &&
                compressed_length + 64 <= length) {
                padded = (compressed_length + 15u) & ~(size_t)15;
                g_byte_array_set_size(packet, 16 + padded);
                memset(packet->data, 0, packet->len);
                packet->data[0] = MSM5XXX_DISPLAY_RESULT;
                packet->data[1] = 2;
                write32(packet->data + 4, compressed_length);
                write32(packet->data + 8, b->active_anchor);
                write32(packet->data + 12, length);
                memcpy(packet->data + 16, compressed, compressed_length);
            }
            g_free(compressed);
        }
#endif
    }
    msm5xxx_display_fast_free(b->fast);
    b->fast = NULL;
    return packet;
}
bool msm5xxx_display_bridge_record(MSM5xxxDisplayBridge *b, const uint8_t record[16])
{
    size_t consumed;
    GByteArray *packet;
    if (!b || !b->fast) { return false; }
    consumed = msm5xxx_display_fast_consume(b->fast, record, 16);
    if (!consumed || msm5xxx_display_fast_published(b->fast)) {
        packet = finish(b);
        g_byte_array_append(b->out, packet->data, packet->len);
        g_byte_array_unref(packet);
    }
    return consumed != 0;
}
static int can_read(void *opaque)
{
    MSM5xxxDisplayBridge *b = opaque;
    return b->disabled ? 0 : 4096;
}
static void receive(void *opaque, const uint8_t *data, int size)
{
    MSM5xxxDisplayBridge *b = opaque;
    uint32_t length, anchor, decoded_length;
    size_t consumed;
    GByteArray *packet;
    bool compressed;
    if (size < 0 || b->disabled) { return; }
    if (b->input->len + (size_t)size > MSM5XXX_DISPLAY_MAX_MESSAGE + 16) {
        b->disabled = true; return;
    }
    g_byte_array_append(b->input, data, size);
    while (b->input->len >= 16) {
        const uint8_t *p = b->input->data;
        length = read32(p + 4); anchor = read32(p + 8);
        decoded_length = read32(p + 12);
        compressed = !memcmp(p, "M5Z1", 4);
        if ((!compressed && memcmp(p, "M5H1", 4)) ||
            !length || length > MSM5XXX_DISPLAY_MAX_MESSAGE ||
            (!compressed && (decoded_length || length < MSM5XXX_DISPLAY_SEED_HEADER)) ||
            (compressed && (decoded_length < MSM5XXX_DISPLAY_SEED_HEADER ||
                            decoded_length > MSM5XXX_DISPLAY_MAX_MESSAGE))) {
            b->disabled = true; g_byte_array_set_size(b->input, 0); return;
        }
#if defined(MSM5XXX_DISPLAY_NO_ZLIB)
        if (compressed) {
            b->disabled = true; g_byte_array_set_size(b->input, 0); return;
        }
#endif
        if (b->input->len < 16 + length) { return; }
        if (!b->fast && b->offered && !b->boundary_pending &&
            anchor == b->anchor && !(b->out->len % 16)) {
            const uint8_t *seed = p + 16;
            uint8_t *decoded = NULL;
            size_t seed_length = length;
#if !defined(MSM5XXX_DISPLAY_NO_ZLIB)
            if (compressed) {
                z_stream stream = {0};
                decoded = g_try_malloc(decoded_length);
                seed = NULL;
                if (decoded && inflateInit(&stream) == Z_OK) {
                    int status;
                    stream.next_in = (Bytef *)(p + 16);
                    stream.avail_in = length;
                    stream.next_out = decoded;
                    stream.avail_out = decoded_length;
                    status = inflate(&stream, Z_FINISH);
                    if (status == Z_STREAM_END && stream.total_in == length &&
                        stream.total_out == decoded_length) {
                        seed = decoded;
                        seed_length = decoded_length;
                    }
                    inflateEnd(&stream);
                }
            }
#endif
            b->fast = seed ? msm5xxx_display_fast_new(seed, seed_length) : NULL;
            g_free(decoded);
            if (b->fast) {
                b->active_anchor = anchor;
                b->offered = false;
                consumed = msm5xxx_display_fast_consume(b->fast,
                    b->out->data, b->out->len);
                if (consumed) { g_byte_array_remove_range(b->out, 0, consumed); }
                if (b->out->len || msm5xxx_display_fast_published(b->fast)) {
                    packet = finish(b);
                    if (packet->len) {
                        g_byte_array_prepend(b->out, packet->data, packet->len);
                    }
                    g_byte_array_unref(packet);
                }
            }
        }
        g_byte_array_remove_range(b->input, 0, 16 + length);
    }
}
MSM5xxxDisplayBridge *msm5xxx_display_bridge_new(CharFrontend *chr, GByteArray *out)
{
    MSM5xxxDisplayBridge *b = g_new0(MSM5xxxDisplayBridge, 1);
    b->out = out;
    b->input = g_byte_array_new();
    qemu_chr_fe_set_handlers(chr, can_read, receive, NULL, NULL, b, NULL, true);
    return b;
}
void msm5xxx_display_bridge_checkpoint(MSM5xxxDisplayBridge *b)
{
    uint8_t record[16] = { MSM5XXX_DISPLAY_CHECKPOINT, 1 };
    if (!b || b->disabled || b->boundary_pending) { return; }
    /* The telemetry record before this call returned native ownership. */
    g_assert(!b->fast);
    if (++b->anchor == 0) { ++b->anchor; }
    write32(record + 4, b->anchor);
#if !defined(MSM5XXX_DISPLAY_NO_ZLIB)
    write32(record + 8, 1);
#endif
    g_byte_array_append(b->out, record, sizeof(record));
    b->boundary_pending = b->out->len;
    b->offered = true;
}
void msm5xxx_display_bridge_sent(MSM5xxxDisplayBridge *b, size_t written)
{
    size_t offset = 0;
    if (!b) { return; }
    g_assert(written <= b->out->len);
    /* Called BEFORE the caller removes written bytes. Track the unsent tail
     * of the head message, even when there is no outstanding seed offer.
     * A reset may discard whole queued messages, but cannot tear a message
     * whose header/body has already reached the receiver.
     */
    while (offset < written) {
        size_t part;
        if (!b->tx_remaining) {
            const uint8_t *p = b->out->data + offset;
            g_assert(b->out->len - offset >= 16);
            b->tx_remaining = 16;
            if (p[0] == MSM5XXX_DISPLAY_RESULT) {
                size_t length = read32(p + 4);
                g_assert(length <= MSM5XXX_DISPLAY_MAX_MESSAGE);
                b->tx_remaining += (length + 15u) & ~(size_t)15;
                g_assert(b->tx_remaining <= b->out->len - offset);
            }
        }
        part = MIN(written - offset, b->tx_remaining);
        b->tx_remaining -= part;
        offset += part;
    }
    if (!b->offered) { return; }
    if (written > b->boundary_pending) {
        /* Some post-checkpoint bytes already escaped to Python. */
        b->offered = false; b->boundary_pending = 0;
    } else {
        b->boundary_pending -= written;
    }
}
void msm5xxx_display_bridge_reset(MSM5xxxDisplayBridge *b)
{
    if (!b) { return; }
    msm5xxx_display_fast_free(b->fast); b->fast = NULL;
    g_assert(b->tx_remaining <= b->out->len);
    g_byte_array_set_size(b->out, b->tx_remaining);
    /* Keep a fragmented inbound envelope until its tail arrives. Its old
     * anchor is invalidated below, so it is drained without taking ownership.
     * Clearing this prefix would reinterpret its tail as a new header.
     */
    ++b->anchor; b->offered = false; b->boundary_pending = 0;
}
