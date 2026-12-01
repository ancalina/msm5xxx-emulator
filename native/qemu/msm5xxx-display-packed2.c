/* Exact port of devices/display/packed2_panel.py. GPL-2.0-or-later. */
#include "msm5xxx-display-packed2.h"

#include <stdlib.h>
#include <string.h>

#define INITIALIZED ((UINT32_C(1) << 3) | (UINT32_C(1) << 13) | (UINT32_C(1) << 14))

static uint32_t read32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 |
           (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static void write32(uint8_t *p, uint32_t value)
{
    for (unsigned i = 0; i < 4; i++) {
        p[i] = (uint8_t)(value >> (8 * i));
    }
}

void msm5xxx_packed2_reset(MSM5xxxPacked2State *s)
{
    s->qualified = 0;
    s->rejection = MSM5XXX_PACKED2_OK;
    s->observation = MSM5XXX_PACKED2_AWAITING_INITIALIZATION;
    s->packet_count = 0;
    s->init_mask = 0;
    s->sleeping = -1;
    s->display_enabled = -1;
    s->write_mask = 0;
    s->preamble = 0;
    s->next_page = 1;
    s->page = s->x = -1;
    s->word_count = s->committed = 0;
    memset(s->base, 255, sizeof(s->base));
}

bool msm5xxx_packed2_init(MSM5xxxPacked2State *s, uint32_t port)
{
    if (s == NULL || port != MSM5XXX_PACKED2_PORT) {
        return false;
    }
    memset(s, 0, sizeof(*s));
    s->port = port;
    memset(s->frame, 255, sizeof(s->frame));
    msm5xxx_packed2_reset(s);
    return true;
}

MSM5xxxPacked2State *msm5xxx_packed2_new(uint32_t port)
{
    MSM5xxxPacked2State *s;
    if (port != MSM5XXX_PACKED2_PORT) {
        return NULL;
    }
    s = malloc(sizeof(*s));
    if (s != NULL) {
        msm5xxx_packed2_init(s, port);
    }
    return s;
}

void msm5xxx_packed2_free(MSM5xxxPacked2State *s)
{
    free(s);
}

static void reject(MSM5xxxPacked2State *s, uint32_t reason)
{
    s->packet_count = 0;
    s->word_count = s->committed = 0;
    s->page = s->x = -1;
    s->preamble = 0;
    s->rejection = reason;
    if (!s->qualified) {
        s->next_page = 1;
        memset(s->base, 255, sizeof(s->base));
    }
}

void msm5xxx_packed2_flush(MSM5xxxPacked2State *s)
{
    if (s->packet_count || !s->word_count || s->committed == s->word_count ||
        (!s->qualified && s->word_count != 128)) {
        return;
    }
    for (unsigned offset = s->committed; offset < s->word_count; offset++) {
        unsigned word = s->words[offset];
        for (unsigned bit = 0; bit < 8; bit++) {
            size_t index = (((size_t)(s->page - 1) * 8 + bit) * 128 +
                            (size_t)s->x + offset) * 3;
            unsigned level = (word >> (2 * bit)) & 3;
            unsigned mask = (s->write_mask >> (2 * bit)) & 3;
            if (mask) {
                unsigned old = (255 - s->base[index]) / 85;
                level = (level & ~mask) | (old & mask);
            }
            uint8_t shade = (uint8_t)(255 - level * 85);
            s->base[index] = shade;
            s->base[index + 1] = shade;
            s->base[index + 2] = shade;
        }
    }
    s->committed = s->word_count;
    if (!s->qualified) {
        s->next_page++;
        if (s->next_page <= 20) {
            s->observation = MSM5XXX_PACKED2_AWAITING_ORDERED_FULL_PAGES;
            return;
        }
        s->qualified = 1;
    }
    memcpy(s->frame, s->base, sizeof(s->frame));
    s->sequence++;
    s->rejection = MSM5XXX_PACKED2_OK;
    s->observation = MSM5XXX_PACKED2_COMPLETE_UPDATE;
}

static void finish(MSM5xxxPacked2State *s)
{
    if (s->word_count && !s->qualified && s->word_count != 128) {
        reject(s, MSM5XXX_PACKED2_INCOMPLETE_FULL_PAGE);
        return;
    }
    msm5xxx_packed2_flush(s);
    s->word_count = s->committed = 0;
    s->page = s->x = -1;
}

static void command(MSM5xxxPacked2State *s, unsigned cmd, unsigned word)
{
    if (cmd != 0x12) {
        finish(s);
    }
    switch (cmd) {
    case 3:
        if (word == 0x0504 || word == 0x0506) {
            s->init_mask |= UINT32_C(1) << 3;
            s->sleeping = (word & 2) != 0;
        } else {
            reject(s, MSM5XXX_PACKED2_UNSUPPORTED_INITIALIZATION);
        }
        break;
    case 0x0d:
    case 0x0e:
        if (word != (cmd == 0x0d ? 0x7f00u : 0u) ||
            !(s->init_mask & (UINT32_C(1) << 3))) {
            msm5xxx_packed2_reset(s);
            reject(s, MSM5XXX_PACKED2_UNSUPPORTED_INITIALIZATION);
        } else {
            s->init_mask |= UINT32_C(1) << cmd;
        }
        break;
    case 7:
        if (word != 0 && word != 9) {
            reject(s, MSM5XXX_PACKED2_UNSUPPORTED_DISPLAY_CONTROL);
        } else {
            s->display_enabled = word != 0;
        }
        break;
    case 5:
        s->preamble = word == 0x14 ? 1 : 0;
        break;
    case 0x10:
        s->write_mask = (uint16_t)word;
        s->preamble = s->preamble == 1 && word == 0 ? 2 : 0;
        break;
    case 0x11: {
        unsigned page = word & 31, x = word >> 5;
        if (page < 1 || page > 20 || x >= 128) {
            reject(s, MSM5XXX_PACKED2_INVALID_PACKED_ADDRESS);
        } else if (!s->qualified &&
                   (s->init_mask != INITIALIZED || s->preamble != 2 ||
                    page != s->next_page || x != 0)) {
            reject(s, MSM5XXX_PACKED2_UNQUALIFIED_PAGE_SEQUENCE);
        } else {
            s->page = (int16_t)page;
            s->x = (int16_t)x;
        }
        break;
    }
    case 0x12:
        if (s->page < 0) {
            reject(s, MSM5XXX_PACKED2_DATA_WITHOUT_ADDRESS);
        } else if ((unsigned)s->x + s->word_count >= 128) {
            reject(s, MSM5XXX_PACKED2_ROW_OVERFLOW);
        } else {
            s->words[s->word_count++] = (uint16_t)word;
        }
        break;
    case 1:
    case 2:
    case 4:
    case 6:
    case 8:
    case 11:
    case 12:
        break;
    default:
        reject(s, MSM5XXX_PACKED2_UNSUPPORTED_COMMAND);
    }
}

bool msm5xxx_packed2_write(MSM5xxxPacked2State *s, uint32_t address,
                          unsigned size, uint32_t value)
{
    if (address != s->port && address != s->port + 2) {
        return false;
    }
    if (size != 1 || value > 255) {
        reject(s, MSM5XXX_PACKED2_UNSUPPORTED_TRANSFER);
        return true;
    }
    uint32_t expected = s->packet_count < 2 ? s->port : s->port + 2;
    if (address != expected || (s->packet_count == 0 && value != 0)) {
        reject(s, MSM5XXX_PACKED2_MALFORMED_PACKET);
        return true;
    }
    s->packet[s->packet_count++] = (uint8_t)value;
    if (s->packet_count == 4) {
        s->packet_count = 0;
        command(s, s->packet[1], (unsigned)s->packet[2] * 256 + s->packet[3]);
    }
    return true;
}

size_t msm5xxx_packed2_consume(MSM5xxxPacked2State *s,
                              const uint8_t *records, size_t bytes)
{
    size_t count = 0;
    while (bytes >= 16 && records[0] == 1) {
        if (!msm5xxx_packed2_write(s, read32(records + 4), records[1],
                                  read32(records + 8))) {
            break;
        }
        records += 16;
        bytes -= 16;
        count++;
    }
    return count;
}

void msm5xxx_packed2_observe(MSM5xxxPacked2State *s,
                            const uint8_t *records, size_t bytes)
{
    while (bytes >= 16) {
        if (records[0] == 1) {
            msm5xxx_packed2_write(s, read32(records + 4), records[1],
                                  read32(records + 8));
        } else if (records[0] == 2) {
            msm5xxx_packed2_flush(s);
        }
        records += 16;
        bytes -= 16;
    }
}

int msm5xxx_packed2_enabled(const MSM5xxxPacked2State *s)
{
    if (s->sleeping < 0 || s->display_enabled < 0) {
        return -1;
    }
    return !s->sleeping && s->display_enabled;
}

void msm5xxx_packed2_snapshot_rgb(const MSM5xxxPacked2State *s, uint8_t *rgb)
{
    if (msm5xxx_packed2_enabled(s) == 0) {
        memset(rgb, 0, MSM5XXX_PACKED2_RGB_BYTES);
    } else {
        memcpy(rgb, s->frame, MSM5XXX_PACKED2_RGB_BYTES);
    }
}

void msm5xxx_packed2_status(const MSM5xxxPacked2State *s, uint8_t status[32])
{
    write32(status, (uint32_t)s->sequence);
    write32(status + 4, (uint32_t)(s->sequence >> 32));
    write32(status + 8, s->qualified);
    write32(status + 12, s->rejection);
    write32(status + 16, s->observation);
    write32(status + 20, (uint32_t)(int32_t)msm5xxx_packed2_enabled(s));
    write32(status + 24, s->port);
    write32(status + 28, 0);
}

const uint8_t *msm5xxx_packed2_frame(const MSM5xxxPacked2State *s)
{
    return s->frame;
}

const char *msm5xxx_packed2_rejection_name(uint32_t rejection)
{
    static const char *const names[] = {
        "", "unsupported-transfer", "malformed-packet",
        "unsupported-initialization", "unsupported-display-control",
        "invalid-packed-address", "unqualified-page-sequence",
        "data-without-address", "packed-row-overflow", "unsupported-command",
        "incomplete-full-page"
    };
    return rejection < sizeof(names) / sizeof(names[0]) ? names[rejection] : NULL;
}

const char *msm5xxx_packed2_observation_name(uint32_t observation)
{
    static const char *const names[] = {
        "awaiting-initialization", "awaiting-ordered-full-pages",
        "complete-packed2-update"
    };
    return observation < sizeof(names) / sizeof(names[0]) ? names[observation] : NULL;
}

bool msm5xxx_packed2_export(const MSM5xxxPacked2State *s,
                           uint8_t *buffer, size_t bytes)
{
    if (s == NULL || buffer == NULL || bytes != MSM5XXX_PACKED2_STATE_BYTES) {
        return false;
    }
    memset(buffer, 0, 336);
    memcpy(buffer, "P2S1", 4);
    write32(buffer + 4, 1);
    write32(buffer + 8, (uint32_t)s->sequence);
    write32(buffer + 12, (uint32_t)(s->sequence >> 32));
    write32(buffer + 16, s->port);
    write32(buffer + 20, s->qualified);
    write32(buffer + 24, s->rejection);
    write32(buffer + 28, s->observation);
    write32(buffer + 32, s->packet_count);
    write32(buffer + 36, s->init_mask);
    write32(buffer + 40, (uint32_t)(int32_t)s->sleeping);
    write32(buffer + 44, (uint32_t)(int32_t)s->display_enabled);
    write32(buffer + 48, s->write_mask);
    write32(buffer + 52, s->preamble);
    write32(buffer + 56, s->next_page);
    write32(buffer + 60, (uint32_t)(int32_t)s->page);
    write32(buffer + 64, (uint32_t)(int32_t)s->x);
    write32(buffer + 68, s->word_count);
    write32(buffer + 72, s->committed);
    memcpy(buffer + 76, s->packet, s->packet_count);
    for (unsigned i = 0; i < s->word_count; i++) {
        buffer[80 + 2 * i] = (uint8_t)s->words[i];
        buffer[81 + 2 * i] = (uint8_t)(s->words[i] >> 8);
    }
    memcpy(buffer + 336, s->base, sizeof(s->base));
    memcpy(buffer + 336 + sizeof(s->base), s->frame, sizeof(s->frame));
    return true;
}

bool msm5xxx_packed2_import(MSM5xxxPacked2State *s,
                           const uint8_t *buffer, size_t bytes)
{
    if (s == NULL || buffer == NULL || bytes != MSM5XXX_PACKED2_STATE_BYTES ||
        memcmp(buffer, "P2S1", 4) || read32(buffer + 4) != 1) {
        return false;
    }
    uint32_t port = read32(buffer + 16), qualified = read32(buffer + 20);
    uint32_t rejection = read32(buffer + 24), observation = read32(buffer + 28);
    uint32_t packets = read32(buffer + 32), init_mask = read32(buffer + 36);
    uint32_t sleeping = read32(buffer + 40), enabled = read32(buffer + 44);
    uint32_t mask = read32(buffer + 48), preamble = read32(buffer + 52);
    uint32_t next_page = read32(buffer + 56), page = read32(buffer + 60);
    uint32_t x = read32(buffer + 64), words = read32(buffer + 68);
    uint32_t committed = read32(buffer + 72);
    if (port != MSM5XXX_PACKED2_PORT || qualified > 1 ||
        msm5xxx_packed2_rejection_name(rejection) == NULL ||
        msm5xxx_packed2_observation_name(observation) == NULL ||
        packets > 3 || (packets && buffer[76] != 0) ||
        (init_mask & ~INITIALIZED) ||
        (sleeping != UINT32_MAX && sleeping > 1) ||
        (enabled != UINT32_MAX && enabled > 1) || mask > UINT16_MAX ||
        preamble > 2 || next_page < 1 || next_page > 21 ||
        (page != UINT32_MAX && (page < 1 || page > 20)) ||
        (x != UINT32_MAX && x > 127) ||
        ((page == UINT32_MAX) != (x == UINT32_MAX)) ||
        words > 128 || committed > words ||
        (words && (page == UINT32_MAX || x + words > 128))) {
        return false;
    }
    /* Validation above leaves the destination untouched on failure. */
    s->sequence = (uint64_t)read32(buffer + 8) |
                  (uint64_t)read32(buffer + 12) << 32;
    s->port = port;
    s->qualified = (uint8_t)qualified;
    s->rejection = rejection;
    s->observation = observation;
    s->packet_count = (uint8_t)packets;
    s->init_mask = init_mask;
    s->sleeping = sleeping == UINT32_MAX ? -1 : (int8_t)sleeping;
    s->display_enabled = enabled == UINT32_MAX ? -1 : (int8_t)enabled;
    s->write_mask = (uint16_t)mask;
    s->preamble = (uint8_t)preamble;
    s->next_page = (uint8_t)next_page;
    s->page = page == UINT32_MAX ? -1 : (int16_t)page;
    s->x = x == UINT32_MAX ? -1 : (int16_t)x;
    s->word_count = (uint16_t)words;
    s->committed = (uint16_t)committed;
    memcpy(s->packet, buffer + 76, 4);
    for (unsigned i = 0; i < 128; i++) {
        s->words[i] = (uint16_t)(buffer[80 + 2 * i] |
                                 (uint16_t)buffer[81 + 2 * i] << 8);
    }
    memcpy(s->base, buffer + 336, sizeof(s->base));
    memcpy(s->frame, buffer + 336 + sizeof(s->base), sizeof(s->frame));
    return true;
}
