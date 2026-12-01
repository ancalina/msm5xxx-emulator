#include "msm5xxx-display-fast.h"
#include <limits.h>
#include <stdlib.h>
#include <string.h>

enum { MAGIC, VERSION, MODE, PORT, SIZE, WIDTH, HEIGHT, X0, X1, Y0, Y1,
       CX, CY, COLUMN_MAJOR, WW, WH, OX, OY, EXPECTED, STREAMED, FORMAT,
       SHIFT, DIRTY, RESERVED, FIELDS };
enum { PAGE = 1, GRAM = 2, DIRECT = 3, SECONDARY = 4 };
struct MSM5xxxDisplayFast {
    uint32_t f[FIELDS], count;
    int published;
    uint8_t ram[MSM5XXX_DISPLAY_SECONDARY_RAM];
    uint8_t *rgb, *marked;
};
static uint32_t rd(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 |
           (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static void wr(uint8_t *p, uint32_t v)
{
    p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24;
}
MSM5xxxDisplayFast *msm5xxx_display_fast_new(const uint8_t *seed, size_t n)
{
    MSM5xxxDisplayFast *s;
    uint32_t f[FIELDS];
    size_t pixels, i, row;
    if (!seed || n < MSM5XXX_DISPLAY_SEED_HEADER) { return NULL; }
    for (i = 0; i < FIELDS; ++i) { f[i] = rd(seed + i * 4); }
    if (f[MAGIC] != 0x3144354du || f[VERSION] != 1 || f[RESERVED] ||
        f[MODE] < PAGE || f[MODE] > SECONDARY ||
        (f[SIZE] != 1 && f[SIZE] != 2) ||
        !f[WIDTH] || f[WIDTH] > 1024 || !f[HEIGHT] || f[HEIGHT] > 1024 ||
        f[COLUMN_MAJOR] > 1 || f[DIRTY] > 1) { return NULL; }
    pixels = (size_t)f[WIDTH] * f[HEIGHT];
    if (pixels > 262144) { return NULL; }
    row = (size_t)f[WIDTH] * 24;
    if (f[MODE] == PAGE) {
        if ((f[FORMAT] != 1 && f[FORMAT] != 2) ||
            f[WIDTH] * f[FORMAT] > 256 || f[HEIGHT] % 8 ||
            f[X0] >= f[HEIGHT] / 8 || f[X0] >= 16 ||
            f[X1] > INT32_MAX || f[Y0] > INT32_MAX || f[Y1] > 1 ||
            n != MSM5XXX_DISPLAY_SEED_HEADER + 256 + row) { return NULL; }
    } else if (f[MODE] == SECONDARY) {
        if (f[WIDTH] != 96 || f[HEIGHT] != 64 || f[FORMAT] != 1 ||
            f[X0] >= 8 || f[X1] >= 256 || f[Y0] > INT32_MAX ||
            f[Y1] > 1 || f[OX] > 160 ||
            n != MSM5XXX_DISPLAY_SEED_HEADER + MSM5XXX_DISPLAY_SECONDARY_RAM +
                 MSM5XXX_DISPLAY_SECONDARY_RGB) { return NULL; }
    } else {
        if (n != MSM5XXX_DISPLAY_SEED_HEADER || f[SIZE] != 2 ||
            f[PORT] != 0x02800002u || f[X0] > 255 || f[X1] > 255 ||
            f[Y0] > 255 || f[Y1] > 255 || f[CX] > INT32_MAX ||
            f[CY] > INT32_MAX || f[X0] > f[X1] || f[Y0] > f[Y1]) { return NULL; }
        if (f[MODE] == DIRECT &&
            (!f[WW] || !f[WH] || f[WW] > 256 || f[WH] > 256 ||
             f[OX] > 255 || f[OY] > 255 || !f[EXPECTED] ||
             f[EXPECTED] > 65536 || f[STREAMED] >= f[EXPECTED] ||
             (f[FORMAT] != 0x22 && f[FORMAT] != 0x2c &&
              f[FORMAT] != 0x3c && f[FORMAT] != 0x5c) ||
             (f[SHIFT] != UINT32_MAX && f[SHIFT] != 0 && f[SHIFT] != 4))) {
            return NULL;
        }
    }
    s = calloc(1, sizeof(*s));
    if (!s) { return NULL; }
    memcpy(s->f, f, sizeof(f));
    s->rgb = malloc(f[MODE] == PAGE ? row : pixels * 3);
    s->marked = (f[MODE] == PAGE || f[MODE] == SECONDARY) ? NULL : calloc(pixels, 1);
    if (!s->rgb || (f[MODE] != PAGE && f[MODE] != SECONDARY && !s->marked)) {
        msm5xxx_display_fast_free(s); return NULL;
    }
    if (f[MODE] == PAGE) {
        memcpy(s->ram, seed + MSM5XXX_DISPLAY_SEED_HEADER, 256);
        memcpy(s->rgb, seed + MSM5XXX_DISPLAY_SEED_HEADER + 256, row);
    } else if (f[MODE] == SECONDARY) {
        memcpy(s->ram, seed + MSM5XXX_DISPLAY_SEED_HEADER,
               MSM5XXX_DISPLAY_SECONDARY_RAM);
        memcpy(s->rgb, seed + MSM5XXX_DISPLAY_SEED_HEADER +
               MSM5XXX_DISPLAY_SECONDARY_RAM, MSM5XXX_DISPLAY_SECONDARY_RGB);
    }
    return s;
}
void msm5xxx_display_fast_free(MSM5xxxDisplayFast *s)
{
    if (s) { free(s->rgb); free(s->marked); free(s); }
}
static void pixel(MSM5xxxDisplayFast *s, uint32_t x, uint32_t y, uint32_t v)
{
    size_t p = (size_t)y * s->f[WIDTH] + x;
    s->rgb[p * 3] = ((v >> 8) & 0xf8) | (v >> 13);
    s->rgb[p * 3 + 1] = ((v >> 3) & 0xfc) | ((v >> 9) & 3);
    s->rgb[p * 3 + 2] = ((v << 3) & 0xf8) | ((v >> 2) & 7);
    s->marked[p] = 1;
}
size_t msm5xxx_display_fast_consume(MSM5xxxDisplayFast *s,
                                   const uint8_t *records, size_t n)
{
    size_t used = 0;
    uint32_t *f;
    if (!s || !records || s->published) { return 0; }
    f = s->f;
    while (n - used >= 16 && s->count < INT32_MAX) {
        const uint8_t *p = records + used;
        uint32_t v = rd(p + 8), x, y;
        if (p[0] != 1 || p[1] != f[SIZE] || rd(p + 4) != f[PORT]) { break; }
        if (f[MODE] == SECONDARY) {
            /* Generic PagePanel rejects wide values even on its byte bus,
             * and a column overflow belongs to Python's rejection path. */
            if (v > 255 || f[X1] >= 256 || f[Y0] == INT32_MAX) { break; }
            s->ram[f[X0] * 256 + f[X1]] = v;
            f[Y1] = 1;
            ++f[X1]; ++f[Y0];
        } else if (f[MODE] == PAGE) {
            if ((f[SIZE] == 2 && v > 255) ||
                f[X1] == INT32_MAX || f[Y0] == INT32_MAX) { break; }
            if (f[X1] < 256) { s->ram[f[X1]] = v; f[Y1] = 1; }
            ++f[X1]; ++f[Y0];
        } else if (f[MODE] == GRAM) {
            x = f[CX]; y = f[CY];
            pixel(s, x % f[WIDTH], y % f[HEIGHT], v & 0xffff);
            f[DIRTY] = 1;
            if (f[COLUMN_MAJOR]) {
                if (++y > f[Y1] || y >= f[HEIGHT]) {
                    y = f[Y0];
                    if (++x > f[X1] || x >= f[WIDTH]) { x = f[X0]; }
                }
            } else {
                if (++x > f[X1] || x >= f[WIDTH]) {
                    x = f[X0];
                    if (++y > f[Y1] || y >= f[HEIGHT]) { y = f[Y0]; }
                }
            }
            f[CX] = x; f[CY] = y;
        } else {
            x = ((f[X0] + f[CX] - f[OX]) & 255) % f[WIDTH];
            y = ((f[Y0] + f[CY] - f[OY]) & 255) % f[HEIGHT];
            v &= 0xffff;
            if (f[FORMAT] == 0x5c && f[SHIFT] != UINT32_MAX) {
                uint32_t r, g, b;
                v = (v >> f[SHIFT]) & 0xfff;
                r = v >> 8; g = (v >> 4) & 15; b = v & 15;
                v = ((r << 1 | r >> 3) << 11) |
                    ((g << 2 | g >> 2) << 5) | (b << 1 | b >> 3);
            }
            pixel(s, x, y, v);
            if (f[COLUMN_MAJOR]) {
                if (++f[CY] >= f[WH]) { f[CY] = 0; ++f[CX]; }
            } else {
                if (++f[CX] >= f[WW]) { f[CX] = 0; ++f[CY]; }
            }
            if (++f[STREAMED] >= f[EXPECTED]) {
                f[EXPECTED] = 0; s->published = 1;
            }
        }
        used += 16; ++s->count;
        if (s->published) { break; }
    }
    return used;
}
int msm5xxx_display_fast_published(const MSM5xxxDisplayFast *s)
{
    return s && s->published;
}
uint32_t msm5xxx_display_fast_count(const MSM5xxxDisplayFast *s)
{
    return s ? s->count : 0;
}
size_t msm5xxx_display_fast_result(const MSM5xxxDisplayFast *s,
                                  uint8_t *out, size_t cap)
{
    size_t body = 0, spans = 0, i, j, pos;
    uint32_t flags;
    const uint32_t *f;
    if (!s) { return 0; }
    f = s->f; flags = s->published ? 1 : 0;
    if (f[MODE] == PAGE) {
        body = 256 + (size_t)f[WIDTH] * 24;
    } else if (f[MODE] == SECONDARY) {
        body = MSM5XXX_DISPLAY_SECONDARY_RAM + MSM5XXX_DISPLAY_SECONDARY_RGB;
    } else {
        size_t pixels = (size_t)f[WIDTH] * f[HEIGHT];
        for (i = 0; i < pixels;) {
            if (!s->marked[i]) { ++i; continue; }
            for (j = i + 1; j < pixels && s->marked[j]; ++j) {}
            body += 8 + (j - i) * 3; ++spans; i = j;
        }
    }
    if (!out || cap < MSM5XXX_DISPLAY_RESULT_HEADER + body) {
        return MSM5XXX_DISPLAY_RESULT_HEADER + body;
    }
    memset(out, 0, MSM5XXX_DISPLAY_RESULT_HEADER);
    for (i = 0; i < FIELDS; ++i) { wr(out + i * 4, f[i]); }
    wr(out, 0x3152354du); wr(out + 96, s->count);
    wr(out + 108, (uint32_t)spans); wr(out + 112, (uint32_t)body);
    pos = MSM5XXX_DISPLAY_RESULT_HEADER;
    if (f[MODE] == PAGE) {
        uint32_t bit, x;
        memcpy(out + pos, s->ram, 256); pos += 256;
        for (bit = 0; bit < 8; ++bit) {
            for (x = 0; x < f[WIDTH]; ++x) {
                uint32_t level = (s->ram[x * f[FORMAT]] >> bit) & 1;
                uint8_t shade;
                if (f[FORMAT] == 2) {
                    level = level * 2 + ((s->ram[x * 2 + 1] >> bit) & 1);
                }
                shade = (uint8_t)(level * (f[FORMAT] == 1 ? 255 : 85));
                for (j = 0; j < 3; ++j) {
                    size_t k = ((size_t)bit * f[WIDTH] + x) * 3 + j;
                    out[pos + k] = shade;
                    if (shade != s->rgb[k]) { flags |= 2; }
                }
            }
        }
    } else if (f[MODE] == SECONDARY) {
        uint32_t page, bit, x;
        memcpy(out + pos, s->ram, MSM5XXX_DISPLAY_SECONDARY_RAM);
        pos += MSM5XXX_DISPLAY_SECONDARY_RAM;
        /* Flush renders all pages in the Python reference, including pages
         * dirtied before the current fast run. No publication occurs here. */
        for (page = 0; page < 8; ++page) {
            for (bit = 0; bit < 8; ++bit) {
                for (x = 0; x < 96; ++x) {
                    uint8_t shade = (s->ram[page * 256 + f[OX] + x] & (1u << bit)) ? 255 : 0;
                    size_t k = ((size_t)page * 8 * 96 + bit * 96 + x) * 3;
                    for (j = 0; j < 3; ++j) {
                        out[pos + k + j] = shade;
                        if (shade != s->rgb[k + j]) { flags |= 2; }
                    }
                }
            }
        }
    } else {
        size_t pixels = (size_t)f[WIDTH] * f[HEIGHT];
        for (i = 0; i < pixels;) {
            if (!s->marked[i]) { ++i; continue; }
            for (j = i + 1; j < pixels && s->marked[j]; ++j) {}
            wr(out + pos, (uint32_t)i); wr(out + pos + 4, (uint32_t)(j - i));
            memcpy(out + pos + 8, s->rgb + i * 3, (j - i) * 3);
            pos += 8 + (j - i) * 3; i = j;
        }
    }
    wr(out + 104, flags);
    return MSM5XXX_DISPLAY_RESULT_HEADER + body;
}
