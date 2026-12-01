#include "msm5xxx-display-fast.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void put32(uint8_t *p, uint32_t value)
{
    for (unsigned i = 0; i < 4; i++) { p[i] = (uint8_t)(value >> (i * 8)); }
}
static uint32_t get32(const uint8_t *p)
{
    return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
int main(void)
{
    size_t seed_length = 96 + MSM5XXX_DISPLAY_SECONDARY_RAM + MSM5XXX_DISPLAY_SECONDARY_RGB;
    uint8_t *seed = calloc(seed_length, 1);
    uint8_t records[32] = {1, 1, 0, 0, 4, 0, 0, 2, 0x80};
    assert(seed);
    put32(seed, 0x3144354d); put32(seed + 4, 1); put32(seed + 8, 4);
    put32(seed + 12, 0x02000004); put32(seed + 16, 1);
    put32(seed + 20, 96); put32(seed + 24, 64); put32(seed + 80, 1);
    memcpy(records + 16, records, 16);
    for (unsigned bias = 0; bias <= 160; bias += 160) {
        for (unsigned page = 0; page <= 7; page += 7) {
            put32(seed + 28, page); put32(seed + 32, 255); put32(seed + 64, bias);
            MSM5xxxDisplayFast *s = msm5xxx_display_fast_new(seed, seed_length);
            assert(s);
            assert(msm5xxx_display_fast_consume(s, records, sizeof(records)) == 16);
            assert(msm5xxx_display_fast_count(s) == 1);
            assert(!msm5xxx_display_fast_published(s));
            size_t n = msm5xxx_display_fast_result(s, NULL, 0);
            assert(n == seed_length + 32);
            uint8_t *result = malloc(n);
            assert(result && msm5xxx_display_fast_result(s, result, n) == n);
            assert(get32(result + 32) == 256 && get32(result + 36) == 1);
            assert(get32(result + 40) == 1 && get32(result + 96) == 1);
            assert(result[128 + page * 256 + 255] == 0x80);
            size_t last = 128 + 2048 + ((page * 8 + 7) * 96 + 95) * 3;
            assert(result[last] == (bias == 160 ? 255 : 0));
            assert(msm5xxx_display_fast_consume(s, records, 16) == 0);
            free(result); msm5xxx_display_fast_free(s);
        }
    }
    put32(seed + 32, 0);
    MSM5xxxDisplayFast *s = msm5xxx_display_fast_new(seed, seed_length);
    assert(s);
    put32(records + 8, 256);
    assert(msm5xxx_display_fast_consume(s, records, 16) == 0);
    msm5xxx_display_fast_free(s);
    put32(seed + 64, 161);
    assert(!msm5xxx_display_fast_new(seed, seed_length));
    put32(seed + 64, 0); put32(seed + 28, 8);
    assert(!msm5xxx_display_fast_new(seed, seed_length));
    put32(seed + 28, 0); put32(seed + 32, 256);
    assert(!msm5xxx_display_fast_new(seed, seed_length));
    assert(!msm5xxx_display_fast_new(seed, seed_length - 1));
    free(seed);
    puts("secondary display C self-check: ok");
    return 0;
}
