/* Pure C11, opt-in pixel-run executor. The caller owns all protocol decisions.
 * Wire integers are little endian; no structs/pointers cross the wire. */
#ifndef MSM5XXX_DISPLAY_FAST_H
#define MSM5XXX_DISPLAY_FAST_H
#include <stddef.h>
#include <stdint.h>

#define MSM5XXX_DISPLAY_SEED_HEADER 96u
#define MSM5XXX_DISPLAY_RESULT_HEADER 128u
#define MSM5XXX_DISPLAY_MAX_MESSAGE (4u * 1024u * 1024u)
#define MSM5XXX_DISPLAY_CHECKPOINT 0xe0u
#define MSM5XXX_DISPLAY_RESULT 0xe1u
#define MSM5XXX_DISPLAY_SECONDARY_RAM 2048u
#define MSM5XXX_DISPLAY_SECONDARY_RGB (96u * 64u * 3u)

typedef struct MSM5xxxDisplayFast MSM5xxxDisplayFast;
/* Invalid or unsupported seeds fail closed. Caller retains its Python state. */
MSM5xxxDisplayFast *msm5xxx_display_fast_new(const uint8_t *seed, size_t length);
void msm5xxx_display_fast_free(MSM5xxxDisplayFast *s);
/* Consume a prefix of complete 16-byte LCD records. Stop BEFORE an unowned
 * record, and at an immediate publication boundary. Never decode commands. */
size_t msm5xxx_display_fast_consume(MSM5xxxDisplayFast *s,
                                   const uint8_t *records, size_t length);
int msm5xxx_display_fast_published(const MSM5xxxDisplayFast *s);
uint32_t msm5xxx_display_fast_count(const MSM5xxxDisplayFast *s);
/* Portable result: state, counters, page RAM/scanout or RGB dirty spans. */
size_t msm5xxx_display_fast_result(const MSM5xxxDisplayFast *s,
                                  uint8_t *out, size_t capacity);
#endif
