/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef MSM5XXX_MA_HW_BRIDGE_H
#define MSM5XXX_MA_HW_BRIDGE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct MSM5xxxMAHwBridge MSM5xxxMAHwBridge;

/* All I/O and child lifetime operations run on a private I/O thread. Paths are
 * copied. An empty wine path runs the helper directly (also useful for tests).
 * MMIO callers only enqueue; failure never changes their read/IRQ result. */
MSM5xxxMAHwBridge *msm5xxx_ma_hw_new(const char *helper, const char *dll,
                                   const char *wine, unsigned rate,
                                   unsigned generation, uint64_t origin_ns);
/* Android native MA-7 renderer. Input is the same canonical MA-5 bus stream.
 * The output PCM rate remains unchanged. Unsupported hosts return NULL. */
MSM5xxxMAHwBridge *msm5xxx_ma_hw_new_ma7(const char *library, const char *packaged_fallback,
                                       const char *ma5_rom, unsigned output_rate,
                                       uint64_t origin_ns);
void msm5xxx_ma_hw_free(MSM5xxxMAHwBridge *bridge);
void msm5xxx_ma_hw_bus(MSM5xxxMAHwBridge *bridge, uint64_t time_ns,
                       unsigned offset, unsigned size, unsigned value,
                       bool write);
void msm5xxx_ma_hw_advance(MSM5xxxMAHwBridge *bridge, uint64_t time_ns);
void msm5xxx_ma_hw_disable(MSM5xxxMAHwBridge *bridge, const char *reason);
bool msm5xxx_ma_hw_ready(MSM5xxxMAHwBridge *bridge);
size_t msm5xxx_ma_hw_available(MSM5xxxMAHwBridge *bridge);
uint64_t msm5xxx_ma_hw_dropped(MSM5xxxMAHwBridge *bridge);
uint64_t msm5xxx_ma_hw_coalesced(MSM5xxxMAHwBridge *bridge);
size_t msm5xxx_ma_hw_read(MSM5xxxMAHwBridge *bridge, int16_t *stereo,
                         size_t frames, uint64_t *first_frame);
/* Empty while starting/running; stable diagnostic after a terminal failure. */
void msm5xxx_ma_hw_error(MSM5xxxMAHwBridge *bridge, char *out, size_t capacity);
#endif
