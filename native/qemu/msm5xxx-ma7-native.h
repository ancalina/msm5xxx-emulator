/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef MSM5XXX_MA7_NATIVE_H
#define MSM5XXX_MA7_NATIVE_H
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

typedef struct MSM5xxxMA7Native MSM5xxxMA7Native;
/* Opens a caller-owned ELF64 aarch64 library after inspecting its exports.
 * All calls, including close, belong to the same render thread. The library
 * is a singleton, so a second concurrent instance is rejected. No JNI/player
 * entry point is called. A failed open leaves the built-in renderer usable. */
MSM5xxxMA7Native *msm5xxx_ma7_native_open(const char *path, unsigned rate,
                                        char *error, size_t capacity);
void msm5xxx_ma7_native_close(MSM5xxxMA7Native *native);
bool msm5xxx_ma7_native_write(MSM5xxxMA7Native *native, unsigned port,
                               unsigned value);
bool msm5xxx_ma7_native_generate(MSM5xxxMA7Native *native, int16_t *stereo,
                                  unsigned frames);
uint32_t msm5xxx_ma7_native_info(MSM5xxxMA7Native *native, uint32_t selector,
                                  uint32_t argument);
/* Structural validation only; it neither loads nor executes any library. */
bool msm5xxx_ma7_native_validate(const char *path, char *error, size_t capacity);
#endif
