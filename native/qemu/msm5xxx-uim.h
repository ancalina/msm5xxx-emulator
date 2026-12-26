/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef MSM5XXX_UIM_H
#define MSM5XXX_UIM_H

#include "msm5xxx-uart.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MSM5XXX_UIM_REPLY_MAX 259 /* procedure byte + 256 data + SW1/SW2 */

typedef struct {
    uint8_t contacts[16][32], sms[16][255];
} MSM5xxxUIMRecords;

/* Byte-only layout shared with devices/uim.py. The seed distinguishes user
 * edits from guest updates. Do not expose this file in machine diagnostics. */
typedef struct {
    uint8_t magic[4], pin[8], attempts, imsi_m[10], imsi_t[10], mdn[11], home[5];
    MSM5xxxUIMRecords records, seed;
} MSM5xxxUIMImage;

typedef struct {
    MSM5xxxUIMImage image;
    uint16_t directory, file;
    uint8_t header[5], data[255];
    unsigned received, record;
    bool verified;
    bool (*save)(void *opaque, const MSM5xxxUIMImage *image);
    void *opaque;
} MSM5xxxUIM;

typedef struct {
    MSM5xxxUIM card;
    uint8_t reply[MSM5XXX_UIM_REPLY_MAX];
    unsigned next, length;
    uint64_t receive_ns, stale_ns;
    bool active;
} MSM5xxxUIMSlot;

void msm5xxx_uim_lines(MSM5xxxUIMSlot *slot, MSM5xxxUART *uart, bool active);
uint64_t msm5xxx_uim_advance(MSM5xxxUIMSlot *slot, MSM5xxxUART *uart,
                             uint64_t elapsed_ns);
size_t msm5xxx_uim_reset(MSM5xxxUIM *card, uint8_t *reply);
size_t msm5xxx_uim_tx(MSM5xxxUIM *card, uint8_t byte, uint8_t *reply);

#endif
