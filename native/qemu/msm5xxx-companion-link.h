/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef MSM5XXX_COMPANION_LINK_H
#define MSM5XXX_COMPANION_LINK_H
#include <stdbool.h>
#include <stdint.h>

/* Command lane inside the chip-select window, data on the high byte. */
#define MSM5XXX_COMPANION_LANE UINT32_C(0x10)
#define MSM5XXX_COMPANION_LANE_BYTES UINT32_C(0x10)
#define MSM5XXX_COMPANION_RECEIVE UINT32_C(0x14)
#define MSM5XXX_COMPANION_TRANSMIT UINT32_C(0x1c)

/* Only the reply to the last frame is queued: the link is stop-and-wait. */
typedef struct {
    uint8_t latch;
    uint8_t digits[2];
    uint8_t digit_count;
    uint8_t length;
    uint8_t declared;
    uint8_t reply;
    bool reply_ready;
    bool in_frame;
    bool malformed;
} MSM5xxxCompanionLink;

void msm5xxx_companion_reset(MSM5xxxCompanionLink *d);
uint8_t msm5xxx_companion_status(const MSM5xxxCompanionLink *d);
void msm5xxx_companion_lines(MSM5xxxCompanionLink *d, uint8_t value);
uint8_t msm5xxx_companion_receive(MSM5xxxCompanionLink *d);
void msm5xxx_companion_transmit(MSM5xxxCompanionLink *d, uint8_t value);
#endif
