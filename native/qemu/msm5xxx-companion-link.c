/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "msm5xxx-companion-link.h"

#define STX 0x02
#define ETX 0x03
#define ACK 0x06
#define NAK 0x15

/* Active-low status inputs; a set bit means "not available". */
#define BULK_RECEIVE 0x02
#define COMMAND_RECEIVE 0x04
#define SECOND_RECEIVE 0x08
#define CHIP_INPUTS 0x3f
#define RESET_LINE 0x40

void msm5xxx_companion_reset(MSM5xxxCompanionLink *d)
{
    *d = (MSM5xxxCompanionLink) { 0 };
}

uint8_t msm5xxx_companion_status(const MSM5xxxCompanionLink *d)
{
    /*
     * shortcut: the transmit lanes are always ready and only the command
     * lane answers; add the other receive lanes with audio or camera data.
     */
    return (d->latch & ~CHIP_INPUTS) | BULK_RECEIVE | SECOND_RECEIVE |
           (d->reply_ready ? 0 : COMMAND_RECEIVE);
}

void msm5xxx_companion_lines(MSM5xxxCompanionLink *d, uint8_t value)
{
    if (!(value & RESET_LINE)) {
        msm5xxx_companion_reset(d);
    }
    d->latch = value;
}

uint8_t msm5xxx_companion_receive(MSM5xxxCompanionLink *d)
{
    uint8_t value = d->reply_ready ? d->reply : 0;

    d->reply_ready = false;
    return value;
}

static int hex_digit(uint8_t value)
{
    if (value >= '0' && value <= '9') {
        return value - '0';
    }
    if (value >= 'A' && value <= 'F') {
        return value - 'A' + 10;
    }
    return -1;
}

void msm5xxx_companion_transmit(MSM5xxxCompanionLink *d, uint8_t value)
{
    int digit;

    if (value == STX) {
        d->in_frame = true;
        d->malformed = false;
        d->digit_count = 0;
        d->length = 0;
        d->declared = 0;
        return;
    }
    if (!d->in_frame) {
        return;
    }
    if (value == ETX) {
        bool valid = !d->malformed && !d->digit_count && d->length >= 3 &&
                     d->length == d->declared;

        d->in_frame = false;
        d->reply = valid ? ACK : NAK;
        d->reply_ready = true;
        return;
    }
    digit = hex_digit(value);
    if (digit < 0 || d->length == UINT8_MAX) {
        d->malformed = true;
        return;
    }
    d->digits[d->digit_count++] = digit;
    if (d->digit_count == 2) {
        d->digit_count = 0;
        d->length++;
        if (d->length == 3) {
            d->declared = d->digits[0] << 4 | d->digits[1];
        }
    }
}
