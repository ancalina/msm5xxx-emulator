/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <assert.h>
#include <stdio.h>
#include "msm5xxx-companion-link.h"

static void send(MSM5xxxCompanionLink *d, const char *text)
{
    while (*text) {
        msm5xxx_companion_transmit(d, (uint8_t)*text++);
    }
}

static void expect(MSM5xxxCompanionLink *d, const char *frame, uint8_t reply)
{
    send(d, frame);
    assert(!(msm5xxx_companion_status(d) & 4));
    assert(msm5xxx_companion_receive(d) == reply);
    assert(msm5xxx_companion_status(d) & 4);
    assert(msm5xxx_companion_receive(d) == 0);
}

int main(void)
{
    MSM5xxxCompanionLink d;
    unsigned i;

    msm5xxx_companion_reset(&d);
    msm5xxx_companion_lines(&d, 0xc0);
    /* Transmit lanes ready, receive lanes empty, output and contact bits kept. */
    assert(msm5xxx_companion_status(&d) == 0xce);
    send(&d, "\x06" "010303");
    assert(msm5xxx_companion_status(&d) == 0xce);

    expect(&d, "\x02" "010303" "\x03", 0x06);
    expect(&d, "\x02" "01020501" "0A" "\x03", 0x06);
    expect(&d, "\x02" "010304" "\x03", 0x15);
    expect(&d, "\x02" "0103030" "\x03", 0x15);
    expect(&d, "\x02" "01g0303" "\x03", 0x15);
    expect(&d, "\x02" "\x03", 0x15);
    expect(&d, "\x02" "0104" "\x02" "010303" "\x03", 0x06);

    send(&d, "\x02");
    for (i = 0; i < 1024; i++) {
        send(&d, "0");
    }
    expect(&d, "\x03", 0x15);

    /* The reset line drops a partial frame and an unread reply. */
    send(&d, "\x02" "010303" "\x03" "\x02" "0103");
    msm5xxx_companion_lines(&d, 0x80);
    assert(msm5xxx_companion_status(&d) == 0x8e);
    msm5xxx_companion_lines(&d, 0xc0);
    send(&d, "03" "\x03");
    assert(msm5xxx_companion_status(&d) == 0xce);
    puts("PASS: companion link");
    return 0;
}
