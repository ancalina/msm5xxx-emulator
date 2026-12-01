/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <string.h>
#include "msm5xxx-rf-synth.h"

void msm5xxx_rf_synth_reset(MSM5xxxRFSynth *s)
{
    memset(s, 0, sizeof(*s));
}

static void rf_synth_commit(MSM5xxxRFSynth *s)
{
    unsigned reg = (s->shift >> 8) & 0xff;
    uint8_t value = s->shift;

    if (s->clocks != 28 || (s->shift >> 16) != 0x44) {
        return;
    }
    if (reg == 0x0a) {
        s->control = value;
    } else if (reg >= 0x12 && reg <= 0x14) {
        unsigned index = reg - 0x12, shift = (2 - index) * 8;
        /* The high field starts a new divider transaction. */
        if (!index) {
            s->fields = 0;
        }
        s->divider = (s->divider & ~(0xffu << shift)) | (value << shift);
        if (index && s->fields != (1u << index) - 1) {
            s->fields = 0;
        } else {
            s->fields |= 1u << index;
        }
    }
    /* No lock before programming, during retuning, or with the PLL disabled.
     * shortcut: settle at the completed serial transaction; add virtual-time
     * settling only when a consumer establishes a timing requirement. */
    s->locked = s->fields == 7 && (s->divider & 0xfffff) != 0 &&
                (s->control & 0x90) == 0x10;
}

void msm5xxx_rf_synth_lines(MSM5xxxRFSynth *s, uint32_t lines)
{
    bool selected = !(lines & 0x100), clock = !!(lines & 0x200);

    if (selected != s->selected) {
        if (selected) {
            s->clocks = 0;
            s->shift = 0;
        } else {
            rf_synth_commit(s);
        }
    } else if (selected && s->clock && !clock) {
        /* One start clock, then three MSB-first octets with a ninth
         * turnaround clock after each octet. Malformed frames never commit. */
        if (s->clocks && s->clocks <= 27 && (s->clocks - 1) % 9 < 8) {
            s->shift = (s->shift << 1) | !!(lines & 0x400);
        }
        if (s->clocks < 29) {
            s->clocks++;
        }
    }
    s->selected = selected;
    s->clock = clock;
}
