/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "msm5xxx-pmic-serial.h"
#include <string.h>

static void abort_frame(MSM5xxxPmicSerial *s)
{
    s->command = s->data = s->command_bits = s->data_bits = s->read_bits = 0;
    s->read = s->read_started = false;
}

void msm5xxx_pmic_serial_reset(MSM5xxxPmicSerial *s, const uint8_t *defaults)
{
    memset(s, 0, sizeof(*s));
    /* shortcut: only required low-five reset bits are known; extend when
     * a traced consumer establishes upper bits or another reset register. */
    if (defaults) {
        memcpy(s->registers + 1, defaults, 8);
    }
}

/* Seven command bits: six-bit address then R/W (one reads); eight data bits.
 * Host sets data with clock low, latches on rising, samples before rising.
 * The final command falling edge precedes turnaround and does not consume MSB.
 * Reads never advance on an MMIO load; only clock edges consume bits. */
void msm5xxx_pmic_serial_step(MSM5xxxPmicSerial *s, bool old_clock,
                             bool clock, bool old_output, bool output,
                             bool data, bool selected)
{
    if (!selected) {
        abort_frame(s);
        return;
    }
    if (old_output != output && s->command_bits &&
        (s->command_bits < 7 || !s->read || output)) {
        abort_frame(s);
    }
    if (!old_clock && clock) {
        if (s->read) {
            if (output) {
                abort_frame(s);
            }
        } else if (!output) {
            abort_frame(s);
        } else if (s->command_bits < 7) {
            s->command = ((s->command << 1) | data) & 0x7f;
            if (++s->command_bits == 7) {
                s->address = s->command >> 1;
                s->read = (s->command & 1) != 0;
                s->read_started = s->read;
            }
        } else {
            s->data = (s->data << 1) | data;
            if (++s->data_bits == 8) {
                s->registers[s->address] = s->data;
                s->writes++;
                abort_frame(s);
            }
        }
    } else if (old_clock && !clock && s->read) {
        if (s->read_started) {
            s->read_started = false;
        } else if (output) {
            abort_frame(s);
        } else if (++s->read_bits == 8) {
            s->reads++;
            abort_frame(s);
        }
    }
}

bool msm5xxx_pmic_serial_input(const MSM5xxxPmicSerial *s, bool *high)
{
    if (!s->read) {
        return false;
    }
    *high = ((s->registers[s->address] >> (7 - s->read_bits)) & 1) != 0;
    return true;
}
