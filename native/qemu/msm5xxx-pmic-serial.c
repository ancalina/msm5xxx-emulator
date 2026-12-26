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

/* Six address bits then R/W, optionally followed by the inverse R/W bit.
 * The single-bit protocol samples before pulsing the clock. The paired
 * protocol samples after the falling edge, including the first data bit.
 * MMIO reads never advance the shifter. */
void msm5xxx_pmic_serial_step(MSM5xxxPmicSerial *s, bool old_clock,
                             bool clock, bool old_output, bool output,
                             bool data, bool selected)
{
    unsigned command_bits = s->paired_command ? 8 : 7;

    if (!selected) {
        abort_frame(s);
        return;
    }
    if (old_output != output && s->command_bits &&
        (s->command_bits < command_bits || !s->read || output)) {
        abort_frame(s);
    }
    if (!old_clock && clock) {
        if (s->read) {
            if (output) {
                abort_frame(s);
            }
        } else if (!output) {
            abort_frame(s);
        } else if (s->command_bits < command_bits) {
            s->command = (s->command << 1) | data;
            if (++s->command_bits == command_bits) {
                if (s->paired_command && (s->command & 3) != 1 &&
                    (s->command & 3) != 2) {
                    abort_frame(s);
                    return;
                }
                s->address = s->command >> (command_bits - 6);
                s->read = (s->command & (s->paired_command ? 2 : 1)) != 0;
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
        if (s->paired_command && output) {
            return;
        }
        if (s->read_started) {
            s->read_started = false;
        } else if (output) {
            abort_frame(s);
        } else if (++s->read_bits == 8) {
            if (!s->paired_command) {
                s->reads++;
            }
            abort_frame(s);
        } else if (s->paired_command && s->read_bits == 7) {
            /* Hold the last bit until the host releases select. */
            s->reads++;
        }
    }
}

bool msm5xxx_pmic_serial_input(const MSM5xxxPmicSerial *s, bool *high)
{
    if (!s->read || (s->paired_command && s->read_started)) {
        return false;
    }
    *high = ((s->registers[s->address] >> (7 - s->read_bits)) & 1) != 0;
    return true;
}
