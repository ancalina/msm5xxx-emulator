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

uint32_t msm5xxx_pmic_adc(const MSM5xxxPmic *s, MSM5xxxPmicPort port,
                          unsigned mux)
{
    if (port == MSM5XXX_PMIC_DC0) {
        if (mux <= UINT8_MAX && mux == s->dc0_battery_mux) {
            return UINT8_MAX;
        }
        if (s->dc0_input_mux > UINT8_MAX || mux == s->dc0_input_mux) {
            return s->dc0_value;
        }
    } else if (s->battery_enabled &&
               s->battery_a00 == (port == MSM5XXX_PMIC_A00) &&
               (mux & (s->battery_a00 ? 0x7e : 0x60)) == s->battery_selector) {
        return s->battery_value;
    }
    /* shortcut: uncalibrated channels share the board's nominal input.
     * Split out the thermistor when its transfer curve is established. */
    return s->adc_value;
}

uint8_t msm5xxx_pmic_a00_command(MSM5xxxPmic *s, uint16_t command)
{
    unsigned reg = (command >> 8) & 0x7f;

    if (command & 0x8000) {
        return s->a00[reg];
    }
    s->a00[reg] = command;
    if (reg == 0x32) {
        s->a00[0x33] = msm5xxx_pmic_adc(s, MSM5XXX_PMIC_A00, s->a00[0x30]);
        s->a00[0x34] = 1;
    }
    return 0;
}

void msm5xxx_pmic_boot_reset(MSM5xxxPmic *s)
{
    memset(s->boot, 0, sizeof(s->boot));
    s->boot[2][2] = 0x20;
    s->boot[2][0x33] = 8;
    s->boot[2][0x41] = 8;
}

void msm5xxx_pmic_boot_key(MSM5xxxPmic *s)
{
    s->boot[2][0x30] |= 8;
    s->boot[2][0x33] |= 8;
}

uint8_t msm5xxx_pmic_boot_command(MSM5xxxPmic *s, unsigned channel,
                                  uint32_t command)
{
    uint8_t *bank = s->boot[channel];
    uint8_t reg = command >> 16;

    if (command & UINT32_C(0x1000000)) {
        return bank[reg];
    }
    if (channel == 2 && reg == 0x33) {
        bank[reg] &= ~command;
        if (!bank[reg]) {
            bank[0x30] &= ~8;
        }
    } else {
        bank[reg] = command;
    }
    return 0;
}
