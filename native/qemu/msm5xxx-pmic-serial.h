/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef MSM5XXX_PMIC_SERIAL_H
#define MSM5XXX_PMIC_SERIAL_H
#include <stdbool.h>
#include <stdint.h>

typedef struct MSM5xxxPmicSerial {
    uint8_t registers[64];
    uint8_t command, data, command_bits, data_bits, address, read_bits;
    bool read, read_started, paired_command;
    uint64_t reads, writes;
} MSM5xxxPmicSerial;

void msm5xxx_pmic_serial_reset(MSM5xxxPmicSerial *s, const uint8_t *defaults);
void msm5xxx_pmic_serial_step(MSM5xxxPmicSerial *s, bool old_clock,
                             bool clock, bool old_output, bool output,
                             bool data, bool selected);
bool msm5xxx_pmic_serial_input(const MSM5xxxPmicSerial *s, bool *high);
#endif
