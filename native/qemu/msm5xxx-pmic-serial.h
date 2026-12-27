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

/* The serial front ends have different register maps. The ADC inputs belong
 * to the board and survive a controller reset. Values above 255 mean unwired. */
typedef enum MSM5xxxPmicPort {
    MSM5XXX_PMIC_SBI,
    MSM5XXX_PMIC_A00,
    MSM5XXX_PMIC_DC0,
} MSM5xxxPmicPort;

typedef struct MSM5xxxPmic {
    MSM5xxxPmicSerial serial;
    uint8_t a00[128];
    uint8_t boot[4][256];
    uint32_t adc_value, dc0_value, dc0_input_mux, dc0_battery_mux;
    uint16_t dc0_selection;
    bool battery_enabled, battery_a00;
    uint8_t battery_selector, battery_value;
} MSM5xxxPmic;

uint32_t msm5xxx_pmic_adc(const MSM5xxxPmic *s, MSM5xxxPmicPort port,
                          unsigned mux);
uint8_t msm5xxx_pmic_a00_command(MSM5xxxPmic *s, uint16_t command);
uint8_t msm5xxx_pmic_boot_command(MSM5xxxPmic *s, unsigned channel,
                                  uint32_t command);
void msm5xxx_pmic_boot_reset(MSM5xxxPmic *s);
void msm5xxx_pmic_boot_key(MSM5xxxPmic *s);
#endif
