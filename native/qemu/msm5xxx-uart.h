/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef MSM5XXX_UART_H
#define MSM5XXX_UART_H
#include <stdbool.h>
#include <stdint.h>

#define MSM5XXX_UART_FIFO_SIZE 64

typedef struct MSM5xxxUART {
    uint16_t mr1, ipr, tfwr, rfwr, hcr;
    uint8_t mr2, csr, imr, clock[4], tx_shift;
    uint8_t rx[MSM5XXX_UART_FIFO_SIZE], tx[MSM5XXX_UART_FIFO_SIZE];
    unsigned rx_head, rx_count, tx_head, tx_count;
    bool rx_enabled, tx_enabled, overrun, tx_busy, rx_stale;
    uint64_t remaining_ns;
} MSM5xxxUART;

void msm5xxx_uart_reset(MSM5xxxUART *s);
bool msm5xxx_uart_read(MSM5xxxUART *s, unsigned offset, uint16_t *value);
bool msm5xxx_uart_write(MSM5xxxUART *s, unsigned offset, uint16_t value);
void msm5xxx_uart_receive(MSM5xxxUART *s, uint8_t value);
uint64_t msm5xxx_uart_character_ns(const MSM5xxxUART *s);
void msm5xxx_uart_advance(MSM5xxxUART *s, uint64_t elapsed_ns);
bool msm5xxx_uart_irq(const MSM5xxxUART *s);
#endif
