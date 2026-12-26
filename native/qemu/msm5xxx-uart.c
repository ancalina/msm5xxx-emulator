/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "msm5xxx-uart.h"
#include <string.h>

/* Register contract: Linux drivers/tty/serial/msm_serial.c.
 * shortcut: legacy FIFO depth is bounded at 64 as in that driver; upgrade
 * after a supplied older-silicon burst consumer establishes another depth. */
static uint8_t uart_isr(const MSM5xxxUART *s)
{
    return (s->tx_enabled && s->tx_count <= s->tfwr ? 1 : 0) |
           (s->rx_enabled && s->rx_count && s->rx_stale ? 8 : 0) |
           (s->rx_enabled && s->rx_count > s->rfwr ? 0x10 : 0);
}

uint64_t msm5xxx_uart_character_ns(const MSM5xxxUART *s)
{
    static const unsigned dividers[16] = {
        1536, 768, 384, 192, 96, 48, 32, 24, 16, 12, 8, 6, 4, 3, 2, 1
    };
    unsigned half_bits;
    /* AOSP arch_msm7k/uart.c and msm_serial_debugger.c set CSR ff for
     * 115200 with these TCXO and TCXO/4 tuples, respectively.
     * shortcut: unknown clock tuples use 86806 ns per character; upgrade
     * when another oscillator/divider tuple has an established output rate. */
    if (s->clock[0] != 0xc0 ||
        !((s->clock[1] == 0xaf && s->clock[2] == 0x80 && s->clock[3] == 0x19) ||
          (s->clock[1] == 0xb2 && s->clock[2] == 0x7d && s->clock[3] == 0x1c))) {
        return 86806;
    }
    half_bits = 2 * (1 + 5 + ((s->mr2 >> 4) & 3) +
                     ((s->mr2 & 3) != 0)) + 1 + ((s->mr2 >> 2) & 3);
    return ((uint64_t)half_bits * dividers[s->csr & 15] * 1000000000 + 230399) / 230400;
}

void msm5xxx_uart_reset(MSM5xxxUART *s)
{
    memset(s, 0, sizeof(*s));
}

void msm5xxx_uart_receive(MSM5xxxUART *s, uint8_t value)
{
    if (!s->rx_enabled) {
        return;
    }
    if (s->rx_count == MSM5XXX_UART_FIFO_SIZE) {
        s->overrun = true;
        return;
    }
    s->rx[(s->rx_head + s->rx_count) % MSM5XXX_UART_FIFO_SIZE] = value;
    s->rx_count++;
}

static void uart_start_character(MSM5xxxUART *s, uint64_t period)
{
    if (!s->tx_busy && s->tx_count) {
        s->tx_shift = s->tx[s->tx_head];
        s->tx_head = (s->tx_head + 1) % MSM5XXX_UART_FIFO_SIZE;
        s->tx_count--;
        s->tx_busy = true;
        s->remaining_ns = period;
    }
}

void msm5xxx_uart_advance(MSM5xxxUART *s, uint64_t elapsed_ns)
{
    uint64_t period = msm5xxx_uart_character_ns(s);
    /* CTS is disconnected; hardware flow control must not invent an input. */
    if (!s->tx_enabled || (s->mr1 & 0x40) || !period) {
        return;
    }
    uart_start_character(s, period);
    while (s->tx_busy && elapsed_ns >= s->remaining_ns) {
        elapsed_ns -= s->remaining_ns;
        s->tx_busy = false;
        s->remaining_ns = 0;
        uart_start_character(s, period);
    }
    if (s->tx_busy) {
        s->remaining_ns -= elapsed_ns;
    }
}

bool msm5xxx_uart_irq(const MSM5xxxUART *s)
{
    return (uart_isr(s) & s->imr) != 0;
}

bool msm5xxx_uart_read(MSM5xxxUART *s, unsigned offset, uint16_t *value)
{
    switch (offset) {
    case 0: *value = s->mr1; break;
    case 4: *value = s->mr2; break;
    case 8:
        *value = (s->rx_count ? 1 : 0) |
                 (s->rx_count == MSM5XXX_UART_FIFO_SIZE ? 2 : 0) |
                 (s->tx_enabled && s->tx_count < MSM5XXX_UART_FIFO_SIZE ? 4 : 0) |
                 (!s->tx_count && !s->tx_busy ? 8 : 0) | (s->overrun ? 0x10 : 0);
        break;
    case 12:
        *value = 0;
        if (s->rx_count) {
            *value = s->rx[s->rx_head];
            s->rx_head = (s->rx_head + 1) % MSM5XXX_UART_FIFO_SIZE;
            if (!--s->rx_count) {
                s->rx_stale = false;
            }
        }
        break;
    case 16: *value = uart_isr(s) & s->imr; break;
    case 20: *value = uart_isr(s); break;
    case 24: *value = s->ipr; break;
    case 28: *value = s->tfwr; break;
    case 32: *value = s->rfwr; break;
    case 36: *value = s->hcr; break;
    case 40: case 44: case 48: case 52:
        *value = s->clock[(offset - 40) / 4]; break;
    default: return false;
    }
    return true;
}

bool msm5xxx_uart_write(MSM5xxxUART *s, unsigned offset, uint16_t value)
{
    if (offset != 0 && offset != 24 && offset != 28 && offset != 32 &&
        offset != 36 && value > 255) {
        return false;
    }
    switch (offset) {
    case 0: s->mr1 = value; break;
    case 4: s->mr2 = value; break;
    case 8: s->csr = value; break;
    case 12:
        if (!s->tx_enabled || s->tx_count == MSM5XXX_UART_FIFO_SIZE || value > 255) {
            return false;
        }
        s->tx[(s->tx_head + s->tx_count) % MSM5XXX_UART_FIFO_SIZE] = value;
        s->tx_count++;
        break;
    case 16:
        if (value > 255 || (value & 3) == 3 || (value & 12) == 12) {
            return false;
        }
        switch (value & 0xf0) {
        /* Reset the receive timeout independently of the FIFO. */
        case 0: case 0x40: case 0x70: case 0x80: case 0xd0: case 0xe0: break;
        case 0x10:
            s->rx_head = s->rx_count = 0;
            s->rx_stale = false;
            break;
        case 0x90: case 0xc0: s->rx_stale = false; break;
        case 0x20:
            s->tx_head = s->tx_count = 0;
            s->tx_busy = false;
            s->remaining_ns = 0;
            break;
        case 0x30: s->overrun = false; break;
        default: return false;
        }
        if (value & 1) s->rx_enabled = true;
        if (value & 2) s->rx_enabled = false;
        if (value & 4) s->tx_enabled = true;
        if (value & 8) s->tx_enabled = false;
        break;
    case 20: s->imr = value; break;
    case 24: s->ipr = value; break;
    case 28: s->tfwr = value; break;
    case 32: s->rfwr = value; break;
    case 36: s->hcr = value; break;
    case 40: case 44: case 48: case 52:
        s->clock[(offset - 40) / 4] = value; break;
    default: return false;
    }
    return true;
}
