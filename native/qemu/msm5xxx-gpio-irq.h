/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef MSM5XXX_GPIO_IRQ_H
#define MSM5XXX_GPIO_IRQ_H

#include <stdbool.h>
#include <stdint.h>

/* Source-qualified GPIO edges latch a child independently of parent ACK. */
static inline uint32_t msm5xxx_gpio_irq_edge(uint32_t pending, uint32_t bit,
                                            bool old_level, bool new_level,
                                            uint32_t enable, uint32_t polarity)
{
    if (old_level != new_level && (enable & bit) &&
        !!(polarity & bit) == new_level) {
        pending |= bit;
    }
    return pending;
}

static inline uint32_t msm5xxx_gpio_irq_ack(uint32_t pending, uint32_t mask)
{
    return pending & ~mask;
}

#endif
