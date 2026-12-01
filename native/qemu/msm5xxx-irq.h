#ifndef MSM5XXX_IRQ_H
#define MSM5XXX_IRQ_H
#include <stdbool.h>
#include <stdint.h>

/* Register layouts established by the family handler signatures.
 * shortcut: producers supply latched pending; add physical level re-latching
 * when source wiring and event ordering are verified.
 */
bool msm5xxx_irq_layout(uint32_t status, unsigned banks, unsigned *enable);
bool msm5xxx_irq_level(uint32_t status, unsigned banks,
                       const uint8_t *registers, const uint16_t *pending,
                       bool fiq);
bool msm5xxx_irq_ack_byte(uint16_t *pending, unsigned banks,
                           unsigned offset, uint8_t value);
#endif
