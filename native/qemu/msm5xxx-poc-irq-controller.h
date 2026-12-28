#ifndef MSM5XXX_POC_IRQ_CONTROLLER_H
#define MSM5XXX_POC_IRQ_CONTROLLER_H

#include <stdbool.h>
#include <stdint.h>

bool msm5xxx_poc_chip_irq_configured(void);
bool msm5xxx_poc_chip_irq_active(void);
void msm5xxx_poc_chip_irq_merge_legacy(void);
void msm5xxx_poc_chip_irq_set_level(unsigned bank, uint16_t mask, bool level);
void msm5xxx_poc_chip_irq_ma3_level(bool level);

#endif
