/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "msm5xxx-poc-internal.h"

/*
 * Latch only the identified lanes in the original backing store, including
 * across warm reset. Leave holes, pause and input status to existing owners.
 * shortcut: timing is stored, not charged, until bus-cycle counts are known.
 */
#define EBI_REG(page, off, width) \
    { .window_base = page, .offset = off, .size = width, .name = "ebi." #off }

static const MSM5xxxPOCBankRangeDesc ebi_word[] = {
    EBI_REG(0x0a000000, 0x40, 2),
    EBI_REG(0x0a000000, 0xa0, 4),
    EBI_REG(0x0a000000, 0xa4, 4),
    EBI_REG(0x0a000000, 0xa8, 4),
    EBI_REG(0x0a000000, 0xb0, 4),
    EBI_REG(0x0a000000, 0xb4, 4),
    EBI_REG(0x0a000000, 0xb8, 1),
    EBI_REG(0x0a000000, 0xd0, 4),
    EBI_REG(0x0a000000, 0xd4, 4),
    EBI_REG(0x0a000000, 0xd8, 4),
    EBI_REG(0x0a000000, 0xdc, 4),
    EBI_REG(0x0a000000, 0xe0, 4),
    EBI_REG(0x0a000000, 0xe4, 4),
    EBI_REG(0x0a000000, 0xe8, 4),
};

static const MSM5xxxPOCBankRangeDesc ebi_asb[] = {
    EBI_REG(MSM5XXX_POC_BOOTSTRAP_BASE, 0x80, 2),
    EBI_REG(MSM5XXX_POC_BOOTSTRAP_BASE, 0x84, 2),
    EBI_REG(MSM5XXX_POC_BOOTSTRAP_BASE, 0x88, 2),
    EBI_REG(MSM5XXX_POC_BOOTSTRAP_BASE, 0x8c, 2),
    EBI_REG(MSM5XXX_POC_BOOTSTRAP_BASE, 0x90, 2),
    EBI_REG(MSM5XXX_POC_BOOTSTRAP_BASE, 0x94, 2),
    EBI_REG(MSM5XXX_POC_BOOTSTRAP_BASE, 0x98, 2),
    EBI_REG(MSM5XXX_POC_BOOTSTRAP_BASE, 0x9c, 2),
    EBI_REG(MSM5XXX_POC_BOOTSTRAP_BASE, 0xa0, 2),
    EBI_REG(MSM5XXX_POC_BOOTSTRAP_BASE, 0xa4, 1),
};

static void ebi_init(MSM5xxxPOCMachineState *s)
{
    const MSM5xxxPOCChipLayout *layout = s->chip_layout;

    if (s->external_cs0a_enabled) {
        for (unsigned i = 0; i < ARRAY_SIZE(ebi_word); i++) {
            msm5xxx_poc_bank_register(s, &ebi_word[i]);
        }
    } else if (layout && layout->uart.base == 0x030007ac &&
               layout->timer.base == 0x04800020 &&
               (layout->irq.base == 0x03000620 || layout->irq.base == 0x03000fb0)) {
        for (unsigned i = 0; i < ARRAY_SIZE(ebi_asb); i++) {
            if (ebi_asb[i].offset != 0xa4 || layout->irq.base == 0x03000620) {
                msm5xxx_poc_bank_register(s, &ebi_asb[i]);
            }
        }
    }
}

static MSM5xxxPOCBlock ebi_block = {
    .name = "ebi",
    .init = ebi_init,
};
MSM5XXX_POC_BLOCK(ebi_block)
