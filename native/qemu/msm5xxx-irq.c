#include "msm5xxx-irq.h"

bool msm5xxx_irq_layout(uint32_t status, unsigned banks, unsigned *enable)
{
    if (status == 0x03000620 && banks == 2) {
        *enable = 8;
    } else if ((status == 0x03000c80 && (banks == 2 || banks == 3)) ||
               (status == 0x03000fb0 && banks == 2)) {
        *enable = 0x14;
    } else {
        return false;
    }
    return true;
}

bool msm5xxx_irq_level(uint32_t status, unsigned banks,
                       const uint8_t *registers, const uint16_t *pending,
                       bool fiq)
{
    unsigned enable;
    if (!msm5xxx_irq_layout(status, banks, &enable)) {
        return false;
    }
    if (fiq) {
        /* shortcut: later-family FIQ decode unknown, extend with verified evidence. */
        if (status != 0x03000620) {
            return false;
        }
        enable = 0x18;
    }
    for (unsigned bank = 0; bank < banks; bank++) {
        unsigned offset = bank == 2 ? 0x44 : enable + bank * 4;
        uint16_t mask = registers[offset] | ((uint16_t)registers[offset + 1] << 8);
        if (mask & pending[bank]) {
            return true;
        }
    }
    return false;
}

bool msm5xxx_irq_ack_byte(uint16_t *pending, unsigned banks,
                           unsigned offset, uint8_t value)
{
    static const unsigned clear[] = {0, 4, 0x4c};
    if (banks > 3) {
        return false;
    }
    for (unsigned bank = 0; bank < banks; bank++) {
        if (offset >= clear[bank] && offset < clear[bank] + 2) {
            pending[bank] &= ~((uint16_t)value << ((offset - clear[bank]) * 8));
            return true;
        }
    }
    return false;
}
