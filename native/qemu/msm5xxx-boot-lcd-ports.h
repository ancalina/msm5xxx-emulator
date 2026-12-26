/* Source-selected byte NAND LCD wiring; no device identity is supplied. */
#ifndef MSM5XXX_BOOT_LCD_PORTS_H
#define MSM5XXX_BOOT_LCD_PORTS_H
#include <stdbool.h>
#include <stdint.h>

static inline bool msm5xxx_boot_byte_lcd_valid(uint32_t data_port)
{
    return data_port == 0 || data_port == 0x30000100 ||
           data_port == 0x30000080;
}

static inline uint32_t msm5xxx_boot_byte_lcd_port(uint32_t data_port, bool data)
{
    return data_port ? (data ? data_port : 0x30000000) :
                       (data ? 0x28000100 : 0x28000000);
}
#endif
