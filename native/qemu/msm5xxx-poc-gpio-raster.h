#ifndef MSM5XXX_GPIO_RASTER_H
#define MSM5XXX_GPIO_RASTER_H

#include <stdbool.h>
#include <stdint.h>

typedef struct {
    bool selected;
    bool clock_high;
} MSM5xxxGPIO728Raster;

static inline void msm5xxx_gpio728_raster_reset(MSM5xxxGPIO728Raster *raster)
{
    raster->selected = false;
    raster->clock_high = false;
}

static inline bool msm5xxx_gpio728_raster_select(
    MSM5xxxGPIO728Raster *raster, bool selected, uint16_t *marker)
{
    if (raster->selected == selected) {
        return false;
    }
    raster->selected = selected;
    *marker = selected ? 0x8000 : 0x4000;
    return true;
}

static inline bool msm5xxx_gpio728_raster_clock(
    MSM5xxxGPIO728Raster *raster, bool clock_high, bool data_high,
    uint16_t *bit)
{
    bool rising = clock_high && !raster->clock_high;

    raster->clock_high = clock_high;
    if (!rising || !raster->selected) {
        return false;
    }
    *bit = data_high ? 1 : 0;
    return true;
}

#endif
