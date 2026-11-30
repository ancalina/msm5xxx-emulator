/* Optional MA hardware audio helper protocol. All wire integers are little endian. */
#ifndef MSM5XXX_MA_HW_PROTOCOL_H
#define MSM5XXX_MA_HW_PROTOCOL_H
#include <stdint.h>

#define MHW_RESPONSE UINT32_C(0x80000000)
#define MHW_MAX_MESSAGE 65536u
#define MHW_MAX_FRAMES 4096u
#define MHW_MAX_BATCH 256u
#define MHW_MAX_EVENTS 8192u
#define MHW_EVENT_BYTES 20u
#define MHW_WATCHDOG_MS 2000u

enum {
    MHW_INIT = 1, MHW_BATCH = 2, MHW_GENERATE = 3,
    MHW_RESET = 4, MHW_QUIT = 5
};
enum {
    MHW_OK = 0, MHW_ERR_PROTOCOL = 1, MHW_ERR_ARGUMENT = 2,
    MHW_ERR_DLL = 3, MHW_ERR_TIME = 4, MHW_ERR_FIFO = 5,
    MHW_ERR_QUEUE = 6, MHW_ERR_UNSUPPORTED = 7
};

static inline uint32_t mhw_get_u32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 |
           (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static inline uint64_t mhw_get_u64(const uint8_t *p)
{
    return (uint64_t)mhw_get_u32(p) | (uint64_t)mhw_get_u32(p + 4) << 32;
}

static inline void mhw_put_u32(uint8_t *p, uint32_t v)
{
    p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24;
}

static inline void mhw_put_u64(uint8_t *p, uint64_t v)
{
    mhw_put_u32(p, (uint32_t)v); mhw_put_u32(p + 4, (uint32_t)(v >> 32));
}

/* Avoid delta_ns * rate overflow. Returns zero on an unrepresentable frame. */
static inline int mhw_ns_frame(uint64_t delta_ns, uint32_t rate, uint64_t *frame)
{
    uint64_t seconds = delta_ns / UINT64_C(1000000000);
    uint64_t fraction = delta_ns % UINT64_C(1000000000) * rate /
                        UINT64_C(1000000000);
    if (!rate || seconds > (UINT64_MAX - fraction) / rate) {
        return 0;
    }
    *frame = seconds * rate + fraction;
    return 1;
}
#endif
