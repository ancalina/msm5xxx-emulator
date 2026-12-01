/* Exact Packed2Panel observer, independent of QEMU. GPL-2.0-or-later. */
#ifndef MSM5XXX_DISPLAY_PACKED2_H
#define MSM5XXX_DISPLAY_PACKED2_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MSM5XXX_PACKED2_PORT UINT32_C(0x02000000)
#define MSM5XXX_PACKED2_WIDTH 128u
#define MSM5XXX_PACKED2_HEIGHT 160u
#define MSM5XXX_PACKED2_RGB_BYTES (128u * 160u * 3u)
#define MSM5XXX_PACKED2_STATE_BYTES (336u + 2u * MSM5XXX_PACKED2_RGB_BYTES)

enum MSM5xxxPacked2Rejection {
    MSM5XXX_PACKED2_OK,
    MSM5XXX_PACKED2_UNSUPPORTED_TRANSFER,
    MSM5XXX_PACKED2_MALFORMED_PACKET,
    MSM5XXX_PACKED2_UNSUPPORTED_INITIALIZATION,
    MSM5XXX_PACKED2_UNSUPPORTED_DISPLAY_CONTROL,
    MSM5XXX_PACKED2_INVALID_PACKED_ADDRESS,
    MSM5XXX_PACKED2_UNQUALIFIED_PAGE_SEQUENCE,
    MSM5XXX_PACKED2_DATA_WITHOUT_ADDRESS,
    MSM5XXX_PACKED2_ROW_OVERFLOW,
    MSM5XXX_PACKED2_UNSUPPORTED_COMMAND,
    MSM5XXX_PACKED2_INCOMPLETE_FULL_PAGE
};

enum MSM5xxxPacked2Observation {
    MSM5XXX_PACKED2_AWAITING_INITIALIZATION,
    MSM5XXX_PACKED2_AWAITING_ORDERED_FULL_PAGES,
    MSM5XXX_PACKED2_COMPLETE_UPDATE
};

/* All state belongs to the caller. No global mutable state or QEMU types.
 * Python admission/geometry policy remains outside this observer. In
 * particular, sequence is the panel's sequence, not QemuDecoder.frame_sequence.
 * Use export/import for cross-process transfers, never memcpy this structure.
 */
typedef struct MSM5xxxPacked2State {
    uint64_t sequence;
    uint32_t port;
    uint32_t rejection;
    uint32_t observation;
    uint32_t init_mask;
    uint16_t write_mask;
    uint16_t words[128];
    uint16_t word_count;
    uint16_t committed;
    int16_t page;
    int16_t x;
    int8_t sleeping;
    int8_t display_enabled;
    uint8_t qualified;
    uint8_t preamble;
    uint8_t next_page;
    uint8_t packet_count;
    uint8_t packet[4];
    uint8_t base[MSM5XXX_PACKED2_RGB_BYTES];
    uint8_t frame[MSM5XXX_PACKED2_RGB_BYTES];
} MSM5xxxPacked2State;

bool msm5xxx_packed2_init(MSM5xxxPacked2State *s, uint32_t port);
MSM5xxxPacked2State *msm5xxx_packed2_new(uint32_t port);
void msm5xxx_packed2_free(MSM5xxxPacked2State *s);
/* Protocol reset intentionally retains frame and sequence, as Python does. */
void msm5xxx_packed2_reset(MSM5xxxPacked2State *s);
/* Returns false without changing anything for a foreign address. */
bool msm5xxx_packed2_write(MSM5xxxPacked2State *s, uint32_t address,
                          unsigned size, uint32_t value);
void msm5xxx_packed2_flush(MSM5xxxPacked2State *s);
/* Consume only a consecutive run of owned LCD_WRITE records. Stop BEFORE an
 * unknown kind or address. Return records consumed; trailing bytes are ignored.
 */
size_t msm5xxx_packed2_consume(MSM5xxxPacked2State *s,
                              const uint8_t *records, size_t bytes);
/* Passive trace observer: LCD_WRITE=1, TELEMETRY=2 (flush); others are ignored.
 * It is not permission to suppress non-display records in the transport.
 */
void msm5xxx_packed2_observe(MSM5xxxPacked2State *s,
                            const uint8_t *records, size_t bytes);
/* enabled is -1 (unknown), 0 (off), or 1 (on). The retained raw frame is never
 * cleared for sleep/off. snapshot_rgb returns the visible, possibly black frame.
 */
int msm5xxx_packed2_enabled(const MSM5xxxPacked2State *s);
void msm5xxx_packed2_snapshot_rgb(const MSM5xxxPacked2State *s, uint8_t *rgb);
/* Small LE status block: sequence:u64, qualified/rejection/observation:u32,
 * enabled:i32, port:u32, reserved:u32. Avoid exporting GRAM just for counters.
 */
void msm5xxx_packed2_status(const MSM5xxxPacked2State *s, uint8_t status[32]);
const uint8_t *msm5xxx_packed2_frame(const MSM5xxxPacked2State *s);
const char *msm5xxx_packed2_rejection_name(uint32_t rejection);
const char *msm5xxx_packed2_observation_name(uint32_t observation);
/* Versioned, canonical little-endian state. Import is atomic on validation
 * failure. Buffer length must equal STATE_BYTES, not sizeof(MSM5xxxPacked2State).
 */
bool msm5xxx_packed2_export(const MSM5xxxPacked2State *s,
                           uint8_t *buffer, size_t bytes);
bool msm5xxx_packed2_import(MSM5xxxPacked2State *s,
                           const uint8_t *buffer, size_t bytes);

#endif
