/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef MSM5XXX_MDOCPLUS_H
#define MSM5XXX_MDOCPLUS_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* DiskOnChip Millennium Plus register window (DoC_Mplus_* layout). */
#define MSM5XXX_MDOCPLUS_WINDOW UINT32_C(0x2000)
#define MSM5XXX_MDOCPLUS_PAGE_BYTES UINT32_C(528)
#define MSM5XXX_MDOCPLUS_PAGES_PER_BLOCK UINT32_C(32)
#define MSM5XXX_MDOCPLUS_BLOCK_BYTES \
    (MSM5XXX_MDOCPLUS_PAGE_BYTES * MSM5XXX_MDOCPLUS_PAGES_PER_BLOCK)
/* shortcut: one 16 MiB floor (ChipID 0x41, 512+16 pages); add floors and
 * capacities when another image's probe needs them. */
#define MSM5XXX_MDOCPLUS_PAGES UINT32_C(32768)
#define MSM5XXX_MDOCPLUS_RAW_BYTES \
    ((size_t)MSM5XXX_MDOCPLUS_PAGES * MSM5XXX_MDOCPLUS_PAGE_BYTES)

/*
 * The caller owns the interleaved main/OOB array. Program and erase stage
 * their result; the caller persists it and then calls complete(). Until
 * then the array is unchanged, and a failed persist reports NAND status FAIL
 * instead of altering stored contents.
 */
typedef struct {
    uint8_t *raw;
    uint8_t regs[MSM5XXX_MDOCPLUS_WINDOW];
    uint8_t staged[MSM5XXX_MDOCPLUS_BLOCK_BYTES];
    uint8_t page_buffer[MSM5XXX_MDOCPLUS_PAGE_BYTES];
    size_t pending_offset;
    size_t pending_length;
    uint32_t page;
    uint32_t column;
    uint32_t in_pos;
    uint32_t out_page;
    uint32_t out_pos;
    uint8_t toggle;
    uint8_t command;
    uint8_t pointer;
    uint8_t address_cycles;
    uint8_t output;
    bool program_input;
    bool failed;
} MSM5xxxMDocPlus;

void msm5xxx_mdocplus_init(MSM5xxxMDocPlus *d, uint8_t *raw);
void msm5xxx_mdocplus_reset(MSM5xxxMDocPlus *d);
uint8_t msm5xxx_mdocplus_read(MSM5xxxMDocPlus *d, uint32_t offset);
void msm5xxx_mdocplus_write(MSM5xxxMDocPlus *d, uint32_t offset, uint8_t value);
bool msm5xxx_mdocplus_pending(const MSM5xxxMDocPlus *d, size_t *offset,
                              size_t *length);
void msm5xxx_mdocplus_complete(MSM5xxxMDocPlus *d, bool persisted);
#endif
