/*
 * M-Systems DiskOnChip Millennium Plus: register window and 512+16 byte
 * page NAND array. Register offsets follow the public DoC_Mplus_* layout.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "msm5xxx-mdocplus.h"
#include <string.h>

enum {
    R_DATA_START = 0x0800,
    R_DATA_END = 0x1000,
    R_CHIPID = 0x1000,
    R_NOP = 0x1002,
    R_DEVSEL = 0x1008,
    R_FLASHCTL = 0x1020,
    R_FLASHCMD = 0x1024,
    R_FLASHADDR = 0x1026,
    R_DATA0 = 0x1028,
    R_DATA1 = 0x1029,
    R_RDPIPE = 0x102a,
    R_LASTRD = 0x102c,
    R_LASTRD1 = 0x102d,
    R_SYN0 = 0x1040,
    R_SYN5 = 0x1045,
    R_ECCCONF = 0x1046,
    R_DLSTAT = 0x1074,
    R_POWER = 0x1fff,
};

enum {
    OUT_NONE,
    OUT_ARRAY,
    OUT_ID,
    OUT_STATUS,
};

#define PAGE_MAIN 512u
#define CHIP_ID 0x41u
#define STATUS_READY 0xc0u
#define STATUS_FAIL 0x01u

/* Toshiba 128 Mbit 512+16 byte page part behind the controller. */
static const uint8_t nand_id[4] = { 0x98, 0x73, 0xa5, 0xa5 };

static uint32_t pointer_base(const MSM5xxxMDocPlus *d)
{
    if (d->pointer == 0x01) {
        return 256;
    }
    if (d->pointer == 0x50) {
        return PAGE_MAIN;
    }
    return 0;
}

static uint8_t next_out(MSM5xxxMDocPlus *d)
{
    uint8_t value = 0xff;

    switch (d->output) {
    case OUT_ID:
        value = nand_id[d->out_pos & 3];
        d->out_pos++;
        break;
    case OUT_STATUS:
        value = STATUS_READY | (d->failed ? STATUS_FAIL : 0);
        break;
    case OUT_ARRAY:
        if (d->out_page < MSM5XXX_MDOCPLUS_PAGES) {
            value = d->raw[(size_t)d->out_page * MSM5XXX_MDOCPLUS_PAGE_BYTES +
                           d->out_pos];
        }
        d->out_pos++;
        if (d->out_pos >= MSM5XXX_MDOCPLUS_PAGE_BYTES) {
            d->out_pos = d->pointer == 0x50 ? PAGE_MAIN : 0;
            d->out_page++;
        }
        break;
    default:
        break;
    }
    return value;
}

static void start_read(MSM5xxxMDocPlus *d)
{
    d->output = OUT_ARRAY;
    d->out_page = d->page;
    d->out_pos = d->column + pointer_base(d);
    if (d->out_pos >= MSM5XXX_MDOCPLUS_PAGE_BYTES) {
        d->out_pos = MSM5XXX_MDOCPLUS_PAGE_BYTES - 1;
    }
}

static void stage(MSM5xxxMDocPlus *d, size_t offset, size_t length)
{
    d->pending_offset = offset;
    d->pending_length = length;
}

static void program_page(MSM5xxxMDocPlus *d)
{
    size_t base = (size_t)d->page * MSM5XXX_MDOCPLUS_PAGE_BYTES;
    uint32_t i;

    if (d->page >= MSM5XXX_MDOCPLUS_PAGES) {
        d->failed = true;
        return;
    }
    for (i = 0; i < MSM5XXX_MDOCPLUS_PAGE_BYTES; i++) {
        d->staged[i] = d->raw[base + i] & d->page_buffer[i];
    }
    stage(d, base, MSM5XXX_MDOCPLUS_PAGE_BYTES);
}

static void erase_block(MSM5xxxMDocPlus *d)
{
    uint32_t first = d->page & ~(MSM5XXX_MDOCPLUS_PAGES_PER_BLOCK - 1);

    if (first >= MSM5XXX_MDOCPLUS_PAGES) {
        d->failed = true;
        return;
    }
    memset(d->staged, 0xff, MSM5XXX_MDOCPLUS_BLOCK_BYTES);
    stage(d, (size_t)first * MSM5XXX_MDOCPLUS_PAGE_BYTES,
          MSM5XXX_MDOCPLUS_BLOCK_BYTES);
}

static void flash_command(MSM5xxxMDocPlus *d, uint8_t command)
{
    /* Erase confirm only acts right after an addressed erase setup; a stray 0xd0 is ignored. */
    bool erase_ready = d->command == 0x60 && d->address_cycles > 0;

    d->command = command;
    d->address_cycles = 0;
    switch (command) {
    case 0x00:
    case 0x01:
    case 0x50:
        d->pointer = command;
        d->column = 0;
        break;
    case 0x80:
        d->program_input = true;
        d->failed = false;
        memset(d->page_buffer, 0xff, sizeof(d->page_buffer));
        d->column = 0;
        break;
    case 0x10:
        if (d->program_input) {
            program_page(d);
        }
        d->program_input = false;
        d->pointer = 0x00;
        break;
    case 0x60:
        d->page = 0;
        d->failed = false;
        break;
    case 0xd0:
        if (erase_ready) {
            erase_block(d);
        }
        break;
    case 0x70:
        d->output = OUT_STATUS;
        break;
    case 0x90:
        d->output = OUT_ID;
        d->out_pos = 0;
        break;
    case 0xff:
        d->program_input = false;
        d->pointer = 0x00;
        d->output = OUT_NONE;
        break;
    default:
        break;
    }
}

static void flash_address(MSM5xxxMDocPlus *d, uint8_t value)
{
    unsigned cycle = d->address_cycles;

    if (d->address_cycles < UINT8_MAX) {
        d->address_cycles++;
    }
    if (d->command == 0x60) {
        if (cycle == 0) {
            d->page = value;
        } else if (cycle == 1) {
            d->page |= (uint32_t)value << 8;
        } else if (cycle == 2) {
            d->page |= (uint32_t)(value & 0x0f) << 16;
        }
        return;
    }
    if (d->command == 0x90) {
        d->output = OUT_ID;
        d->out_pos = 0;
        return;
    }
    if (cycle == 0) {
        d->column = value;
        d->in_pos = value + pointer_base(d);
    } else if (cycle == 1) {
        d->page = value;
    } else if (cycle == 2 || cycle == 3) {
        if (cycle == 2) {
            d->page |= (uint32_t)value << 8;
        } else {
            d->page |= (uint32_t)(value & 0x0f) << 16;
        }
        if (!d->program_input) {
            start_read(d);
        }
    }
}

static void data_in(MSM5xxxMDocPlus *d, uint8_t value)
{
    if (d->program_input && d->in_pos < MSM5XXX_MDOCPLUS_PAGE_BYTES) {
        d->page_buffer[d->in_pos] = value;
        d->in_pos++;
    }
}

void msm5xxx_mdocplus_reset(MSM5xxxMDocPlus *d)
{
    uint8_t *raw = d->raw;

    memset(d, 0, sizeof(*d));
    d->raw = raw;
}

void msm5xxx_mdocplus_init(MSM5xxxMDocPlus *d, uint8_t *raw)
{
    d->raw = raw;
    msm5xxx_mdocplus_reset(d);
}

uint8_t msm5xxx_mdocplus_read(MSM5xxxMDocPlus *d, uint32_t offset)
{
    offset &= MSM5XXX_MDOCPLUS_WINDOW - 1;
    if (offset >= R_DATA_START && offset < R_DATA_END) {
        return next_out(d);
    }
    if (offset >= R_SYN0 && offset <= R_SYN5) {
        /* Stored pages are never corrupted, so ECC syndromes stay zero. */
        return 0;
    }
    switch (offset) {
    case R_CHIPID:
        /* Only floor 0 is populated. */
        return d->regs[R_DEVSEL] & 3 ? 0xff : CHIP_ID;
    case R_FLASHCTL:
        return STATUS_READY | (d->regs[R_FLASHCTL] & 0x3f);
    case R_ECCCONF:
        if (!(d->regs[R_DEVSEL] & 3)) {
            d->toggle ^= 0x04;
        }
        return (d->regs[R_ECCCONF] & ~0x84) | d->toggle;
    case R_RDPIPE:
    case R_RDPIPE + 1:
    case R_DLSTAT:
    case R_POWER:
    case R_NOP:
        return 0;
    case R_LASTRD:
    case R_LASTRD1:
    case R_DATA0:
    case R_DATA1:
        return next_out(d);
    default:
        return d->regs[offset];
    }
}

void msm5xxx_mdocplus_write(MSM5xxxMDocPlus *d, uint32_t offset, uint8_t value)
{
    offset &= MSM5XXX_MDOCPLUS_WINDOW - 1;
    if (offset >= R_DATA_START && offset < R_DATA_END) {
        data_in(d, value);
        return;
    }
    d->regs[offset] = value;
    switch (offset) {
    case R_FLASHCMD:
        flash_command(d, value);
        break;
    case R_FLASHADDR:
        flash_address(d, value);
        break;
    case R_DATA0:
    case R_DATA1:
        data_in(d, value);
        break;
    default:
        break;
    }
}

bool msm5xxx_mdocplus_pending(const MSM5xxxMDocPlus *d, size_t *offset,
                              size_t *length)
{
    *offset = d->pending_offset;
    *length = d->pending_length;
    return d->pending_length != 0;
}

void msm5xxx_mdocplus_complete(MSM5xxxMDocPlus *d, bool persisted)
{
    if (persisted) {
        memcpy(d->raw + d->pending_offset, d->staged, d->pending_length);
    } else {
        d->failed = true;
    }
    d->pending_length = 0;
}
