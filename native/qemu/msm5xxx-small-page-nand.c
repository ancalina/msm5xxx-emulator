/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "msm5xxx-small-page-nand.h"
#include <string.h>

static bool reject(MSM5xxxSmallPageNand *d, MSM5xxxNandReason why)
{
    if (d != NULL) { d->reason = why; }
    return false;
}

bool msm5xxx_nand_trusted(const MSM5xxxSmallPageNand *d)
{
    return d != NULL && d->initialized && d->trusted;
}

void msm5xxx_nand_invalidate(MSM5xxxSmallPageNand *d)
{
    if (d != NULL) {
        d->trusted = false;
        d->pending = MSM5XXX_NAND_PENDING_NONE;
        d->reason = MSM5XXX_NAND_UNTRUSTED;
    }
}

bool msm5xxx_nand_ready(const MSM5xxxSmallPageNand *d)
{
    return msm5xxx_nand_trusted(d) && d->pending == MSM5XXX_NAND_PENDING_NONE;
}

static bool power_of_two_u32(uint32_t v)
{
    return v != 0 && (v & (v - 1)) == 0;
}

bool msm5xxx_nand_init_part(MSM5xxxSmallPageNand *d, uint8_t *raw, size_t size,
                            const MSM5xxxNandPartConfig *cfg, uint64_t now)
{
    MSM5xxxSmallPageNand fresh;
    uint32_t page_bytes;
    uint64_t max_pages;
    if (d == NULL || raw == NULL || cfg == NULL ||
        cfg->page_size < 256 || cfg->page_size > 4096 ||
        !power_of_two_u32(cfg->page_size) ||
        cfg->spare_size == 0 || cfg->spare_size > 256 ||
        cfg->page_size + cfg->spare_size > MSM5XXX_NAND_MAX_PAGE_BYTES ||
        !power_of_two_u32(cfg->pages_per_block) ||
        (cfg->bus_width != 1 && cfg->bus_width != 2) ||
        (cfg->row_cycles != 2 && cfg->row_cycles != 3) ||
        cfg->id_len > MSM5XXX_NAND_MAX_ID_BYTES ||
        cfg->timings.read_ns == 0 || cfg->timings.program_ns == 0 ||
        cfg->timings.erase_ns == 0 || cfg->timings.reset_ns == 0) {
        return false;
    }
    page_bytes = cfg->page_size + cfg->spare_size;
    max_pages = UINT64_C(1) << (cfg->row_cycles * 8U);
    if (cfg->pages == 0 || (uint64_t)cfg->pages > max_pages ||
        cfg->pages % cfg->pages_per_block != 0 ||
        size / page_bytes != cfg->pages || (size_t)cfg->pages * page_bytes != size) {
        return false;
    }
    memset(&fresh, 0, sizeof(fresh));
    fresh.raw = raw;
    fresh.raw_size = size;
    fresh.page_size = cfg->page_size;
    fresh.spare_size = cfg->spare_size;
    fresh.page_bytes = page_bytes;
    fresh.pages_per_block = cfg->pages_per_block;
    fresh.pages = cfg->pages;
    fresh.bus_width = cfg->bus_width;
    fresh.row_cycles = cfg->row_cycles;
    fresh.timings = cfg->timings;
    fresh.now_ns = now;
    fresh.writable = cfg->writable;
    fresh.allow_area_b = cfg->allow_area_b && cfg->bus_width == 1;
    fresh.allow_implicit_pointer = cfg->allow_implicit_pointer;
    fresh.idle_reset_ready = cfg->idle_reset_ready;
    fresh.id_len = cfg->id_len;
    if (cfg->id_len) {
        memcpy(fresh.id, cfg->id, cfg->id_len);
    }
    fresh.trusted = true;
    fresh.initialized = true;
    *d = fresh;
    return true;
}

bool msm5xxx_nand_init(MSM5xxxSmallPageNand *d, uint8_t *raw, size_t size,
                       const MSM5xxxNandTimings *t, bool writable, uint64_t now)
{
    MSM5xxxNandPartConfig cfg;
    if (t == NULL) {
        return false;
    }
    memset(&cfg, 0, sizeof(cfg));
    cfg.page_size = 512;
    cfg.spare_size = 16;
    cfg.pages_per_block = 32;
    cfg.pages = MSM5XXX_NAND_PAGES;
    cfg.bus_width = 2;
    cfg.row_cycles = 2;
    cfg.timings = *t;
    cfg.writable = writable;
    return msm5xxx_nand_init_part(d, raw, size, &cfg, now);
}

bool msm5xxx_nand_advance(MSM5xxxSmallPageNand *d, uint64_t now)
{
    size_t base;
    uint32_t block_row;
    unsigned i;
    if (d == NULL || !d->initialized) { return reject(d, MSM5XXX_NAND_ARGUMENT); }
    if (!d->trusted) { return reject(d, MSM5XXX_NAND_UNTRUSTED); }
    if (now < d->now_ns) { return reject(d, MSM5XXX_NAND_TIME); }
    d->now_ns = now;
    if (d->pending != MSM5XXX_NAND_PENDING_NONE && now >= d->deadline_ns) {
        base = (size_t)d->row * d->page_bytes;
        switch (d->pending) {
        case MSM5XXX_NAND_PENDING_PROGRAM:
            for (i = 0; i < d->program_count; i++) {
                d->raw[base + d->program_start + i] &= d->staged[d->program_start + i];
            }
            d->last_mutation_offset = base;
            d->last_mutation_length = d->page_bytes;
            d->mutation_generation++;
            break;
        case MSM5XXX_NAND_PENDING_ERASE:
            block_row = d->row - (d->row % d->pages_per_block);
            base = (size_t)block_row * d->page_bytes;
            memset(d->raw + base, 0xff, (size_t)d->pages_per_block * d->page_bytes);
            d->last_mutation_offset = base;
            d->last_mutation_length = (size_t)d->pages_per_block * d->page_bytes;
            d->mutation_generation++;
            break;
        case MSM5XXX_NAND_PENDING_READ:
        case MSM5XXX_NAND_PENDING_RESET:
        case MSM5XXX_NAND_PENDING_NONE:
            break;
        }
        d->pending = MSM5XXX_NAND_PENDING_NONE;
    }
    d->reason = MSM5XXX_NAND_OK;
    return true;
}

static bool can_schedule(MSM5xxxSmallPageNand *d, uint64_t period)
{
    return period <= UINT64_MAX - d->now_ns || reject(d, MSM5XXX_NAND_OVERFLOW);
}

static void schedule(MSM5xxxSmallPageNand *d, MSM5xxxNandPending p, uint64_t period)
{
    d->pending = p;
    d->deadline_ns = d->now_ns + period;
}

static void clear_parser(MSM5xxxSmallPageNand *d)
{
    d->address_count = 0;
    d->program_count = 0;
    d->cursor = 0;
    d->mode = MSM5XXX_NAND_IDLE;
}

bool msm5xxx_nand_command(MSM5xxxSmallPageNand *d, uint8_t command,
                          unsigned width, uint64_t now)
{
    uint64_t period;
    if (!msm5xxx_nand_advance(d, now)) { return false; }
    if (width != 1) { return reject(d, MSM5XXX_NAND_WIDTH); }
    if (d->pending != MSM5XXX_NAND_PENDING_NONE) {
        if (command == 0x70) { d->mode = MSM5XXX_NAND_STATUS; return true; }
        if (command != 0xff) { return reject(d, MSM5XXX_NAND_BUSY); }
        if (d->pending == MSM5XXX_NAND_PENDING_PROGRAM ||
            d->pending == MSM5XXX_NAND_PENDING_ERASE) {
            d->trusted = false;
            d->pending = MSM5XXX_NAND_PENDING_NONE;
            clear_parser(d);
            return reject(d, MSM5XXX_NAND_RESET_INTERRUPTED_MUTATION);
        }
        if (d->pending == MSM5XXX_NAND_PENDING_RESET) {
            return reject(d, MSM5XXX_NAND_BUSY);
        }
        /* A read may be aborted without modifying storage. */
    }
    switch (command) {
    case 0xff:
        if (d->pending == MSM5XXX_NAND_PENDING_NONE && d->idle_reset_ready) {
            clear_parser(d);
            d->area = 0;
            d->spare = false;
            d->pointer_selected = false;
            d->failed = false;
            return true;
        }
        period = d->timings.reset_ns;
        if (d->pending == MSM5XXX_NAND_PENDING_NONE && d->timings.idle_reset_ns != 0) {
            period = d->timings.idle_reset_ns;
        }
        if (!can_schedule(d, period)) { return false; }
        clear_parser(d);
        d->area = 0;
        d->spare = false;
        d->pointer_selected = false;
        d->failed = false;
        schedule(d, MSM5XXX_NAND_PENDING_RESET, period);
        return true;
    case 0x70:
        d->mode = MSM5XXX_NAND_STATUS;
        return true;
    case 0x00:
    case 0x50:
        clear_parser(d);
        d->mode = MSM5XXX_NAND_READ_ADDRESS;
        d->area = command == 0x50 ? 2 : 0;
        d->spare = command == 0x50;
        d->pointer_selected = true;
        return true;
    case 0x01:
        if (!d->allow_area_b) {
            return reject(d, MSM5XXX_NAND_UNSUPPORTED);
        }
        clear_parser(d);
        d->mode = MSM5XXX_NAND_READ_ADDRESS;
        d->area = 1;
        d->spare = false;
        d->pointer_selected = true;
        return true;
    case 0x80:
        if ((!d->pointer_selected && !d->allow_implicit_pointer) ||
            (d->pointer_selected &&
             !((d->mode == MSM5XXX_NAND_READ_ADDRESS && d->address_count == 0) ||
               d->mode == MSM5XXX_NAND_READ_DATA || d->mode == MSM5XXX_NAND_STATUS))) {
            return reject(d, MSM5XXX_NAND_SEQUENCE);
        }
        clear_parser(d);
        d->mode = MSM5XXX_NAND_PROGRAM_ADDRESS;
        memset(d->staged, 0xff, d->page_bytes);
        return true;
    case 0x10:
        if (d->mode != MSM5XXX_NAND_PROGRAM_DATA || d->program_count == 0) {
            return reject(d, MSM5XXX_NAND_SEQUENCE);
        }
        if (!d->writable) {
            d->failed = true;
            d->mode = MSM5XXX_NAND_STATUS;
            return reject(d, MSM5XXX_NAND_WRITE_PROTECTED);
        }
        if (d->mutation_generation == UINT64_MAX) { return reject(d, MSM5XXX_NAND_OVERFLOW); }
        period = d->timings.program_ns;
        if (!can_schedule(d, period)) { return false; }
        d->failed = false;
        d->mode = MSM5XXX_NAND_STATUS;
        schedule(d, MSM5XXX_NAND_PENDING_PROGRAM, period);
        return true;
    case 0x60:
        clear_parser(d);
        d->mode = MSM5XXX_NAND_ERASE_ADDRESS;
        return true;
    case 0xd0:
        if (d->mode != MSM5XXX_NAND_ERASE_ADDRESS || d->address_count != d->row_cycles) {
            return reject(d, MSM5XXX_NAND_SEQUENCE);
        }
        if (!d->writable) {
            d->failed = true;
            d->mode = MSM5XXX_NAND_STATUS;
            return reject(d, MSM5XXX_NAND_WRITE_PROTECTED);
        }
        if (d->mutation_generation == UINT64_MAX) { return reject(d, MSM5XXX_NAND_OVERFLOW); }
        period = d->timings.erase_ns;
        if (!can_schedule(d, period)) { return false; }
        d->failed = false;
        d->mode = MSM5XXX_NAND_STATUS;
        schedule(d, MSM5XXX_NAND_PENDING_ERASE, period);
        return true;
    case 0x90:
        if (d->id_len == 0) {
            return reject(d, MSM5XXX_NAND_UNSUPPORTED);
        }
        clear_parser(d);
        d->mode = MSM5XXX_NAND_ID_ADDRESS;
        return true;
    default:
        return reject(d, MSM5XXX_NAND_UNSUPPORTED);
    }
}

bool msm5xxx_nand_address(MSM5xxxSmallPageNand *d, uint8_t value,
                          unsigned width, uint64_t now)
{
    uint8_t a[4];
    uint16_t column, area_base;
    uint32_t row;
    unsigned count, expected;
    if (!msm5xxx_nand_advance(d, now)) { return false; }
    if (width != 1) { return reject(d, MSM5XXX_NAND_WIDTH); }
    if (!msm5xxx_nand_ready(d)) { return reject(d, MSM5XXX_NAND_BUSY); }
    if (d->mode == MSM5XXX_NAND_ID_ADDRESS) {
        if (d->address_count != 0) { return reject(d, MSM5XXX_NAND_SEQUENCE); }
        d->address[0] = value;
        d->address_count = 1;
        d->cursor = 0;
        d->mode = MSM5XXX_NAND_ID_DATA;
        return true;
    }
    if (d->mode != MSM5XXX_NAND_READ_ADDRESS &&
        d->mode != MSM5XXX_NAND_PROGRAM_ADDRESS &&
        d->mode != MSM5XXX_NAND_ERASE_ADDRESS) {
        return reject(d, MSM5XXX_NAND_SEQUENCE);
    }
    count = d->address_count;
    expected = (d->mode == MSM5XXX_NAND_ERASE_ADDRESS) ? d->row_cycles : (1U + d->row_cycles);
    if (count >= expected) {
        return reject(d, MSM5XXX_NAND_SEQUENCE);
    }
    memcpy(a, d->address, sizeof(a));
    a[count] = value;
    if (d->mode == MSM5XXX_NAND_ERASE_ADDRESS) {
        d->address[count] = value;
        d->address_count++;
        if (d->address_count == d->row_cycles) {
            row = (uint32_t)a[0] | ((uint32_t)a[1] << 8);
            if (d->row_cycles == 3) {
                row |= (uint32_t)a[2] << 16;
            }
            d->row = row;
        }
        return true;
    }
    if (count == 0 && d->spare && (unsigned)value * d->bus_width >= d->spare_size) {
        return reject(d, MSM5XXX_NAND_RANGE);
    }
    if (count == expected - 1U) {
        area_base = (d->area == 2) ? (uint16_t)d->page_size :
                    (d->area == 1) ? (uint16_t)(d->page_size / 2U) : 0U;
        column = (uint16_t)(area_base + (unsigned)a[0] * d->bus_width);
        row = (uint32_t)a[1] | ((uint32_t)a[2] << 8);
        if (d->row_cycles == 3) {
            row |= (uint32_t)a[3] << 16;
        }
        if (column >= d->page_bytes || row >= d->pages) {
            return reject(d, MSM5XXX_NAND_RANGE);
        }
        if (d->mode == MSM5XXX_NAND_READ_ADDRESS &&
            !can_schedule(d, d->timings.read_ns)) { return false; }
        d->row = row;
        d->cursor = column;
        d->program_start = column;
        if (d->mode == MSM5XXX_NAND_READ_ADDRESS) {
            d->mode = MSM5XXX_NAND_READ_DATA;
            schedule(d, MSM5XXX_NAND_PENDING_READ, d->timings.read_ns);
        } else { d->mode = MSM5XXX_NAND_PROGRAM_DATA; }
    }
    d->address[count] = value;
    d->address_count++;
    return true;
}

bool msm5xxx_nand_write(MSM5xxxSmallPageNand *d, uint16_t value,
                        unsigned width, uint64_t now)
{
    if (!msm5xxx_nand_advance(d, now)) { return false; }
    if (width != d->bus_width) { return reject(d, MSM5XXX_NAND_WIDTH); }
    if (!msm5xxx_nand_ready(d)) { return reject(d, MSM5XXX_NAND_BUSY); }
    if (d->mode != MSM5XXX_NAND_PROGRAM_DATA) { return reject(d, MSM5XXX_NAND_SEQUENCE); }
    if (d->cursor > d->page_bytes - d->bus_width) { return reject(d, MSM5XXX_NAND_PAGE_END); }
    d->staged[d->cursor] = (uint8_t)value;
    if (d->bus_width == 2) {
        d->staged[d->cursor + 1] = (uint8_t)(value >> 8);
    }
    d->cursor += d->bus_width;
    d->program_count += d->bus_width;
    return true;
}

bool msm5xxx_nand_read(MSM5xxxSmallPageNand *d, unsigned width,
                       uint64_t now, uint16_t *out)
{
    size_t base;
    uint16_t value;
    if (out == NULL) { return reject(d, MSM5XXX_NAND_ARGUMENT); }
    if (!msm5xxx_nand_advance(d, now)) { return false; }
    if (d->mode == MSM5XXX_NAND_STATUS) {
        if (width != 1 && width != 2) { return reject(d, MSM5XXX_NAND_WIDTH); }
        value = (uint16_t)((d->writable ? 0x80U : 0U) |
                (msm5xxx_nand_ready(d) ? 0x40U : 0U) | (d->failed ? 1U : 0U));
        *out = (uint16_t)(value | (width == 2 ? 0xff00U : 0U));
        return true;
    }
    if (width != d->bus_width) { return reject(d, MSM5XXX_NAND_WIDTH); }
    if (!msm5xxx_nand_ready(d)) { return reject(d, MSM5XXX_NAND_BUSY); }
    if (d->mode == MSM5XXX_NAND_ID_DATA) {
        *out = (uint16_t)(d->cursor < d->id_len ? d->id[d->cursor++] : 0xffU);
        return true;
    }
    if (d->mode != MSM5XXX_NAND_READ_DATA) { return reject(d, MSM5XXX_NAND_SEQUENCE); }
    if (d->cursor > d->page_bytes - d->bus_width) { return reject(d, MSM5XXX_NAND_PAGE_END); }
    base = (size_t)d->row * d->page_bytes + d->cursor;
    value = (uint16_t)d->raw[base];
    if (d->bus_width == 2) {
        value |= (uint16_t)d->raw[base + 1] << 8;
    }
    d->cursor += d->bus_width;
    *out = value;
    return true;
}
