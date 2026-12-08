/* SPDX-License-Identifier: GPL-2.0-or-later */

#include "msm5xxx-mdocplus.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static MSM5xxxMDocPlus d;
static unsigned checks;
#define CHECK(x) do { assert(x); checks++; } while (0)

static void command(uint8_t c)
{
    msm5xxx_mdocplus_write(&d, 0x1024, c);
}

static void address(uint8_t a)
{
    msm5xxx_mdocplus_write(&d, 0x1026, a);
}

static void select_page(uint8_t pointer, uint32_t page)
{
    command(pointer);
    address(0);
    address(page & 0xff);
    address(page >> 8);
}

static uint8_t status(void)
{
    command(0x70);
    return msm5xxx_mdocplus_read(&d, 0x0800);
}

static void persist(bool ok)
{
    size_t offset;
    size_t length;

    CHECK(msm5xxx_mdocplus_pending(&d, &offset, &length));
    msm5xxx_mdocplus_complete(&d, ok);
    CHECK(!msm5xxx_mdocplus_pending(&d, &offset, &length));
}

int main(void)
{
    uint8_t *raw = malloc(MSM5XXX_MDOCPLUS_RAW_BYTES);
    size_t offset;
    size_t length;
    size_t page7 = 7 * (size_t)MSM5XXX_MDOCPLUS_PAGE_BYTES;
    unsigned i;

    CHECK(raw != NULL);
    memset(raw, 0xff, MSM5XXX_MDOCPLUS_RAW_BYTES);
    msm5xxx_mdocplus_init(&d, raw);

    /* Probe: ChipID on floor 0 only, toggle bit flips on each ECC read. */
    CHECK(msm5xxx_mdocplus_read(&d, 0x1000) == 0x41);
    CHECK(((msm5xxx_mdocplus_read(&d, 0x1046) ^
            msm5xxx_mdocplus_read(&d, 0x1046)) & 0x04) == 0x04);
    msm5xxx_mdocplus_write(&d, 0x1008, 1);
    CHECK(msm5xxx_mdocplus_read(&d, 0x1000) == 0xff);
    msm5xxx_mdocplus_write(&d, 0x1008, 0);
    msm5xxx_mdocplus_write(&d, 0x1076, 0x5a);
    CHECK(msm5xxx_mdocplus_read(&d, 0x1076) == 0x5a);
    CHECK(msm5xxx_mdocplus_read(&d, 0x1fff) == 0);
    CHECK(msm5xxx_mdocplus_read(&d, 0x3000) == 0x41);

    command(0x90);
    address(0);
    CHECK(msm5xxx_mdocplus_read(&d, 0x0800) == 0x98);
    CHECK(msm5xxx_mdocplus_read(&d, 0x0800) == 0x73);

    /* Program ANDs into the page only after the caller persists it. */
    command(0x80);
    address(0);
    address(7);
    address(0);
    for (i = 0; i < MSM5XXX_MDOCPLUS_PAGE_BYTES; i++) {
        msm5xxx_mdocplus_write(&d, 0x0800, (uint8_t)(i * 3));
    }
    command(0x10);
    CHECK(msm5xxx_mdocplus_pending(&d, &offset, &length));
    CHECK(offset == page7 && length == MSM5XXX_MDOCPLUS_PAGE_BYTES);
    CHECK(raw[page7 + 1] == 0xff);
    persist(true);
    CHECK(raw[page7 + 1] == 3 && raw[page7 + 527] == (uint8_t)(527 * 3));
    CHECK(status() == 0xc0);

    select_page(0x00, 7);
    CHECK(msm5xxx_mdocplus_read(&d, 0x0800) == 0);
    CHECK(msm5xxx_mdocplus_read(&d, 0x0800) == 3);
    select_page(0x50, 7);
    CHECK(msm5xxx_mdocplus_read(&d, 0x0800) == (uint8_t)(512 * 3));

    /* A failed persist leaves storage untouched and reports FAIL. */
    command(0x60);
    address(7);
    address(0);
    command(0xd0);
    CHECK(msm5xxx_mdocplus_pending(&d, &offset, &length));
    CHECK(offset == 0 && length == MSM5XXX_MDOCPLUS_BLOCK_BYTES);
    persist(false);
    CHECK(raw[page7 + 1] == 3);
    CHECK(status() == 0xc1);

    command(0x60);
    address(7);
    address(0);
    command(0xd0);
    persist(true);
    CHECK(raw[page7 + 1] == 0xff);
    CHECK(status() == 0xc0);

    /* A confirm without an addressed setup, or after another command, erases nothing. */
    command(0xd0);
    CHECK(!msm5xxx_mdocplus_pending(&d, &offset, &length));
    command(0x60);
    command(0xd0);
    CHECK(!msm5xxx_mdocplus_pending(&d, &offset, &length));

    /* Out-of-range program fails without staging a mutation. */
    command(0x80);
    address(0);
    address(0);
    address(0x80);
    command(0x10);
    CHECK(!msm5xxx_mdocplus_pending(&d, &offset, &length));
    CHECK(status() == 0xc1);

    /* Reset clears transient state; stored contents survive. */
    raw[0] = 0x12;
    msm5xxx_mdocplus_write(&d, 0x1076, 0x33);
    msm5xxx_mdocplus_reset(&d);
    CHECK(msm5xxx_mdocplus_read(&d, 0x1076) == 0);
    select_page(0x00, 0);
    CHECK(msm5xxx_mdocplus_read(&d, 0x0800) == 0x12);

    free(raw);
    printf("PASS: %u checks\n", checks);
    return 0;
}
