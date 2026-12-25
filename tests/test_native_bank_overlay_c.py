"""Standalone C unit test for the chip overlay register bank and demo block."""
from __future__ import annotations

import json
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path


class NativeBankOverlayCTests(unittest.TestCase):
    def test_overlay_registration_fallthrough_overlap_rejection_and_counting(self) -> None:
        core = Path(__file__).resolve().parents[1] / "native/qemu"
        mock_header = r'''#ifndef MSM5XXX_POC_INTERNAL_H
#define MSM5XXX_POC_INTERNAL_H

#include <assert.h>
#include <inttypes.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <glib.h>
#include "msm5xxx-poc-blocks.h"

#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define MSM5XXX_POC_BOOTSTRAP_BASE UINT32_C(0x04800000)
#define MiB (1024u * 1024u)
#define MSM5XXX_POC_MSM_BASE UINT32_C(0x03000000)
#define MSM5XXX_POC_MSM_SIZE (16u * MiB)
#define QEMU_CLOCK_VIRTUAL 0
#define DEVICE_LITTLE_ENDIAN 0

typedef uint64_t hwaddr;
typedef struct Error { char msg[256]; } Error;
typedef struct ObjectClass { int unused; } ObjectClass;
typedef struct MSM5xxxPOCMachineState Object;
typedef struct MSM5xxxPOCMachineState MSM5xxxPOCMachineState;

typedef struct MemoryRegionOps {
    uint64_t (*read)(void *opaque, hwaddr offset, unsigned size);
    void (*write)(void *opaque, hwaddr offset, uint64_t value, unsigned size);
    int endianness;
    struct { unsigned min_access_size, max_access_size; bool unaligned; } valid;
    struct { unsigned min_access_size, max_access_size; bool unaligned; } impl;
} MemoryRegionOps;

typedef struct MemoryRegion {
    const char *name;
    const MemoryRegionOps *ops;
    void *opaque;
    uint64_t size;
    hwaddr mapped_base;
    int mapped_prio;
    bool mapped;
    uint8_t *ram;
} MemoryRegion;

typedef struct MemoryRegionSection {
    MemoryRegion *mr;
    hwaddr offset_within_address_space;
    hwaddr offset_within_region;
    uint64_t size;
} MemoryRegionSection;

struct MSM5xxxPOCMachineState {
    void *cpu;
    MemoryRegion msm, bootstrap, external_cs0a;
    bool external_cs0a_enabled;
    struct MSM5xxxPOCBankRange *bank_ranges_head;
    struct MSM5xxxPOCBankRange *bank_ranges_tail;
    struct MSM5xxxPOCChipLayout *chip_layout;
    bool bank_uart_status_demo;
};

#define OBJECT(x) (x)
#define MSM5XXX_POC_MACHINE(x) (x)

extern jmp_buf test_exit_env;
extern bool test_expect_exit;
extern char test_last_error[512];
extern uint64_t test_virtual_ns;
extern uint8_t test_msm_ram[MSM5XXX_POC_MSM_SIZE];
extern unsigned test_dirty_calls;
extern MemoryRegion test_legacy_mr;
extern hwaddr test_legacy_base;
extern uint64_t test_legacy_size;
extern bool test_legacy_enabled;
extern MemoryRegion *test_mapped_regions[32];
extern unsigned test_mapped_count;
extern char *(*test_summary_getter)(Object *obj, Error **errp);

static inline uint64_t int128_make64(uint64_t v) { return v; }
static inline uint64_t int128_get64(uint64_t v) { return v; }
static inline bool int128_eq(uint64_t a, uint64_t b) { return a == b; }
static inline bool int128_lt(uint64_t a, uint64_t b) { return a < b; }

static inline int64_t qemu_clock_get_ns(int clock)
{
    (void)clock;
    return (int64_t)test_virtual_ns;
}

static inline void error_setg(Error **errp, const char *fmt, ...)
{
    if (!errp) {
        return;
    }
    *errp = g_new0(Error, 1);
    va_list ap;
    va_start(ap, fmt);
    vsnprintf((*errp)->msg, sizeof((*errp)->msg), fmt, ap);
    va_end(ap);
}

static inline void error_report(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(test_last_error, sizeof(test_last_error), fmt, ap);
    va_end(ap);
}

#define exit(code) test_mock_exit(code)
static inline void test_mock_exit(int code)
{
    if (test_expect_exit) {
        longjmp(test_exit_env, code ? code : 1);
    }
    abort();
}

static inline void *get_system_memory(void) { return NULL; }
static inline const char *memory_region_name(const MemoryRegion *mr) { return mr->name; }
static inline void memory_region_unref(MemoryRegion *mr) { (void)mr; }
static inline void *memory_region_get_ram_ptr(MemoryRegion *mr)
{
    return mr->ram;
}
static inline uint64_t memory_region_size(MemoryRegion *mr)
{
    return mr->size;
}
static inline void memory_region_set_dirty(MemoryRegion *mr, hwaddr addr, hwaddr size)
{
    (void)mr; (void)addr; (void)size;
    test_dirty_calls++;
}

static inline void memory_region_init_io(MemoryRegion *mr, Object *owner,
                                         const MemoryRegionOps *ops,
                                         void *opaque, const char *name,
                                         uint64_t size)
{
    (void)owner;
    memset(mr, 0, sizeof(*mr));
    mr->name = name;
    mr->ops = ops;
    mr->opaque = opaque;
    mr->size = size;
}

static inline void memory_region_add_subregion_overlap(void *root, hwaddr addr,
                                                       MemoryRegion *mr, int prio)
{
    (void)root;
    mr->mapped_base = addr;
    mr->mapped_prio = prio;
    mr->mapped = true;
    assert(test_mapped_count < 32);
    test_mapped_regions[test_mapped_count++] = mr;
}

extern MemoryRegionSection memory_region_find(void *root, hwaddr addr, uint64_t size);

static inline void object_class_property_add_str(
    ObjectClass *oc, const char *name,
    char *(*get)(Object *, Error **),
    void (*set)(Object *, const char *, Error **))
{
    (void)oc; (void)set;
    if (strcmp(name, "chip-bank-access-summary") == 0) {
        test_summary_getter = get;
    }
}

static inline void object_class_property_add_bool(
    ObjectClass *oc, const char *name,
    bool (*get)(Object *, Error **),
    void (*set)(Object *, bool, Error **))
{
    (void)oc; (void)name; (void)get; (void)set;
}

static inline void object_class_property_set_description(
    ObjectClass *oc, const char *name, const char *desc)
{
    (void)oc; (void)name; (void)desc;
}

#endif
'''
        harness = r'''#include "msm5xxx-poc-internal.h"

jmp_buf test_exit_env;
bool test_expect_exit;
char test_last_error[512];
uint64_t test_virtual_ns;
uint8_t test_msm_ram[MSM5XXX_POC_MSM_SIZE];
unsigned test_dirty_calls;
MemoryRegion test_legacy_mr = { .name = "msm5xxx-poc.uart-console" };
hwaddr test_legacy_base;
uint64_t test_legacy_size;
bool test_legacy_enabled;
MemoryRegion *test_mapped_regions[32];
unsigned test_mapped_count;
char *(*test_summary_getter)(Object *obj, Error **errp);

static MSM5xxxPOCMachineState machine;

MemoryRegionSection memory_region_find(void *root, hwaddr addr, uint64_t size)
{
    (void)root;
    if (addr >= MSM5XXX_POC_BOOTSTRAP_BASE) {
        hwaddr base = addr & ~0xfffULL;
        return (MemoryRegionSection){
            .mr = base == 0x0a000000 ? &machine.external_cs0a : &machine.bootstrap,
            .offset_within_address_space = addr,
            .offset_within_region = addr - base, .size = size,
        };
    }
    if (test_legacy_enabled) {
        hwaddr leg_end = test_legacy_base + test_legacy_size;
        if (addr >= test_legacy_base && addr < leg_end) {
            uint64_t avail = leg_end - addr;
            return (MemoryRegionSection){
                .mr = &test_legacy_mr,
                .offset_within_address_space = addr,
                .offset_within_region = addr - test_legacy_base,
                .size = avail < size ? avail : size,
            };
        }
        if (addr < test_legacy_base && addr + size > test_legacy_base) {
            return (MemoryRegionSection){
                .mr = &machine.msm,
                .offset_within_address_space = addr,
                .offset_within_region = addr - MSM5XXX_POC_MSM_BASE,
                .size = test_legacy_base - addr,
            };
        }
    }
    return (MemoryRegionSection){
        .mr = &machine.msm,
        .offset_within_address_space = addr,
        .offset_within_region = addr - MSM5XXX_POC_MSM_BASE,
        .size = size,
    };
}

static uint64_t custom_read(void *opaque, uint32_t offset, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    return msm5xxx_poc_bank_ram_read(&s->msm, 0x7b8 + offset, size) | 0x80u;
}

static void expect_register_fail(const MSM5xxxPOCBankRangeDesc *desc,
                                 const char *needle)
{
    test_last_error[0] = '\0';
    test_expect_exit = true;
    if (setjmp(test_exit_env) == 0) {
        msm5xxx_poc_bank_register(&machine, desc);
        assert(!"expected msm5xxx_poc_bank_register to fail");
    }
    test_expect_exit = false;
    assert(strstr(test_last_error, needle) != NULL);
}

int main(void)
{
    ObjectClass oc = { 0 };
    machine.msm.ram = test_msm_ram;
    machine.msm.size = sizeof(test_msm_ram);
    machine.msm.name = "msm5xxx-poc.msm";
    msm5xxx_poc_bank_class_init(&oc);
    assert(test_summary_getter != NULL);

    /* Off-cost when nothing is registered (demo disabled). */
    MSM5XXX_POC_FOR_EACH_BLOCK(b) {
        if (b->init) {
            b->init(&machine);
        }
    }
    assert(test_mapped_count == 0);
    char *empty = test_summary_getter(&machine, NULL);
    assert(strcmp(empty, "[]") == 0);
    g_free(empty);

    /* Enable demo block: registers 0x7b4..0x7b7 at priority 5. */
    machine.bank_uart_status_demo = true;
    MSM5XXX_POC_FOR_EACH_BLOCK(b) {
        if (b->init) {
            b->init(&machine);
        }
    }
    assert(test_mapped_count == 1);
    MemoryRegion *demo = test_mapped_regions[0];
    assert(strcmp(demo->name, "bank.uart-status-demo") == 0);
    assert(demo->mapped_base == MSM5XXX_POC_MSM_BASE + 0x7b4);
    assert(demo->size == 4);
    assert(demo->mapped_prio == MSM5XXX_POC_BANK_PRIORITY);

    /* RAM fallthrough: ram_ptr -> overlay read, overlay write -> ram_ptr. */
    test_msm_ram[0x7b4] = 0xa5;
    test_virtual_ns = 0;
    assert(demo->ops->read(demo->opaque, 0, 1) == 0xa5);

    test_virtual_ns = 128;
    demo->ops->write(demo->opaque, 0, 0x3c5a, 2);
    assert(test_msm_ram[0x7b4] == 0x5a);
    assert(test_msm_ram[0x7b5] == 0x3c);
    assert(test_dirty_calls == 1);

    test_virtual_ns = 256;
    assert(demo->ops->read(demo->opaque, 0, 2) == 0x3c5a);
    assert(demo->ops->read(demo->opaque, 1, 1) == 0x3c);

    /* Custom handler + adjacent non-overlapping ranges succeed. */
    const MSM5xxxPOCBankRangeDesc before = {
        .offset = 0x7b0, .size = 4, .name = "bank.before",
    };
    const MSM5xxxPOCBankRangeDesc after = {
        .offset = 0x7b8, .size = 4, .name = "bank.after",
        .read = custom_read, .write = NULL, .opaque = &machine,
    };
    msm5xxx_poc_bank_register(&machine, &before);
    msm5xxx_poc_bank_register(&machine, &after);
    assert(test_mapped_count == 3);
    test_msm_ram[0x7b8] = 0x11;
    test_virtual_ns = 512;
    assert(test_mapped_regions[2]->ops->read(test_mapped_regions[2]->opaque, 0, 1) == 0x91);

    /* Emit JSON summary for Python to verify exact structure & counts. */
    char *summary = test_summary_getter(&machine, NULL);
    printf("%s\n", summary);
    g_free(summary);

    /* Reset clears per-register counters. */
    msm5xxx_poc_bank_reset(&machine);
    char *after_reset = test_summary_getter(&machine, NULL);
    assert(strstr(after_reset, "\"registers\":[]") != NULL);
    assert(strstr(after_reset, "\"reads\":") == NULL);
    g_free(after_reset);

    /* Overlap rejection against registered ranges. */
    const MSM5xxxPOCBankRangeDesc dup = { .offset = 0x7b4, .size = 4, .name = "dup" };
    const MSM5xxxPOCBankRangeDesc partial = { .offset = 0x7b3, .size = 2, .name = "partial" };
    const MSM5xxxPOCBankRangeDesc inside_before = { .offset = 0x7b1, .size = 2, .name = "inside" };
    const MSM5xxxPOCBankRangeDesc spanning = { .offset = 0x7ac, .size = 0x20, .name = "span" };
    expect_register_fail(&dup, "overlaps registered range 'bank.uart-status-demo'");
    expect_register_fail(&partial, "overlaps registered range 'bank.uart-status-demo'");
    expect_register_fail(&inside_before, "overlaps registered range 'bank.before'");
    expect_register_fail(&spanning, "overlaps registered range 'bank.uart-status-demo'");

    /* Overlap rejection against legacy subregions (at start and in middle). */
    test_legacy_enabled = true;
    test_legacy_base = MSM5XXX_POC_MSM_BASE + 0x900;
    test_legacy_size = 0x20;
    const MSM5xxxPOCBankRangeDesc leg_start = { .offset = 0x900, .size = 4, .name = "leg-start" };
    const MSM5xxxPOCBankRangeDesc leg_mid = { .offset = 0x8fc, .size = 8, .name = "leg-mid" };
    expect_register_fail(&leg_start, "conflicts with existing region 'msm5xxx-poc.uart-console'");
    expect_register_fail(&leg_mid, "conflicts with existing region 'msm5xxx-poc.uart-console'");
    test_legacy_enabled = false;

    /* Invalid descriptors fail loudly. */
    const MSM5xxxPOCBankRangeDesc zero = { .offset = 0x400, .size = 0, .name = "zero" };
    const MSM5xxxPOCBankRangeDesc oob = { .offset = MSM5XXX_POC_MSM_SIZE - 2, .size = 4, .name = "oob" };
    const MSM5xxxPOCBankRangeDesc noname = { .offset = 0x400, .size = 4, .name = "" };
    const MSM5xxxPOCBankRangeDesc huge = { .offset = 0x400, .size = MSM5XXX_POC_BANK_MAX_RANGE_SIZE + 1, .name = "huge" };
    expect_register_fail(&zero, "non-zero");
    expect_register_fail(&oob, "exceeds chip window");
    expect_register_fail(&noname, "non-empty");
    expect_register_fail(&huge, "exceeds bank limit");
    /* A page must already be admitted. Neither a partial layout nor a
     * descriptor by itself authorizes a controller. */
    const MSM5xxxPOCBankRangeDesc absent = {
        .window_base = 0x0a000000, .offset = 0xd0, .size = 4, .name = "absent",
    };
    expect_register_fail(&absent, "requires initialized window RAM");
    machine.bank_uart_status_demo = false;
    static uint8_t asb[4096] = { 0 }, cs[4096] = { 0 };
    machine.bootstrap = (MemoryRegion){ .size = sizeof(asb), .ram = asb };
    machine.external_cs0a = (MemoryRegion){ .size = sizeof(cs), .ram = cs };
    static MSM5xxxPOCChipLayout layout = { .uart.base = 0x030007ac, .timer.base = 0x04800020 };
    machine.chip_layout = &layout;
    for (unsigned variant = 0; variant < 4; variant++) {
        machine.bank_ranges_head = machine.bank_ranges_tail = NULL;
        test_mapped_count = 0;
        layout.irq.base = variant == 0 ? 0 : variant == 1 ? 0x03000620 : 0x03000fb0;
        machine.external_cs0a_enabled = variant == 3;
        MSM5XXX_POC_FOR_EACH_BLOCK(b) {
            if (b->init) {
                b->init(&machine);
            }
        }
        if (!variant) {
            assert(test_mapped_count == 0);
            continue;
        }
        assert(test_mapped_count == (variant == 1 ? 10 : variant == 2 ? 9 : 14));
        for (unsigned i = 0; i < test_mapped_count; i++) {
            MemoryRegion *r = test_mapped_regions[i];
            unsigned off = r->mapped_base & 0xfff;
            uint8_t *ram = variant == 3 ? cs : asb;
            uint32_t value = 0x12345678 >> ((4 - r->size) * 8);
            assert(r->mapped_prio == MSM5XXX_POC_BANK_PRIORITY);
            r->ops->write(r->opaque, 0, value, r->size);
            assert(ram[off] == (uint8_t)value);
            assert(r->ops->read(r->opaque, 0, r->size) == value);
            if (r->size == 4) {
                r->ops->write(r->opaque, 1, 0xab, 1);
                assert(r->ops->read(r->opaque, 0, 4) == 0x1234ab78);
            }
        }
        assert(asb[0x82] == 0 && cs[0xac] == 0 && cs[0xb9] == 0);
        assert(test_msm_ram[0xa0] == 0);
        char *state = test_summary_getter(&machine, NULL);
        puts(state);
        g_free(state);
    }
    return 0;
}
'''
        glib_flags = shlex.split(
            subprocess.check_output(["pkg-config", "--cflags", "--libs", "glib-2.0"],
                                    text=True, timeout=10)
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "msm5xxx-poc-internal.h").write_text(mock_header)
            source = root / "harness.c"
            binary = root / "harness"
            source.write_text(harness)
            subprocess.run(
                [
                    "cc", "-std=gnu11", "-Wall", "-Werror",
                    "-I", str(core),
                    "-include", str(root / "msm5xxx-poc-internal.h"),
                    str(source),
                    str(core / "msm5xxx-poc-blocks.c"),
                    str(core / "msm5xxx-poc-bank.c"),
                    str(core / "msm5xxx-poc-bank-demo.c"),
                    str(core / "msm5xxx-poc-ebi.c"),
                    *glib_flags,
                    "-o", str(binary),
                ],
                check=True,
            )
            result = subprocess.run([str(binary)], check=True, capture_output=True, text=True)
            parsed, asb, short_asb, word = map(json.loads, result.stdout.splitlines())
            for registers, table in ((asb, "MSM5000-style"), (short_asb, "MSM5105-style"),
                                     (word, "ebi-word")):
                rows = (core / "chip-tables" / f"{table}.tsv").read_text().splitlines()
                expected = [(cols[0], int(cols[1])) for line in rows
                            if (cols := line.split("\t"))[0].startswith("0x") and cols[6] == "ebi"]
                self.assertEqual([(r["base"], r["size"]) for r in registers], expected)
                for reg in registers:
                    self.assertEqual(reg["registers"][0]["address"], reg["base"])
            self.assertEqual([item["name"] for item in parsed], [
                "bank.uart-status-demo", "bank.before", "bank.after",
            ])
            demo = parsed[0]
            self.assertEqual(demo["base"], "0x030007b4")
            self.assertEqual(demo["size"], 4)
            self.assertEqual(
                demo["registers"],
                [
                    {
                        "offset": "0x0",
                        "address": "0x030007b4",
                        "reads": 2,
                        "writes": 1,
                        "first_ns": 0,
                        "last_value": "0x3c5a",
                    },
                    {
                        "offset": "0x1",
                        "address": "0x030007b5",
                        "reads": 1,
                        "writes": 0,
                        "first_ns": 256,
                        "last_value": "0x3c",
                    },
                ],
            )
            self.assertEqual(parsed[1]["registers"], [])
            self.assertEqual(
                parsed[2]["registers"],
                [
                    {
                        "offset": "0x0",
                        "address": "0x030007b8",
                        "reads": 1,
                        "writes": 0,
                        "first_ns": 512,
                        "last_value": "0x91",
                    },
                ],
            )


if __name__ == "__main__":
    unittest.main()
