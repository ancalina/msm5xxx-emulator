#ifndef MSM5XXX_POC_BLOCKS_H
#define MSM5XXX_POC_BLOCKS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Chip-block models register themselves, so adding one touches only its own
 * msm5xxx-poc-<block>.c/.h files. Hooks run after the machine's own init,
 * reset and property registration, in block-name order; finalization also
 * runs in block-name order.
 */
struct ObjectClass;
struct MSM5xxxPOCMachineState;

typedef struct MSM5xxxPOCBlock MSM5xxxPOCBlock;
struct MSM5xxxPOCBlock {
    const char *name;
    void (*class_init)(struct ObjectClass *oc);
    void (*init)(struct MSM5xxxPOCMachineState *s);
    void (*reset)(struct MSM5xxxPOCMachineState *s);
    void (*finalize)(struct MSM5xxxPOCMachineState *s);
    MSM5xxxPOCBlock *next;
};

extern MSM5xxxPOCBlock *msm5xxx_poc_blocks;
void msm5xxx_poc_block_register(MSM5xxxPOCBlock *block);

#define MSM5XXX_POC_BLOCK(block)                                           \
    static void __attribute__((constructor)) block##_register(void)        \
    {                                                                      \
        msm5xxx_poc_block_register(&(block));                              \
    }

#define MSM5XXX_POC_FOR_EACH_BLOCK(b)                                      \
    for (MSM5xxxPOCBlock *b = msm5xxx_poc_blocks; b; b = b->next)

/*
 * Overlay register bank over on-chip RAM (default), the ASB page, or the
 * admitted external bus controller page. Offsets are window-relative.
 *
 * &s->msm stays mapped as RAM so all direct memory_region_get_ram_ptr(&s->msm)
 * users and section.mr == &s->msm checks remain intact. Each block registers
 * only the byte ranges it models; the bank maps each range as an MMIO
 * subregion at one fixed priority (MSM5XXX_POC_BANK_PRIORITY = 5) whose
 * default read/write handlers forward to the selected RAM backing.
 *
 * Overlap rule: every registered range must lie completely on unclaimed
 * RAM in the selected window at init. Any overlap with another registered range or with
 * any legacy subregion fails loudly at init; a block replacing a legacy owner
 * must disable that legacy owner rather than shadow it.
 *
 * Legacy subregions in or near the chip window (0x03000000..0x03ffffff):
 *
 *   Prio | Subregions & ranges                         | Overlay relation
 *   -----+---------------------------------------------+---------------------
 *    -1  | msm-gpio-low (0x03000000..+0x6e8/+0x720),   | Aliases of &s->msm;
 *        | msm-gpio-high (0x03000724..+16 MiB)         | overlay sits above.
 *     0  | msm (0x03000000, 16 MiB RAM)                | Backing RAM; overlay
 *        |                                             | sits above & falls
 *        |                                             | through to it.
 *     0  | gpio-bank (0x030006e8+0x3c / 0x03000720+4)  | Legacy MMIO; overlap
 *        |                                             | rejected at init.
 *     1  | search1 (0x03000000+0x50), fingers (+0x60), | Legacy MMIO; overlap
 *        | combiner (+0xf4), pn-reset (+0x130),        | rejected at init.
 *        | legacy-search (+0x290), encoder (+0x298),   |
 *        | spi-nv/gpio660 (+0x660), keysense (+0x694), |
 *        | rf-gpio (+0x724), gpio728/matrix (+0x728),  |
 *        | rf-synth.lock (+0x730), ma3/5-trig (+0x74c),|
 *        | sbi (+0x780), rex-arm (+0x7a0),             |
 *        | search2 (+0x800), sbi-a00 (+0xa00),         |
 *        | decoder (+0xa08/+0xa58/+0xd00),             |
 *        | sbi-a80 (+0xa80), dc0 (+0xdc4),             |
 *        | dmd-5500 (+0xe01ae/+0xf0124), dynamic       |
 *        | (board-rev, eeprom, rex-irq,                 |
 *        | matrix, boot-contact, companion, raw-nand). |
 *        | Off-chip: pause-timer (0x04800020+4).       | Off-chip; disjoint.
 *     2  | tone (+0x6b8), board_gpio-acc (+0x724),          | Legacy MMIO; overlap
 *        | sleep-counter (+0x740), a80-clock (+0x7a0), | rejected at init.
 *        | a80-irq (+0xa80),                          |
 *        | uart-console (dyn, 0x24/0x38),              |
 *        | board-status/peer (dyn), small-nand-ready.  |
 *     3  | pmic-control (dyn, 2/4),                    | Legacy MMIO; overlap
 *        | uart-console-rearm (base+0x10, 4),          | rejected at init.
 *        | dmd5100 (dyn ports, 4).                     |
 *     4  | watchdog (dyn register, 1), chip-layout UART| Legacy MMIO; overlap
 *        | blocks (detected base, 0x38).                | rejected at init.
 *     5  | Overlay register bank (this API).           | Fixed bank tier;
 *        |                                             | disjoint ranges only.
 *    10  | Off-chip only: boot-gpio-inputs (0x48000040)| Off-chip; disjoint.
 *        | boot-presence (0x48000050 / 0x58000070).    |
 *    50  | external-uart (0x03000b10+0x14).            | Legacy MMIO; overlap
 *        | Off-chip: external-lcd, 0x0b000408 status.  | rejected at init.
 *   100  | sio-dte-idle (dyn, 1; may be in chip win).  | Legacy MMIO; overlap
 *        | Off-chip: boot-low-ram, boot-high-ram.      | rejected at init.
 */

#define MSM5XXX_POC_BANK_PRIORITY 5
#define MSM5XXX_POC_BANK_MAX_RANGE_SIZE UINT32_C(0x10000)

typedef uint64_t (*MSM5xxxPOCBankReadFn)(void *opaque, uint32_t offset,
                                         unsigned size);
typedef void (*MSM5xxxPOCBankWriteFn)(void *opaque, uint32_t offset,
                                      uint64_t value, unsigned size);

typedef struct MSM5xxxPOCBankRangeDesc {
    uint32_t window_base; /* Zero selects the on-chip window. */
    uint32_t offset;
    uint32_t size;
    const char *name;
    MSM5xxxPOCBankReadFn read;
    MSM5xxxPOCBankWriteFn write;
    void *opaque;
} MSM5xxxPOCBankRangeDesc;

typedef struct MSM5xxxPOCBankRegStat {
    uint64_t reads;
    uint64_t writes;
    uint64_t first_access_ns;
    uint64_t last_value;
    bool accessed;
} MSM5xxxPOCBankRegStat;

/* Pure C helpers shared by QEMU code and standalone unit tests. */
bool msm5xxx_poc_bank_ranges_overlap(uint32_t off_a, uint32_t size_a,
                                     uint32_t off_b, uint32_t size_b);
const char *msm5xxx_poc_bank_validate_desc(const MSM5xxxPOCBankRangeDesc *desc,
                                           uint32_t window_size);
void msm5xxx_poc_bank_stat_record(MSM5xxxPOCBankRegStat *stat, bool is_write,
                                  uint64_t value, uint64_t now_ns);

/* Machine-level overlay bank API (implemented in msm5xxx-poc-bank.c). */
void msm5xxx_poc_bank_register(struct MSM5xxxPOCMachineState *s,
                               const MSM5xxxPOCBankRangeDesc *desc);
uint64_t msm5xxx_poc_bank_ram_read(struct MSM5xxxPOCMachineState *s,
                                   uint32_t chip_offset, unsigned size);
void msm5xxx_poc_bank_ram_write(struct MSM5xxxPOCMachineState *s,
                                uint32_t chip_offset, uint64_t value,
                                unsigned size);
void msm5xxx_poc_bank_reset(struct MSM5xxxPOCMachineState *s);
void msm5xxx_poc_bank_class_init(struct ObjectClass *oc);

typedef struct MSM5xxxPOCBlockLayout {
    bool present;
    char variant[32];
    bool has_base;
    uint32_t base;
} MSM5xxxPOCBlockLayout;

typedef struct MSM5xxxPOCChipLayout {
    bool has_family;
    char family[32];
    MSM5xxxPOCBlockLayout uart;
    MSM5xxxPOCBlockLayout uart_secondary;
    MSM5xxxPOCBlockLayout irq;
    MSM5xxxPOCBlockLayout timer;
    MSM5xxxPOCBlockLayout gpio;
    MSM5xxxPOCBlockLayout sbi;
    MSM5xxxPOCBlockLayout watchdog;
} MSM5xxxPOCChipLayout;

const char *msm5xxx_poc_chip_layout_parse_family(const char *value,
                                                 MSM5xxxPOCChipLayout *out);
const char *msm5xxx_poc_chip_layout_parse_block(const char *value,
                                                MSM5xxxPOCBlockLayout *out);

#endif
