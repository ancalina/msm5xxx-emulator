#include "msm5xxx-poc-internal.h"

/*
 * TMS320C54x 8-bit host port interface found by external_bus/c54x_hpi.py.
 * A1 selects the first or second byte of a halfword, A3:A2 the register:
 * HPIC, HPID with address increment, HPIA, HPID. The host reaches the DSP
 * memory through it; the uploaded DSP program is stored but not executed,
 * so a command mailbox in that memory is never answered.
 * shortcut: add DSP execution when commands require a response.
 */
#define HPI_WINDOW 0x10
#define HPI_PAGES 128
#define HPI_WORDS (HPI_PAGES * 0x10000)
#define HPI_HPIC_BOB 0x01
#define HPI_HPIC_XHPIA 0x10

enum { HPI_HPIC, HPI_HPID_INCREMENT, HPI_HPIA, HPI_HPID };

typedef struct MSM5xxxPOCHpi {
    uint32_t base;
    uint32_t address;
    uint16_t latch;
    uint8_t control;
    uint16_t *memory;
    MemoryRegion region;
} MSM5xxxPOCHpi;

static MSM5xxxPOCHpi msm5xxx_poc_hpi;

static unsigned msm5xxx_poc_hpi_shift(MSM5xxxPOCHpi *h, bool second)
{
    /* BOB clear: the first byte is the most significant one. */
    return second == !!(h->control & HPI_HPIC_BOB) ? 8 : 0;
}

static void msm5xxx_poc_hpi_step(MSM5xxxPOCHpi *h)
{
    h->address = (h->address + 1) & (HPI_WORDS - 1);
}

static uint64_t msm5xxx_poc_hpi_read(void *opaque, hwaddr offset, unsigned size)
{
    MSM5xxxPOCHpi *h = opaque;
    unsigned reg = offset >> 2 & 3;
    bool second = offset & 2;

    (void)size;
    if (!second) {
        if (reg == HPI_HPIC) {
            h->latch = h->control | h->control << 8;
        } else if (reg == HPI_HPIA) {
            h->latch = h->control & HPI_HPIC_XHPIA ? h->address >> 16 :
                h->address;
        } else {
            h->latch = h->memory[h->address];
        }
    } else if (reg == HPI_HPID_INCREMENT) {
        msm5xxx_poc_hpi_step(h);
    }
    return h->latch >> msm5xxx_poc_hpi_shift(h, second) & 0xff;
}

static void msm5xxx_poc_hpi_write(void *opaque, hwaddr offset, uint64_t value,
                                  unsigned size)
{
    MSM5xxxPOCHpi *h = opaque;
    unsigned reg = offset >> 2 & 3;
    bool second = offset & 2;
    unsigned shift = msm5xxx_poc_hpi_shift(h, second);

    (void)size;
    if (reg == HPI_HPIC) {
        /* Both halves of HPIC are written with the same value. */
        h->control = value & (HPI_HPIC_BOB | HPI_HPIC_XHPIA);
        return;
    }
    h->latch = (h->latch & ~(0xff << shift)) | (value & 0xff) << shift;
    if (!second) {
        return;
    }
    if (reg == HPI_HPIA) {
        if (h->control & HPI_HPIC_XHPIA) {
            h->address = (h->address & 0xffff) |
                (h->latch & (HPI_PAGES - 1)) << 16;
        } else {
            h->address = (h->address & ~0xffff) | h->latch;
        }
        return;
    }
    /* Writes increment before the access, reads after it. */
    if (reg == HPI_HPID_INCREMENT) {
        msm5xxx_poc_hpi_step(h);
    }
    h->memory[h->address] = h->latch;
}

static const MemoryRegionOps msm5xxx_poc_hpi_ops = {
    .read = msm5xxx_poc_hpi_read,
    .write = msm5xxx_poc_hpi_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2 },
    .impl = { .min_access_size = 1, .max_access_size = 2 },
};

static char *msm5xxx_poc_get_hpi(Object *obj, Error **errp)
{
    (void)obj;
    (void)errp;
    return msm5xxx_poc_hpi.base ?
        g_strdup_printf("%x", msm5xxx_poc_hpi.base) : g_strdup("");
}

static void msm5xxx_poc_set_hpi(Object *obj, const char *value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    const char *end;
    unsigned long base;

    if (s->cpu || msm5xxx_poc_hpi.base || !value ||
        !g_ascii_isxdigit(*value) || qemu_strtoul(value, &end, 16, &base) ||
        *end || base & 0xfff || base < 0x02000000 || base >= 0x03000000) {
        error_setg(errp, "c54x-hpi requires one page-aligned BASE inside the "
                   "external chip selects");
        return;
    }
    msm5xxx_poc_hpi.base = base;
}

static void msm5xxx_poc_hpi_class_init(ObjectClass *oc)
{
    object_class_property_add_str(oc, "c54x-hpi", msm5xxx_poc_get_hpi,
                                  msm5xxx_poc_set_hpi);
    object_class_property_set_description(
        oc, "c54x-hpi", "TMS320C54x host port and its DSP memory at BASE");
}

static void msm5xxx_poc_hpi_init(MSM5xxxPOCMachineState *s)
{
    MSM5xxxPOCHpi *h = &msm5xxx_poc_hpi;

    if (!h->base) {
        return;
    }
    h->memory = g_new0(uint16_t, HPI_WORDS);
    memory_region_init_io(&h->region, OBJECT(s), &msm5xxx_poc_hpi_ops, h,
                          "msm5xxx-poc.c54x-hpi", HPI_WINDOW);
    memory_region_add_subregion_overlap(get_system_memory(), h->base,
                                        &h->region, 1);
}

static void msm5xxx_poc_hpi_reset(MSM5xxxPOCMachineState *s)
{
    MSM5xxxPOCHpi *h = &msm5xxx_poc_hpi;

    (void)s;
    h->address = 0;
    h->latch = 0;
    h->control = 0;
    if (h->memory) {
        memset(h->memory, 0, HPI_WORDS * sizeof(*h->memory));
    }
}

static MSM5xxxPOCBlock msm5xxx_poc_hpi_block = {
    .name = "c54x-hpi",
    .class_init = msm5xxx_poc_hpi_class_init,
    .init = msm5xxx_poc_hpi_init,
    .reset = msm5xxx_poc_hpi_reset,
};
MSM5XXX_POC_BLOCK(msm5xxx_poc_hpi_block)
