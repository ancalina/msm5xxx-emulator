#include "msm5xxx-poc-internal.h"

/* split-source: f58711441e54e8e7 */


static uint64_t msm5xxx_poc_companion_status_read(void *opaque, hwaddr offset,
                                                  unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    return msm5xxx_companion_status(&s->companion);
}
/* split-source-end: f58711441e54e8e7 */
/* split-source: edb58c1984f9ae40 */


static void msm5xxx_poc_companion_status_write(void *opaque, hwaddr offset,
                                               uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    msm5xxx_companion_lines(&s->companion, value);
}
/* split-source-end: edb58c1984f9ae40 */
/* split-source: 66fa186a8f0db0f1 */


static const MemoryRegionOps msm5xxx_poc_companion_status_ops = {
    .read = msm5xxx_poc_companion_status_read,
    .write = msm5xxx_poc_companion_status_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .impl = {
        .min_access_size = 1,
        .max_access_size = 1,
    },
};
/* split-source-end: 66fa186a8f0db0f1 */
/* split-source: 8dab4bb8e5b20ac4 */


static uint64_t msm5xxx_poc_companion_lane_read(void *opaque, hwaddr offset,
                                                unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    if (offset + MSM5XXX_COMPANION_LANE != MSM5XXX_COMPANION_RECEIVE) {
        return 0;
    }
    return (uint64_t)msm5xxx_companion_receive(&s->companion) << 8;
}
/* split-source-end: 8dab4bb8e5b20ac4 */
/* split-source: a9dbd1b7fe6d2185 */


static void msm5xxx_poc_companion_lane_write(void *opaque, hwaddr offset,
                                             uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    uint32_t port = offset + MSM5XXX_COMPANION_LANE;

    if (port == MSM5XXX_COMPANION_TRANSMIT) {
        msm5xxx_companion_transmit(&s->companion, value >> 8);
    }
    /* The panel decoder needs the commands in order with the pixel bytes. */
    msm5xxx_poc_lcd_trace_write(s, s->companion_base + port, value, size);
}
/* split-source-end: a9dbd1b7fe6d2185 */
/* split-source: 32c24a923262ff36 */


static const MemoryRegionOps msm5xxx_poc_companion_lane_ops = {
    .read = msm5xxx_poc_companion_lane_read,
    .write = msm5xxx_poc_companion_lane_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = {
        .min_access_size = 2,
        .max_access_size = 2,
    },
    .impl = {
        .min_access_size = 2,
        .max_access_size = 2,
    },
};
/* split-source-end: 32c24a923262ff36 */
/* split-source: 5ff5141569b4fb21 */


static void msm5xxx_poc_companion_reset(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;

    msm5xxx_companion_reset(&s->companion);
}
/* split-source-end: 5ff5141569b4fb21 */
/* split-source: c48c0514748d81b0 */


void msm5xxx_poc_companion_init(MachineState *machine,
                                       MSM5xxxPOCMachineState *s, Error **errp)
{
    MemoryRegionSection status;
    MemoryRegionSection lane;
    uint32_t lane_base = s->companion_base + MSM5XXX_COMPANION_LANE;
    bool free = false;
    unsigned i;

    if (!s->companion_base) {
        return;
    }
    status = memory_region_find(get_system_memory(), s->companion_status, 1);
    lane = memory_region_find(get_system_memory(), lane_base,
                              MSM5XXX_COMPANION_LANE_BYTES);
    /* Pixel bytes outside the lane keep the display window's write trace. */
    for (i = 0; i < MSM5XXX_POC_LCD_PORTS; i++) {
        free |= status.mr == &s->msm && lane.mr == &s->lcd[i] &&
                int128_eq(lane.size,
                          int128_make64(MSM5XXX_COMPANION_LANE_BYTES));
    }
    memory_region_unref(status.mr);
    memory_region_unref(lane.mr);
    if (!free) {
        error_setg(errp, "companion-link overlaps an existing route");
        return;
    }
    memory_region_init_io(&s->companion_status_io, OBJECT(machine),
                          &msm5xxx_poc_companion_status_ops, s,
                          "msm5xxx-poc.companion-status", 1);
    memory_region_add_subregion_overlap(get_system_memory(),
                                        s->companion_status,
                                        &s->companion_status_io, 1);
    memory_region_init_io(&s->companion_lane_io, OBJECT(machine),
                          &msm5xxx_poc_companion_lane_ops, s,
                          "msm5xxx-poc.companion-lane",
                          MSM5XXX_COMPANION_LANE_BYTES);
    memory_region_add_subregion_overlap(get_system_memory(), lane_base,
                                        &s->companion_lane_io, 1);
    qemu_register_reset(msm5xxx_poc_companion_reset, s);
}
/* split-source-end: c48c0514748d81b0 */
/* split-source: 951e4466287f7c76 */


char *msm5xxx_poc_get_companion_link(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (!s->companion_base) {
        return g_strdup("");
    }
    return g_strdup_printf("%x:%x", s->companion_status, s->companion_base);
}
/* split-source-end: 951e4466287f7c76 */
/* split-source: 3b27cc9edd5b0020 */


void msm5xxx_poc_set_companion_link(Object *obj, const char *value,
                                           Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    const char *end;
    uint64_t status;
    uint64_t base;

    if (s->cpu) {
        error_setg(errp, "companion-link is immutable after initialization");
        return;
    }
    if (!g_ascii_isxdigit(*value) ||
        qemu_strtou64(value, &end, 16, &status) < 0 || *end != ':' ||
        !g_ascii_isxdigit(end[1]) ||
        qemu_strtou64(end + 1, &end, 16, &base) < 0 || *end ||
        status < MSM5XXX_POC_MSM_BASE || status > MSM5XXX_POC_MSM_BASE + 0xfff ||
        base < MSM5XXX_POC_LCD_APERTURE_BASE || base >= MSM5XXX_POC_MSM_BASE ||
        (base & (MSM5XXX_POC_LCD_SIZE - 1))) {
        error_setg(errp, "companion-link requires hex STATUS:BASE with STATUS "
                   "in the MSM block and BASE at a display window");
        return;
    }
    s->companion_status = status;
    s->companion_base = base;
}
/* split-source-end: 3b27cc9edd5b0020 */

#include "msm5xxx-poc-internal.h"



/* restored base-only split source sections */
/*
 * Companion processor found by external_bus/companion.py: shared memory, its
 * gate port and the two display ports on the same chip select. The uploaded
 * program is stored but not executed; the device gives the replies the ARM
 * driver waits for.
 * shortcut: implement the uploaded program when more commands need replies.
 */
#define COMPANION_WINDOW 0x40000
#define COMPANION_READY 0x1111
#define COMPANION_PANEL_ASK 0x11
#define COMPANION_PANEL_ON 0x22
#define COMPANION_BOX_EMPTY 0x8000
#define COMPANION_COMMAND_OFFSET 4
#define COMPANION_COMMAND_SLEEP 0x118
#define COMPANION_COMMAND_PANEL_ON 0x318

enum {
    COMPANION_GATE, COMPANION_WRITE, COMPANION_READ, COMPANION_GPIO,
    COMPANION_MASK, COMPANION_READY_WORD, COMPANION_GRANT_WORD,
    COMPANION_STATE_WORD, COMPANION_PANEL_WORD, COMPANION_BOX_WORD,
    COMPANION_BUFFER, COMPANION_FIELDS,
};

typedef struct MSM5xxxPOCCompanion {
    uint32_t link[COMPANION_FIELDS];
    uint32_t lcd[2];
    bool enabled;
    bool running;
    uint8_t wake_mask;
    uint8_t gpio;
    uint16_t memory[COMPANION_WINDOW / 2];
    MSM5xxxPOCMachineState *machine;
    uint8_t *gpio_backing;
    MemoryRegion gate_region;
    MemoryRegion memory_region[2];
    MemoryRegion gpio_region;
    MemoryRegion lcd_region[2];
    MemoryRegion lcd_read_region;
} MSM5xxxPOCCompanion;

static MSM5xxxPOCCompanion msm5xxx_poc_companion;

static uint16_t *msm5xxx_poc_companion_word(MSM5xxxPOCCompanion *c,
                                            unsigned field)
{
    return &c->memory[c->link[field] / 2];
}

static uint64_t msm5xxx_poc_companion_memory_read(void *opaque, hwaddr offset,
                                                  unsigned size)
{
    MSM5xxxPOCCompanion *c = opaque;

    (void)size;
    return c->memory[(offset & (COMPANION_WINDOW - 1)) / 2];
}

static void msm5xxx_poc_companion_memory_write(void *opaque, hwaddr offset,
                                               uint64_t value, unsigned size)
{
    MSM5xxxPOCCompanion *c = opaque;

    (void)size;
    c->memory[(offset & (COMPANION_WINDOW - 1)) / 2] = value;
}

static uint64_t msm5xxx_poc_companion_gate_read(void *opaque, hwaddr offset,
                                                unsigned size)
{
    (void)opaque;
    (void)offset;
    (void)size;
    return 0;
}

static void msm5xxx_poc_companion_gate_write(void *opaque, hwaddr offset,
                                             uint64_t value, unsigned size)
{
    MSM5xxxPOCCompanion *c = opaque;
    uint16_t *box = msm5xxx_poc_companion_word(c, COMPANION_BOX_WORD);
    uint16_t command;

    (void)size;
    if (offset) {
        return;
    }
    if (value == 0) {
        c->running = false;
    } else if (value == 1 && !c->running) {
        /* Released from hold: the program starts and reports ready. */
        c->running = true;
        *msm5xxx_poc_companion_word(c, COMPANION_READY_WORD) = COMPANION_READY;
        *msm5xxx_poc_companion_word(c, COMPANION_STATE_WORD) = 1;
        *box |= COMPANION_BOX_EMPTY;
    } else if (value == 2 && c->running && !(*box & COMPANION_BOX_EMPTY)) {
        command = c->memory[(c->link[COMPANION_BUFFER] +
                             COMPANION_COMMAND_OFFSET) / 2];
        if (command == COMPANION_COMMAND_SLEEP) {
            *msm5xxx_poc_companion_word(c, COMPANION_STATE_WORD) = 0;
        } else if (command == COMPANION_COMMAND_PANEL_ON) {
            *msm5xxx_poc_companion_word(c, COMPANION_PANEL_WORD) =
                COMPANION_PANEL_ON;
        }
        *box |= COMPANION_BOX_EMPTY;
    }
}

/* The falling GPIO edge wakes the companion and asks for the display bus. */
static void msm5xxx_poc_companion_pulse(MSM5xxxPOCCompanion *c)
{
    uint16_t *state = msm5xxx_poc_companion_word(c, COMPANION_STATE_WORD);
    uint16_t *grant = msm5xxx_poc_companion_word(c, COMPANION_GRANT_WORD);
    uint16_t *panel = msm5xxx_poc_companion_word(c, COMPANION_PANEL_WORD);

    if (!c->running) {
        return;
    }
    if (!*state) {
        *state = 1;
    }
    if (!*grant) {
        *grant = 1;
    }
    if (*panel == COMPANION_PANEL_ASK) {
        *panel = COMPANION_PANEL_ON;
    }
}

static uint64_t msm5xxx_poc_companion_gpio_read(void *opaque, hwaddr offset,
                                                unsigned size)
{
    MSM5xxxPOCCompanion *c = opaque;

    return msm5xxx_poc_backing_read(c->gpio_backing, offset, size);
}

static void msm5xxx_poc_companion_gpio_write(void *opaque, hwaddr offset,
                                             uint64_t value, unsigned size)
{
    MSM5xxxPOCCompanion *c = opaque;
    uint8_t falling = c->gpio & ~value;

    msm5xxx_poc_backing_write(c->gpio_backing, offset, value, size);
    c->gpio = value;
    if (falling & c->wake_mask) {
        msm5xxx_poc_companion_pulse(c);
    }
}

static void msm5xxx_poc_companion_lcd_write(void *opaque, hwaddr offset,
                                            uint64_t value, unsigned size)
{
    uint32_t *port = opaque;

    msm5xxx_poc_lcd_trace_write(msm5xxx_poc_companion.machine, *port + offset,
                                value, size);
}

/* Display memory cannot be read back: the panel is decoded outside QEMU. */
static uint64_t msm5xxx_poc_companion_lcd_read(void *opaque, hwaddr offset,
                                               unsigned size)
{
    (void)opaque;
    (void)offset;
    return (1ULL << (size * 8)) - 1;
}

static const MemoryRegionOps msm5xxx_poc_companion_memory_ops = {
    .read = msm5xxx_poc_companion_memory_read,
    .write = msm5xxx_poc_companion_memory_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 2, .max_access_size = 4 },
    .impl = { .min_access_size = 2, .max_access_size = 2 },
};

static const MemoryRegionOps msm5xxx_poc_companion_gate_ops = {
    .read = msm5xxx_poc_companion_gate_read,
    .write = msm5xxx_poc_companion_gate_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
};

static const MemoryRegionOps msm5xxx_poc_companion_gpio_ops = {
    .read = msm5xxx_poc_companion_gpio_read,
    .write = msm5xxx_poc_companion_gpio_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 1 },
};

static const MemoryRegionOps msm5xxx_poc_companion_lcd_ops = {
    .read = msm5xxx_poc_companion_lcd_read,
    .write = msm5xxx_poc_companion_lcd_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2 },
};

/* Read exactly count colon-separated hexadecimal fields. */
static bool msm5xxx_poc_companion_fields(const char *text, uint32_t *fields,
                                         unsigned count)
{
    const char *end;
    unsigned long parsed;

    for (unsigned i = 0; i < count; i++) {
        if (!text || !g_ascii_isxdigit(*text) ||
            qemu_strtoul(text, &end, 16, &parsed) || parsed > UINT32_MAX ||
            *end != (i + 1 == count ? '\0' : ':')) {
            return false;
        }
        fields[i] = parsed;
        text = end + 1;
    }
    return true;
}

static bool msm5xxx_poc_companion_bus_address(uint32_t address, uint32_t size)
{
    return address >= 0x02800000 && address < 0x03000000 &&
           !(address & (size - 1));
}

static char *msm5xxx_poc_get_companion(Object *obj, Error **errp)
{
    MSM5xxxPOCCompanion *c = &msm5xxx_poc_companion;
    GString *text = g_string_new("");

    (void)obj;
    (void)errp;
    for (unsigned i = 0; c->enabled && i < COMPANION_FIELDS; i++) {
        g_string_append_printf(text, "%s%x", i ? ":" : "", c->link[i]);
    }
    return g_string_free(text, false);
}

static void msm5xxx_poc_set_companion(Object *obj, const char *value,
                                      Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    MSM5xxxPOCCompanion *c = &msm5xxx_poc_companion;
    uint32_t link[COMPANION_FIELDS];
    bool valid = !s->cpu && !c->enabled &&
                 msm5xxx_poc_companion_fields(value, link, COMPANION_FIELDS);

    for (unsigned i = COMPANION_GATE; valid && i <= COMPANION_READ; i++) {
        valid = msm5xxx_poc_companion_bus_address(link[i], COMPANION_WINDOW);
        for (unsigned j = COMPANION_GATE; j < i; j++) {
            valid = valid && link[i] != link[j];
        }
    }
    for (unsigned i = COMPANION_READY_WORD; valid && i < COMPANION_FIELDS;
         i++) {
        valid = !(link[i] & 1) &&
                link[i] < COMPANION_WINDOW - COMPANION_COMMAND_OFFSET;
        for (unsigned j = COMPANION_READY_WORD; j < i; j++) {
            valid = valid && link[i] != link[j];
        }
    }
    if (!valid || link[COMPANION_GPIO] & 1 ||
        link[COMPANION_GPIO] < 0x03000000 ||
        link[COMPANION_GPIO] >= 0x03001000 || !link[COMPANION_MASK] ||
        link[COMPANION_MASK] > 0x8000 ||
        link[COMPANION_MASK] & (link[COMPANION_MASK] - 1)) {
        error_setg(errp, "companion-mailbox requires GATE:WRITE:READ:GPIO:MASK:"
                   "READY:GRANT:STATE:PANEL:BOX:BUFFER");
        return;
    }
    memcpy(c->link, link, sizeof(link));
    c->enabled = true;
}

static char *msm5xxx_poc_get_companion_lcd(Object *obj, Error **errp)
{
    MSM5xxxPOCCompanion *c = &msm5xxx_poc_companion;

    (void)obj;
    (void)errp;
    return c->lcd[0] ? g_strdup_printf("%x:%x", c->lcd[0], c->lcd[1]) :
                       g_strdup("");
}

static void msm5xxx_poc_set_companion_lcd(Object *obj, const char *value,
                                          Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    MSM5xxxPOCCompanion *c = &msm5xxx_poc_companion;
    uint32_t lcd[2];

    if (s->cpu || c->lcd[0] || !msm5xxx_poc_companion_fields(value, lcd, 2) ||
        !msm5xxx_poc_companion_bus_address(lcd[0], COMPANION_WINDOW) ||
        !msm5xxx_poc_companion_bus_address(lcd[1], COMPANION_WINDOW) ||
        lcd[0] == lcd[1]) {
        error_setg(errp, "companion-lcd requires distinct MAIN:SECONDARY ports "
                   "on the companion chip select");
        return;
    }
    memcpy(c->lcd, lcd, sizeof(lcd));
}

static void msm5xxx_poc_companion_class_init(ObjectClass *oc)
{
    object_class_property_add_str(oc, "companion-mailbox",
                                  msm5xxx_poc_get_companion,
                                  msm5xxx_poc_set_companion);
    object_class_property_set_description(
        oc, "companion-mailbox",
        "Companion processor shared memory, gate and wake line");
    object_class_property_add_str(oc, "companion-lcd",
                                  msm5xxx_poc_get_companion_lcd,
                                  msm5xxx_poc_set_companion_lcd);
    object_class_property_set_description(
        oc, "companion-lcd",
        "Display ports on the companion processor's chip select");
}

static void msm5xxx_poc_companion_map(MSM5xxxPOCMachineState *s,
                                      MemoryRegion *region,
                                      const MemoryRegionOps *ops, void *opaque,
                                      const char *name, hwaddr address,
                                      uint64_t size, int priority)
{
    memory_region_init_io(region, OBJECT(s), ops, opaque, name, size);
    memory_region_add_subregion_overlap(get_system_memory(), address, region,
                                        priority);
}

static void msm5xxx_poc_companion_block_init(MSM5xxxPOCMachineState *s)
{
    MSM5xxxPOCCompanion *c = &msm5xxx_poc_companion;
    MemoryRegionSection section;
    /* Own only the byte of the wake line: inputs share the other one. */
    unsigned lane = c->link[COMPANION_MASK] > 0xff;
    hwaddr gpio = c->link[COMPANION_GPIO] + lane;
    bool free;

    c->machine = s;
    if (!c->enabled) {
        if (c->lcd[0]) {
            error_report("companion-lcd requires companion-mailbox");
            exit(EXIT_FAILURE);
        }
        return;
    }
    c->wake_mask = c->link[COMPANION_MASK] >> (lane * 8);
    section = memory_region_find(get_system_memory(), gpio, 1);
    free = section.mr == &s->msm;
    if (section.mr) {
        memory_region_unref(section.mr);
    }
    if (!free) {
        error_report("companion-mailbox wake line has another owner");
        exit(EXIT_FAILURE);
    }
    c->gpio_backing = (uint8_t *)memory_region_get_ram_ptr(&s->msm) +
                      section.offset_within_region;
    msm5xxx_poc_companion_map(s, &c->gpio_region,
                              &msm5xxx_poc_companion_gpio_ops, c,
                              "msm5xxx-poc.companion-gpio", gpio, 1, 1);
    /* Any detected owner of the chip select keeps priority. */
    msm5xxx_poc_companion_map(s, &c->gate_region,
                              &msm5xxx_poc_companion_gate_ops, c,
                              "msm5xxx-poc.companion-gate",
                              c->link[COMPANION_GATE], COMPANION_WINDOW, -2);
    for (unsigned i = 0; i < 2; i++) {
        msm5xxx_poc_companion_map(s, &c->memory_region[i],
                                  &msm5xxx_poc_companion_memory_ops, c,
                                  "msm5xxx-poc.companion-memory",
                                  c->link[COMPANION_WRITE + i],
                                  COMPANION_WINDOW, -2);
        if (c->lcd[0]) {
            msm5xxx_poc_companion_map(s, &c->lcd_region[i],
                                      &msm5xxx_poc_companion_lcd_ops,
                                      &c->lcd[i],
                                      "msm5xxx-poc.companion-lcd", c->lcd[i],
                                      4, -2);
        }
    }
    if (c->lcd[0]) {
        msm5xxx_poc_companion_map(s, &c->lcd_read_region,
                                  &msm5xxx_poc_companion_lcd_ops, &c->lcd[0],
                                  "msm5xxx-poc.companion-lcd-read",
                                  c->link[COMPANION_READ] + c->lcd[0] -
                                  c->link[COMPANION_WRITE], 4, -2);
    }
}

static void msm5xxx_poc_companion_block_reset(MSM5xxxPOCMachineState *s)
{
    MSM5xxxPOCCompanion *c = &msm5xxx_poc_companion;

    (void)s;
    c->running = false;
    c->gpio = 0;
    memset(c->memory, 0, sizeof(c->memory));
}

static MSM5xxxPOCBlock msm5xxx_poc_companion_block = {
    .name = "companion",
    .class_init = msm5xxx_poc_companion_class_init,
    .init = msm5xxx_poc_companion_block_init,
    .reset = msm5xxx_poc_companion_block_reset,
};
MSM5XXX_POC_BLOCK(msm5xxx_poc_companion_block)
