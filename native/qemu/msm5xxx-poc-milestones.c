/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "msm5xxx-poc-internal.h"
#include "system/memory.h"

#define TYPE_MSM5XXX_BOOT_STAGE_STATE "msm5xxx-boot-stage-state"
#define BOOT_STAGE_COUNT 8
#define BOOT_STAGE_RESET_VECTOR_BYTES 32
#define BOOT_STAGE_RAM_REGIONS 1
/* shortcut: four distinct external RAM pages mark bulk initialization; upgrade if code evidence supports a byte-volume threshold. */
#define BOOT_STAGE_BULK_PAGES 4
#define BOOT_STAGE_LCD_WINDOW_SHIFT 12
/* shortcut: 4096 touched 4 KiB windows; raise if a run reports overflow. */
#define BOOT_STAGE_LCD_WINDOW_LIMIT 4096
/* shortcut: track 4096 distinct port addresses; raise if a run reports overflow. */
#define BOOT_STAGE_LCD_PORT_LIMIT 4096
/* shortcut: four writes per port expose initial command/data bytes; raise if a longer prefix is needed. */
#define BOOT_STAGE_LCD_FIRST_WRITES 4
#define BOOT_STAGE_LCD_FIRST_BYTES 16

typedef struct MSM5xxxBootStageLCDWrite {
    uint32_t address;
    uint64_t value;
    uint8_t size;
} MSM5xxxBootStageLCDWrite;

typedef struct MSM5xxxBootStageLCDPort {
    uint32_t address;
    uint64_t writes;
    uint64_t first_time_ns;
    uint32_t first_pc;
    uint8_t first_write_count;
    uint8_t first_byte_count;
    uint8_t first_bytes[BOOT_STAGE_LCD_FIRST_BYTES];
    MSM5xxxBootStageLCDWrite first_writes[BOOT_STAGE_LCD_FIRST_WRITES];
} MSM5xxxBootStageLCDPort;

typedef struct MSM5xxxBootStageLCDWindow {
    uint32_t base;
    uint64_t writes;
    GHashTable *ports;
} MSM5xxxBootStageLCDWindow;

typedef struct MSM5xxxBootStageState {
    Object parent;
    uint32_t reset_pc;
    bool reset_pc_valid;
    uint64_t counts[BOOT_STAGE_COUNT];
    uint64_t times_ns[BOOT_STAGE_COUNT];
    uint32_t pcs[BOOT_STAGE_COUNT];
    uint32_t addresses[BOOT_STAGE_COUNT];
    GByteArray *ram_pages[BOOT_STAGE_RAM_REGIONS];
    uint64_t external_ram_dirty_pages;
    GHashTable *lcd_windows;
    uint64_t lcd_window_overflow_writes;
    uint64_t lcd_port_overflow_writes;
    uint32_t lcd_port_count;
} MSM5xxxBootStageState;

static void boot_stage_lcd_window_free(gpointer data)
{
    MSM5xxxBootStageLCDWindow *window = data;

    if (window) {
        g_clear_pointer(&window->ports, g_hash_table_unref);
        g_free(window);
    }
}

static MSM5xxxBootStageState *boot_stage_state(Object *obj, bool create)
{
    Object *child = object_resolve_path_component(obj, "boot-stage-state");

    if (!child && create) {
        child = object_new(TYPE_MSM5XXX_BOOT_STAGE_STATE);
        object_property_add_child(obj, "boot-stage-state", child);
        object_unref(child);
        child = object_resolve_path_component(obj, "boot-stage-state");
    }
    return (MSM5xxxBootStageState *)child;
}

static void boot_stage_record(MSM5xxxBootStageState *state, unsigned stage,
                              uint32_t pc, uint32_t address)
{
    unsigned index;

    if (!state || stage < 1 || stage > BOOT_STAGE_COUNT) {
        return;
    }
    index = stage - 1;
    if (state->counts[index] == UINT64_MAX) {
        return;
    }
    if (!state->counts[index]) {
        state->times_ns[index] = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
        state->pcs[index] = pc;
        state->addresses[index] = address;
    }
    state->counts[index]++;
}

static bool boot_stage_left_reset_vector(uint32_t reset_pc, uint32_t pc)
{
    uint64_t vector_base = reset_pc & ~(BOOT_STAGE_RESET_VECTOR_BYTES - 1);

    return pc < vector_base ||
        (uint64_t)pc >= vector_base + BOOT_STAGE_RESET_VECTOR_BYTES;
}

static void boot_stage_regions(MSM5xxxPOCMachineState *s,
                               MemoryRegion *regions[BOOT_STAGE_RAM_REGIONS],
                               uint64_t sizes[BOOT_STAGE_RAM_REGIONS],
                               uint32_t bases[BOOT_STAGE_RAM_REGIONS])
{
    regions[0] = s->external_ram_size ? &s->external_ram : NULL;
    sizes[0] = s->external_ram_size;
    bases[0] = s->external_ram_base;
}

static bool boot_stage_mark_external_ram_page(MSM5xxxBootStageState *state,
                                              uint64_t page)
{
    GByteArray *pages = state->ram_pages[0];

    if (!pages || page >= pages->len || pages->data[page]) {
        return false;
    }
    pages->data[page] = 1;
    if (state->external_ram_dirty_pages != UINT64_MAX) {
        state->external_ram_dirty_pages++;
    }
    return state->external_ram_dirty_pages >= BOOT_STAGE_BULK_PAGES;
}

static void boot_stage_log_ram(MSM5xxxPOCMachineState *s, bool enable)
{
    MemoryRegion *regions[BOOT_STAGE_RAM_REGIONS];
    uint64_t sizes[BOOT_STAGE_RAM_REGIONS];
    uint32_t bases[BOOT_STAGE_RAM_REGIONS];
    unsigned i;

    boot_stage_regions(s, regions, sizes, bases);
    for (i = 0; i < BOOT_STAGE_RAM_REGIONS; i++) {
        if (regions[i] && sizes[i] && memory_region_is_ram(regions[i])) {
            memory_region_set_log(regions[i], enable, DIRTY_MEMORY_VGA);
        }
    }
}

static void boot_stage_prepare_pages(MSM5xxxPOCMachineState *s,
                                     MSM5xxxBootStageState *state)
{
    MemoryRegion *regions[BOOT_STAGE_RAM_REGIONS];
    uint64_t sizes[BOOT_STAGE_RAM_REGIONS];
    uint32_t bases[BOOT_STAGE_RAM_REGIONS];
    unsigned i;

    boot_stage_regions(s, regions, sizes, bases);
    for (i = 0; i < BOOT_STAGE_RAM_REGIONS; i++) {
        uint64_t pages;

        if (!regions[i] || !sizes[i] || !memory_region_is_ram(regions[i])) {
            continue;
        }
        pages = (sizes[i] + TARGET_PAGE_SIZE - 1) / TARGET_PAGE_SIZE;
        if (pages <= G_MAXUINT) {
            g_byte_array_set_size(state->ram_pages[i], (guint)pages);
            memset(state->ram_pages[i]->data, 0, (gsize)pages);
        }
    }
}

static void boot_stage_sample_ram(MSM5xxxPOCMachineState *s,
                                  MSM5xxxBootStageState *state,
                                  uint32_t pc)
{
    MemoryRegion *regions[BOOT_STAGE_RAM_REGIONS];
    uint64_t sizes[BOOT_STAGE_RAM_REGIONS];
    uint32_t bases[BOOT_STAGE_RAM_REGIONS];
    unsigned i;

    boot_stage_regions(s, regions, sizes, bases);
    for (i = 0; i < BOOT_STAGE_RAM_REGIONS; i++) {
        MemoryRegion *region = regions[i];
        DirtyBitmapSnapshot *snapshot;
        uint64_t offset;

        if (!region || !sizes[i] || !state->ram_pages[i] ||
            !state->ram_pages[i]->len || !memory_region_is_ram(region)) {
            continue;
        }
        snapshot = memory_region_snapshot_and_clear_dirty(
            region, 0, sizes[i], DIRTY_MEMORY_VGA);
        if (!snapshot) {
            continue;
        }
        if (memory_region_snapshot_get_dirty(region, snapshot, 0, sizes[i])) {
            for (offset = 0; offset < sizes[i]; offset += TARGET_PAGE_SIZE) {
                uint64_t page = offset / TARGET_PAGE_SIZE;
                uint64_t span = MIN((uint64_t)TARGET_PAGE_SIZE,
                                    sizes[i] - offset);

                if (page >= state->ram_pages[i]->len ||
                    !memory_region_snapshot_get_dirty(region, snapshot,
                                                      offset, span) ||
                    state->ram_pages[i]->data[page]) {
                    continue;
                }
                if (boot_stage_mark_external_ram_page(state, page)) {
                    boot_stage_record(state, 2, pc, bases[i] + offset);
                    break;
                }
            }
        }
        g_free(snapshot);
        if (state->counts[1]) {
            return;
        }
    }
}

static void boot_stage_lcd_write(MSM5xxxPOCMachineState *s,
                                 MSM5xxxBootStageState *state,
                                 hwaddr address, uint64_t value,
                                 unsigned size)
{
    uint32_t base, window_key, port_key;
    guint *stored_key;
    unsigned i;
    MSM5xxxBootStageLCDWindow *window;
    MSM5xxxBootStageLCDPort *port;

    if (!state->lcd_windows || address > UINT32_MAX) {
        state->lcd_window_overflow_writes++;
        return;
    }
    base = (uint32_t)address & ~((1u << BOOT_STAGE_LCD_WINDOW_SHIFT) - 1);
    window_key = base;
    window = g_hash_table_lookup(state->lcd_windows, &window_key);
    if (!window) {
        if (g_hash_table_size(state->lcd_windows) >=
            BOOT_STAGE_LCD_WINDOW_LIMIT) {
            state->lcd_window_overflow_writes++;
            return;
        }
        window = g_new0(MSM5xxxBootStageLCDWindow, 1);
        window->base = base;
        window->ports = g_hash_table_new_full(g_int_hash, g_int_equal,
                                               g_free, g_free);
        stored_key = g_new(guint, 1);
        *stored_key = window_key;
        g_hash_table_insert(state->lcd_windows, stored_key, window);
    }
    if (window->writes != UINT64_MAX) {
        window->writes++;
    }
    port_key = (uint32_t)address;
    port = g_hash_table_lookup(window->ports, &port_key);
    if (!port) {
        if (state->lcd_port_count >= BOOT_STAGE_LCD_PORT_LIMIT) {
            state->lcd_port_overflow_writes++;
            return;
        }
        port = g_new0(MSM5xxxBootStageLCDPort, 1);
        port->address = port_key;
        port->first_time_ns = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL);
        if (s->cpu) {
            CPUClass *cc = CPU_GET_CLASS(s->cpu);

            port->first_pc = cc->get_pc(CPU(s->cpu));
        }
        stored_key = g_new(guint, 1);
        *stored_key = port_key;
        g_hash_table_insert(window->ports, stored_key, port);
        state->lcd_port_count++;
    }
    if (port->writes != UINT64_MAX) {
        port->writes++;
    }
    if (port->first_write_count < BOOT_STAGE_LCD_FIRST_WRITES) {
        MSM5xxxBootStageLCDWrite *write =
            &port->first_writes[port->first_write_count++];

        write->address = (uint32_t)address;
        write->value = value;
        write->size = size <= UINT8_MAX ? size : UINT8_MAX;
    }
    for (i = 0; i < size && i < sizeof(value) &&
         port->first_byte_count < BOOT_STAGE_LCD_FIRST_BYTES; i++) {
        port->first_bytes[port->first_byte_count++] = value >> (8 * i);
    }
}

void msm5xxx_poc_milestones_sample(MSM5xxxPOCMachineState *s, uint32_t pc)
{
    MSM5xxxBootStageState *state = boot_stage_state(OBJECT(s), false);

    if (!state) {
        return;
    }
    /* shortcut: stages 1 and 2 are first observed at the 33 ms telemetry tick; upgrade if instruction-level observation is added. */
    if (!state->counts[0] && state->reset_pc_valid &&
        boot_stage_left_reset_vector(state->reset_pc, pc)) {
        boot_stage_record(state, 1, pc, 0);
    }
    if (!state->counts[1]) {
        boot_stage_sample_ram(s, state, pc);
    }
}

void msm5xxx_poc_milestones_lcd_write(MSM5xxxPOCMachineState *s,
                                       hwaddr address, uint64_t value,
                                       unsigned size)
{
    MSM5xxxBootStageState *state = boot_stage_state(OBJECT(s), false);

    if (!state) {
        return;
    }
    boot_stage_lcd_write(s, state, address, value, size);
}

static char *boot_stage_observation_get(Object *obj, Error **errp)
{
    MSM5xxxBootStageState *state = boot_stage_state(obj, false);
    GString *value = g_string_new("{\"counts\":[");
    GHashTableIter window_iter, port_iter;
    gpointer item, port_item;
    unsigned i;

    for (i = 0; i < BOOT_STAGE_COUNT; i++) {
        g_string_append_printf(value, "%s%" PRIu64,
                               i ? "," : "", state ? state->counts[i] : 0);
    }
    g_string_append(value, "],\"times_ns\":[");
    for (i = 0; i < BOOT_STAGE_COUNT; i++) {
        g_string_append_printf(value, "%s%" PRIu64,
                               i ? "," : "", state ? state->times_ns[i] : 0);
    }
    g_string_append(value, "],\"pcs\":[");
    for (i = 0; i < BOOT_STAGE_COUNT; i++) {
        g_string_append_printf(value, "%s%" PRIu32,
                               i ? "," : "", state ? state->pcs[i] : 0);
    }
    g_string_append(value, "],\"addresses\":[");
    for (i = 0; i < BOOT_STAGE_COUNT; i++) {
        g_string_append_printf(value, "%s%" PRIu32,
                               i ? "," : "", state ? state->addresses[i] : 0);
    }
    g_string_append_printf(value, "],\"external_ram_dirty_pages\":%" PRIu64
                           ",\"lcd_window_overflow_writes\":%" PRIu64
                           ",\"lcd_port_overflow_writes\":%" PRIu64
                           ",\"lcd_windows\":[",
                           state ? state->external_ram_dirty_pages : 0,
                           state ? state->lcd_window_overflow_writes : 0,
                           state ? state->lcd_port_overflow_writes : 0);
    if (state && state->lcd_windows) {
        bool first_window = true;

        g_hash_table_iter_init(&window_iter, state->lcd_windows);
        while (g_hash_table_iter_next(&window_iter, NULL, &item)) {
            MSM5xxxBootStageLCDWindow *window = item;
            bool first_port = true;

            if (!first_window) {
                g_string_append_c(value, ',');
            }
            first_window = false;
            g_string_append_printf(value, "{\"base\":%" PRIu32
                                   ",\"writes\":%" PRIu64
                                   ",\"ports\":[", window->base,
                                   window->writes);
            g_hash_table_iter_init(&port_iter, window->ports);
            while (g_hash_table_iter_next(&port_iter, NULL, &port_item)) {
                MSM5xxxBootStageLCDPort *port = port_item;
                unsigned j;

                if (!first_port) {
                    g_string_append_c(value, ',');
                }
                first_port = false;
                g_string_append_printf(value, "{\"address\":%" PRIu32
                                       ",\"writes\":%" PRIu64
                                       ",\"first_time_ns\":%" PRIu64
                                       ",\"first_pc\":%" PRIu32
                                       ",\"first_bytes\":[", port->address,
                                       port->writes, port->first_time_ns,
                                       port->first_pc);
                for (j = 0; j < port->first_byte_count; j++) {
                    g_string_append_printf(value, "%s%u", j ? "," : "",
                                           port->first_bytes[j]);
                }
                g_string_append(value, "],\"first_writes\":[");
                for (j = 0; j < port->first_write_count; j++) {
                    MSM5xxxBootStageLCDWrite *write =
                        &port->first_writes[j];

                    g_string_append_printf(value,
                        "%s{\"address\":%" PRIu32
                        ",\"size\":%u,\"value\":%" PRIu64 "}",
                        j ? "," : "", write->address, write->size,
                        write->value);
                }
                g_string_append(value, "]}");
            }
            g_string_append(value, "]}");
        }
    }
    g_string_append(value, "]}");
    return g_string_free(value, false);
}

static void boot_stage_reset(MSM5xxxPOCMachineState *s)
{
    MSM5xxxBootStageState *state = boot_stage_state(OBJECT(s), false);
    MemoryRegion *regions[BOOT_STAGE_RAM_REGIONS];
    uint64_t sizes[BOOT_STAGE_RAM_REGIONS];
    uint32_t bases[BOOT_STAGE_RAM_REGIONS];
    CPUClass *cc;
    unsigned i;

    if (!state) {
        return;
    }
    memset(state->counts, 0, sizeof(state->counts));
    memset(state->times_ns, 0, sizeof(state->times_ns));
    memset(state->pcs, 0, sizeof(state->pcs));
    memset(state->addresses, 0, sizeof(state->addresses));
    state->external_ram_dirty_pages = 0;
    state->lcd_window_overflow_writes = 0;
    state->lcd_port_overflow_writes = 0;
    state->lcd_port_count = 0;
    if (state->lcd_windows) {
        g_hash_table_remove_all(state->lcd_windows);
    }
    boot_stage_prepare_pages(s, state);
    boot_stage_log_ram(s, true);
    boot_stage_regions(s, regions, sizes, bases);
    for (i = 0; i < BOOT_STAGE_RAM_REGIONS; i++) {
        if (regions[i] && sizes[i] && memory_region_is_ram(regions[i])) {
            memory_region_reset_dirty(regions[i], 0, sizes[i], DIRTY_MEMORY_VGA);
        }
    }
    if (s->cpu) {
        cc = CPU_GET_CLASS(s->cpu);
        state->reset_pc = cc->get_pc(CPU(s->cpu));
        state->reset_pc_valid = true;
    } else {
        state->reset_pc_valid = false;
    }
}

static void boot_stage_init(MSM5xxxPOCMachineState *s)
{
    MSM5xxxBootStageState *state = boot_stage_state(OBJECT(s), true);

    if (!state) {
        return;
    }
    for (unsigned i = 0; i < BOOT_STAGE_RAM_REGIONS; i++) {
        if (!state->ram_pages[i]) {
            state->ram_pages[i] = g_byte_array_new();
        }
    }
    if (!state->lcd_windows) {
        state->lcd_windows = g_hash_table_new_full(g_int_hash, g_int_equal,
                                                   g_free,
                                                   boot_stage_lcd_window_free);
    }
    boot_stage_prepare_pages(s, state);
    boot_stage_log_ram(s, true);
}

static void boot_stage_class_init(ObjectClass *oc)
{
    object_class_property_add_str(oc, "boot-stage-observation",
                                  boot_stage_observation_get, NULL);
    object_class_property_set_description(
        oc, "boot-stage-observation",
        "Read-only boot stage counters, virtual timestamps, PCs and RAM write pages");
}

static void boot_stage_state_finalize(Object *obj)
{
    MSM5xxxBootStageState *state = (MSM5xxxBootStageState *)obj;
    unsigned i;

    for (i = 0; i < BOOT_STAGE_RAM_REGIONS; i++) {
        g_clear_pointer(&state->ram_pages[i], g_byte_array_unref);
    }
    g_clear_pointer(&state->lcd_windows, g_hash_table_unref);
}

static const TypeInfo boot_stage_state_type = {
    .name = TYPE_MSM5XXX_BOOT_STAGE_STATE,
    .parent = TYPE_OBJECT,
    .instance_size = sizeof(MSM5xxxBootStageState),
    .instance_finalize = boot_stage_state_finalize,
};

static void boot_stage_register_types(void)
{
    type_register_static(&boot_stage_state_type);
}
type_init(boot_stage_register_types)

static MSM5xxxPOCBlock boot_stage_block = {
    .name = "boot-stage",
    .class_init = boot_stage_class_init,
    .init = boot_stage_init,
    .reset = boot_stage_reset,
};
MSM5XXX_POC_BLOCK(boot_stage_block)
