#include "msm5xxx-poc-internal.h"
#include "system/runstate.h"

static char *msm5xxx_poc_get_mdocplus(Object *obj, Error **errp);
static void msm5xxx_poc_set_mdocplus(Object *obj, const char *value,
                                     Error **errp);
static char *msm5xxx_poc_get_companion_link(Object *obj, Error **errp);
static void msm5xxx_poc_set_companion_link(Object *obj, const char *value,
                                           Error **errp);
static char *msm5xxx_poc_get_signal_memory(Object *obj, Error **errp);
static void msm5xxx_poc_set_signal_memory(Object *obj, const char *value,
                                          Error **errp);
static char *msm5xxx_poc_get_ldr_unaligned_range(Object *obj, Error **errp);
static void msm5xxx_poc_set_ldr_unaligned_range(Object *obj, const char *value,
                                                  Error **errp);
static char *msm5xxx_poc_get_external_intel_nv(Object *obj, Error **errp);
static void msm5xxx_poc_set_external_intel_nv(Object *obj, const char *value,
                                             Error **errp);
static bool msm5xxx_poc_get_primary_x16_write_while_suspended(
    Object *obj, Error **errp);
static void msm5xxx_poc_set_primary_x16_write_while_suspended(
    Object *obj, bool value, Error **errp);
static char *msm5xxx_poc_get_sio_dte_idle(Object *obj, Error **errp);
static void msm5xxx_poc_set_sio_dte_idle(Object *obj, const char *value,
                                         Error **errp);
static bool msm5xxx_poc_get_sharp_nv_wp_high(Object *obj, Error **errp);
static void msm5xxx_poc_set_sharp_nv_wp_high(Object *obj, bool value, Error **errp);
static bool msm5xxx_poc_get_sharp_nv_status_mirror(Object *obj, Error **errp);
static void msm5xxx_poc_set_sharp_nv_status_mirror(Object *obj, bool value, Error **errp);
/* split-source: bbbe0536c01de81c */


static char *msm5xxx_poc_get_mdocplus(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (!s->mdocplus_enabled) {
        return g_strdup("");
    }
    return g_strdup_printf("%x", s->mdocplus_base);
}
/* split-source-end: bbbe0536c01de81c */
/* split-source: 8b31bc018ac61fb2 */


static void msm5xxx_poc_set_mdocplus(Object *obj, const char *value,
                                     Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    const char *end;
    uint64_t parsed;

    if (s->cpu) {
        error_setg(errp, "mdocplus is immutable after initialization");
        return;
    }
    if (!value || !*value) {
        s->mdocplus_enabled = false;
        return;
    }
    if (!g_ascii_isxdigit(*value) ||
        qemu_strtou64(value, &end, 16, &parsed) < 0 || *end ||
        parsed < 0x01000000 ||
        parsed > 0x03000000 - MSM5XXX_MDOCPLUS_WINDOW ||
        (parsed & (MSM5XXX_MDOCPLUS_WINDOW - 1))) {
        error_setg(errp, "mdocplus requires a 0x2000-aligned hex base "
                   "in 01000000..02ffe000");
        return;
    }
    s->mdocplus_base = parsed;
    s->mdocplus_enabled = true;
}
/* split-source-end: 8b31bc018ac61fb2 */
/* split-source: 7a8082ce2661a527 */


static char *msm5xxx_poc_get_companion_link(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (!s->companion_base) {
        return g_strdup("");
    }
    return g_strdup_printf("%x:%x", s->companion_status, s->companion_base);
}
/* split-source-end: 7a8082ce2661a527 */
/* split-source: ff5d3d601a2a2522 */


static void msm5xxx_poc_set_companion_link(Object *obj, const char *value,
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
/* split-source-end: ff5d3d601a2a2522 */
/* split-source: aeada90cb86805a2 */


static char *msm5xxx_poc_get_signal_memory(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    GString *value = g_string_new(NULL);
    unsigned i;

    (void)errp;
    for (i = 0; i < s->signal_memory_count * 2; i++) {
        g_string_append_printf(value, "%s%x", i ? ":" : "",
                               s->signal_memory_ranges[i]);
    }
    return g_string_free(value, false);
}
/* split-source-end: aeada90cb86805a2 */
/* split-source: e7392c49581eb74f */


static void msm5xxx_poc_set_signal_memory(Object *obj, const char *value,
                                          Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint32_t fields[16];
    const char *cursor;
    unsigned count = 1, i, j;

    for (cursor = value; *cursor; cursor++) {
        count += *cursor == ':';
    }
    if (s->signal_memory_realized || s->signal_memory_count || count < 2 ||
        count > ARRAY_SIZE(fields) || count % 2 ||
        !msm5xxx_poc_boot_storage_hex(value, fields, count)) {
        goto invalid;
    }
    for (i = 0; i < count; i += 2) {
        uint64_t end = (uint64_t)fields[i] + fields[i + 1];

        if (!fields[i] || !fields[i + 1] || fields[i + 1] > 0x100000 ||
            ((fields[i] | fields[i + 1]) & 0xfff) ||
            end > UINT64_C(0x100000000)) {
            goto invalid;
        }
        for (j = 0; j < i; j += 2) {
            if ((uint64_t)fields[j] < end &&
                fields[i] < (uint64_t)fields[j] + fields[j + 1]) {
                goto invalid;
            }
        }
    }
    memcpy(s->signal_memory_ranges, fields, count * sizeof(fields[0]));
    s->signal_memory_count = count / 2;
    return;
invalid:
    error_setg(errp, "signal memory requires up to eight disjoint page-aligned BASE:LENGTH pairs before realization");
}
/* split-source-end: e7392c49581eb74f */
/* split-source: f797b3ef7ba0aa24 */


#define EXTERNAL_U32_PROPERTY(suffix, field, limit, message) \
static void msm5xxx_poc_get_##suffix(Object *obj, Visitor *v, \
    const char *propname, void *opaque, Error **errp) \
{ \
    uint32_t value = MSM5XXX_POC_MACHINE(obj)->field; \
    visit_type_uint32(v, propname, &value, errp); \
} \
static void msm5xxx_poc_set_##suffix(Object *obj, Visitor *v, \
    const char *propname, void *opaque, Error **errp) \
{ \
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj); \
    uint32_t value; \
    if (!visit_type_uint32(v, propname, &value, errp)) { return; } \
    if (s->msm.name || ((limit) && value > (limit))) { \
        error_setg(errp, message); \
        return; \
    } \
    s->field = value; \
}

/* split-source-end: f797b3ef7ba0aa24 */
/* split-source: b08ef18190b93eb8 */

EXTERNAL_U32_PROPERTY(boot_nand_size, boot_nand_size, 0x08000000,
                      "bootstrap-nand-main-size must be at most 128 MiB and set before realization")

/* split-source-end: b08ef18190b93eb8 */
/* split-source: 3a38d56579bbc500 */
EXTERNAL_U32_PROPERTY(boot_nand_word, boot_nand_word, 1,
                      "bootstrap-nand-word-interface must be zero or one and set before realization")

/* split-source-end: 3a38d56579bbc500 */
/* split-source: 8b7c67bfa4fb91fc */
EXTERNAL_U32_PROPERTY(boot_nand_identity, boot_nand_identity, 0x7fffffff,
                      "bootstrap NAND identity must be set before realization")

/* split-source-end: 8b7c67bfa4fb91fc */
/* split-source: 43eea4c0d9a5ea17 */
EXTERNAL_U32_PROPERTY(boot_nand_peripherals, boot_nand_peripherals, 7,
                      "bootstrap NAND peripheral flags must be at most seven")

/* split-source-end: 43eea4c0d9a5ea17 */
/* split-source: 1cb3c04993786591 */
EXTERNAL_U32_PROPERTY(boot_nand_data_port, boot_nand_data_port, 0,
                      "bootstrap NAND LCD data port must be set before realization")

/* split-source-end: 1cb3c04993786591 */
/* split-source: b5f200dd8c199223 */
EXTERNAL_U32_PROPERTY(boot_nand_lcd_id, boot_nand_lcd_id, UINT16_MAX,
                      "bootstrap NAND LCD identity must be set before realization")

/* split-source-end: b5f200dd8c199223 */
/* split-source: d577e9c141c039cb */
EXTERNAL_U32_PROPERTY(external_ram_base, external_ram_base, 0,
                      "external-ram-base must be set before realization")

/* split-source-end: d577e9c141c039cb */
/* split-source: 080f44489cb30980 */
EXTERNAL_U32_PROPERTY(external_ram_size, external_ram_size, UINT32_MAX,
                      "external-ram-size must be set before realization")

/* split-source-end: 080f44489cb30980 */
/* split-source: 75315942bf22963b */
EXTERNAL_U32_PROPERTY(external_strap_value, external_strap_value, UINT8_MAX,
                      "external-strap-value must be a byte set before realization")

/* split-source-end: 75315942bf22963b */
/* split-source: 6c255bb39eac4f62 */
EXTERNAL_U32_PROPERTY(external_lcd_18_data_offset,
                      external_lcd_18_data_offset, 0x80000,
                      "external-lcd-18-data-offset must be set before realization")

/* split-source-end: 6c255bb39eac4f62 */
/* split-source: ace4ac38e166caaa */
EXTERNAL_U32_PROPERTY(external_lcd_18_register_offset,
                      external_lcd_18_register_offset, 0xffe,
                      "external-lcd-18-register-offset must be set before realization")

/* split-source-end: ace4ac38e166caaa */
/* split-source: 274e5b1dedd1847f */

#define EXTERNAL_BOOL_PROPERTY(suffix, field) \
static bool msm5xxx_poc_get_##suffix(Object *obj, Error **errp) \
{ return MSM5XXX_POC_MACHINE(obj)->field; } \
static void msm5xxx_poc_set_##suffix(Object *obj, bool value, Error **errp) \
{ \
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj); \
    if (s->msm.name) { error_setg(errp, #suffix " must be set before realization"); return; } \
    s->field = value; \
}

/* split-source-end: 274e5b1dedd1847f */
/* split-source: 0a9113e645195415 */

EXTERNAL_BOOL_PROPERTY(boot_sbi_fifo, boot_sbi_fifo)

/* split-source-end: 0a9113e645195415 */
/* split-source: c949cc9d93b86d01 */
EXTERNAL_BOOL_PROPERTY(boot_output_580, boot_output_580)

/* split-source-end: c949cc9d93b86d01 */
/* split-source: 32a7a304f312dd64 */
EXTERNAL_BOOL_PROPERTY(boot_ebi_config, boot_ebi_config)

/* split-source-end: 32a7a304f312dd64 */
/* split-source: 794e3be742def261 */
EXTERNAL_BOOL_PROPERTY(boot_output_600, boot_output_600)

/* split-source-end: 794e3be742def261 */
/* split-source: c925acc07ff72730 */
EXTERNAL_BOOL_PROPERTY(boot_output_880, boot_output_880)

/* split-source-end: c925acc07ff72730 */
/* split-source: 6a2b8be588f23d46 */
EXTERNAL_BOOL_PROPERTY(boot_rex_timer, boot_rex_timer)

/* split-source-end: 6a2b8be588f23d46 */
/* split-source: a91d1b337047d361 */
EXTERNAL_BOOL_PROPERTY(boot_power_key, boot_power_key)

/* split-source-end: a91d1b337047d361 */
/* split-source: 463d075f2036ee89 */
EXTERNAL_U32_PROPERTY(boot_wake_input, boot_wake_input, UINT8_MAX,
                      "boot-wake-input must be a source-bound GPIO mask before realization")

/* split-source-end: 463d075f2036ee89 */
/* split-source: e00f22e4c3a82c61 */
EXTERNAL_BOOL_PROPERTY(byte_dcs_lcd, byte_dcs_lcd)

/* split-source-end: e00f22e4c3a82c61 */
/* split-source: 1129336f31f1d6d9 */
EXTERNAL_BOOL_PROPERTY(boot_status_nor, boot_status_nor)

/* split-source-end: 1129336f31f1d6d9 */
/* split-source: cdfe833593187336 */
EXTERNAL_BOOL_PROPERTY(serial_rf_synth, serial_rf_synth)

/* split-source-end: cdfe833593187336 */
/* split-source: 14d1c3e9bff13b29 */
EXTERNAL_BOOL_PROPERTY(boot_w18, boot_w18)

/* split-source-end: 14d1c3e9bff13b29 */
/* split-source: dc46c9a71f1bf2e4 */
EXTERNAL_BOOL_PROPERTY(boot_legacy_clock, boot_legacy_clock)

/* split-source-end: dc46c9a71f1bf2e4 */
/* split-source: b856ebc92300c070 */
EXTERNAL_BOOL_PROPERTY(boot_legacy_map, boot_legacy_map)

/* split-source-end: b856ebc92300c070 */
/* split-source: 740eb4ef174ee99e */
static char *msm5xxx_poc_get_ldr_unaligned_range(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (s->ldr_unaligned_start == s->ldr_unaligned_end) {
        return g_strdup("");
    }
    return g_strdup_printf("%x:%x", s->ldr_unaligned_start,
                           s->ldr_unaligned_end);
}
/* split-source-end: 740eb4ef174ee99e */
/* split-source: dc26eb701663a000 */


static void msm5xxx_poc_set_ldr_unaligned_range(Object *obj, const char *value,
                                                  Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    const char *end;
    uint64_t start, limit;

    if (s->msm.name || !value || !g_ascii_isxdigit(*value) ||
        qemu_strtou64(value, &end, 16, &start) || *end != ':' ||
        !g_ascii_isxdigit(end[1]) ||
        qemu_strtou64(end + 1, &end, 16, &limit) || *end ||
        start > UINT32_MAX || limit > UINT32_MAX ||
        ((start | limit) & 1) || start >= limit || limit - start > 0x400) {
        error_setg(errp, "ldr-unaligned-range must be an aligned increasing "
                         "START:END range of at most 0x400 bytes");
        return;
    }
    s->ldr_unaligned_start = start;
    s->ldr_unaligned_end = limit;
}
/* split-source-end: dc26eb701663a000 */
/* split-source: 36c1bd737227bcc3 */


/* split-source-end: 36c1bd737227bcc3 */
/* split-source: 54c9420319dc0db3 */
EXTERNAL_BOOL_PROPERTY(boot_legacy_services, boot_legacy_services)

/* split-source-end: 54c9420319dc0db3 */
/* split-source: de979e5a7ecefd97 */
EXTERNAL_BOOL_PROPERTY(boot_dual_nor, boot_dual_nor)

/* split-source-end: de979e5a7ecefd97 */
/* split-source: 626869febc3134b3 */
EXTERNAL_BOOL_PROPERTY(boot_dual_nor_wide_lcd, boot_dual_nor_wide_lcd)

/* split-source-end: 626869febc3134b3 */
/* split-source: 4889188f7f41d479 */
EXTERNAL_BOOL_PROPERTY(boot_dual_nor_low_lcd, boot_dual_nor_low_lcd)

/* split-source-end: 4889188f7f41d479 */
/* split-source: d7062b6617391e93 */
EXTERNAL_BOOL_PROPERTY(standalone_boot_events, standalone_boot_events)

/* split-source-end: d7062b6617391e93 */
/* split-source: d34bc5552ae5f086 */
EXTERNAL_BOOL_PROPERTY(a80_timer, a80_timer_enabled)

/* split-source-end: d34bc5552ae5f086 */
/* split-source: aad77cfac0f4558a */
EXTERNAL_BOOL_PROPERTY(external_cs09, external_cs09_enabled)

/* split-source-end: aad77cfac0f4558a */
/* split-source: f5ed90a18649166c */
EXTERNAL_BOOL_PROPERTY(external_cs0a, external_cs0a_enabled)

/* split-source-end: f5ed90a18649166c */
/* split-source: 2599a19fa75302e4 */
EXTERNAL_BOOL_PROPERTY(external_indexed_18, external_indexed_18)

/* split-source-end: 2599a19fa75302e4 */
/* split-source: 67cc9453adb91972 */
EXTERNAL_BOOL_PROPERTY(external_dsp_memory, external_dsp_memory)

/* split-source-end: 67cc9453adb91972 */
/* split-source: 769ce96c74905ae6 */
EXTERNAL_BOOL_PROPERTY(external_window_08c, external_window_08c)

/* split-source-end: 769ce96c74905ae6 */
/* split-source: 4166c9bc45cf92d1 */
EXTERNAL_BOOL_PROPERTY(external_window_1a, external_window_1a)

/* split-source-end: 4166c9bc45cf92d1 */
/* split-source: 9bdbc5e496d2d6a5 */
EXTERNAL_BOOL_PROPERTY(experimental_contract_status_0b408,
                       experimental_contract_status_0b408)

/* split-source-end: 9bdbc5e496d2d6a5 */
/* split-source: 8feedc4c1e2323a3 */
EXTERNAL_BOOL_PROPERTY(experimental_contract_window_0b,
                       experimental_contract_window_0b)

/* split-source-end: 8feedc4c1e2323a3 */
/* split-source: aa4851a4bdb5abfc */
EXTERNAL_BOOL_PROPERTY(experimental_contract_window_18,
                       experimental_contract_window_18)

/* split-source-end: aa4851a4bdb5abfc */
/* split-source: a3405ca4b090a704 */
EXTERNAL_BOOL_PROPERTY(experimental_contract_window_1c,
                       experimental_contract_window_1c)

/* split-source-end: a3405ca4b090a704 */
/* split-source: 42c2142a8b6a2b5b */
EXTERNAL_BOOL_PROPERTY(boot_upload, boot_upload_enabled)

/* split-source-end: 42c2142a8b6a2b5b */
/* split-source: 06f93af9451d37bc */
EXTERNAL_BOOL_PROPERTY(external_uart, external_uart)

/* split-source-end: 06f93af9451d37bc */
/* split-source: ddc1a4c6e3c80b5f */
EXTERNAL_BOOL_PROPERTY(external_uart_tx_log, external_uart_tx_log)

/* split-source-end: ddc1a4c6e3c80b5f */
/* split-source: a423fa4ae678fb8a */
EXTERNAL_BOOL_PROPERTY(external_lcd_18, external_lcd_18)

/* split-source-end: a423fa4ae678fb8a */
/* split-source: f74e6da681f36868 */
EXTERNAL_BOOL_PROPERTY(external_lcd_18_window, external_lcd_18_window)

/* split-source-end: f74e6da681f36868 */
/* split-source: 6e5164d56c7c46ff */
EXTERNAL_BOOL_PROPERTY(external_lcd_18_dcs, external_lcd_18_dcs)

/* split-source-end: 6e5164d56c7c46ff */
/* split-source: 29750e2626814848 */
EXTERNAL_BOOL_PROPERTY(external_lcd_1a, external_lcd_1a)

/* split-source-end: 29750e2626814848 */
/* split-source: 2c1e7ebcb4e8a491 */
EXTERNAL_BOOL_PROPERTY(external_lcd_1c, external_lcd_1c)

/* split-source-end: 2c1e7ebcb4e8a491 */
/* split-source: 868d548650c375ed */
EXTERNAL_BOOL_PROPERTY(external_lcd_1c_trace_addresses,
                       external_lcd_1c_trace_addresses)

/* split-source-end: 868d548650c375ed */
/* split-source: 4fe0e26dc1d1396c */
EXTERNAL_BOOL_PROPERTY(experimental_contract_lcd_1c_selector,
                       experimental_contract_lcd_1c_selector)

/* split-source-end: 4fe0e26dc1d1396c */
/* split-source: a00214cc339501b1 */
EXTERNAL_BOOL_PROPERTY(gpio_ready_bit21, gpio_ready_bit21)

/* split-source-end: a00214cc339501b1 */
/* split-source: e0dc209d52ee2b24 */
EXTERNAL_BOOL_PROPERTY(experimental_contract_gpio_bit9_low,
                       experimental_contract_gpio_bit9_low)

/* split-source-end: e0dc209d52ee2b24 */
/* split-source: ff31848bf8ae352e */
EXTERNAL_BOOL_PROPERTY(experimental_contract_gpio_pmic_serial,
                       experimental_contract_gpio_pmic_serial)

/* split-source-end: ff31848bf8ae352e */
/* split-source: 7c9f93f6db8e654a */


#define MA_HW_PATH_PROPERTY(field) \
static char *msm5xxx_poc_get_##field(Object *obj, Error **errp) \
{ \
    return g_strdup(MSM5XXX_POC_MACHINE(obj)->field); \
} \
static void msm5xxx_poc_set_##field(Object *obj, const char *value, Error **errp) \
{ \
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj); \
    g_free(s->field); \
    s->field = g_strdup(value); \
}

/* split-source-end: 7c9f93f6db8e654a */
/* split-source: f4a08c10e0e87f45 */
MA_HW_PATH_PROPERTY(ma2_hw_dll)

/* split-source-end: f4a08c10e0e87f45 */
/* split-source: 4ebc0f003d313e74 */
MA_HW_PATH_PROPERTY(ma3_hw_dll)

/* split-source-end: 4ebc0f003d313e74 */
/* split-source: 0b0716c09a10eca6 */
MA_HW_PATH_PROPERTY(ma5_hw_dll)

/* split-source-end: 0b0716c09a10eca6 */
/* split-source: c2eaf5064ec9189d */
MA_HW_PATH_PROPERTY(ma_hw_helper)

/* split-source-end: c2eaf5064ec9189d */
/* split-source: 369126078b869cee */
MA_HW_PATH_PROPERTY(ma_hw_wine)

/* split-source-end: 369126078b869cee */
/* split-source: b139dd5f13f312ab */
MA_HW_PATH_PROPERTY(ma7_hw_so)

/* split-source-end: b139dd5f13f312ab */
/* split-source: cb5c113e7859acf7 */
MA_HW_PATH_PROPERTY(ma7_hw_fallback_so)

/* split-source-end: cb5c113e7859acf7 */
/* split-source: 24f366216bf5a6f0 */
MA_HW_PATH_PROPERTY(ma7_ma5_rom)

/* split-source-end: 24f366216bf5a6f0 */
/* split-source: 9163ef11a852d445 */
#undef MA_HW_PATH_PROPERTY

/* split-source-end: 9163ef11a852d445 */
/* split-source: d8f908fb0ed0d699 */


static char *msm5xxx_poc_get_external_intel_nv(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint32_t *f = s->external_intel_fields;

    return s->external_intel_nv ? g_strdup_printf("%x:%x:%x:%x:%x:%x",
        f[0], f[1], f[2], f[3], f[4], f[5]) : g_strdup("");
}
/* split-source-end: d8f908fb0ed0d699 */
/* split-source: 9568669fd697c1aa */


static void msm5xxx_poc_set_external_intel_nv(Object *obj, const char *value,
                                             Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    g_auto(GStrv) fields = g_strsplit(value, ":", -1);
    uint32_t parsed[6];
    unsigned i;

    if (g_strv_length(fields) != 6 || s->external_intel_nv) {
        error_setg(errp, "external-intel-nv requires six signature fields");
        return;
    }
    for (i = 0; i < G_N_ELEMENTS(parsed); i++) {
        uint64_t number;
        const char *end;
        if (!fields[i][0] || qemu_strtou64(fields[i], &end, 16, &number) ||
            *end || number > UINT32_MAX) {
            error_setg(errp, "invalid external-intel-nv field");
            return;
        }
        parsed[i] = number;
    }
    if (parsed[0] != 0x12000000 || parsed[1] != 0x800000 ||
        parsed[2] != 0x10000 ||
        (parsed[3] != 0x00400000 && parsed[3] != parsed[0]) ||
        parsed[4] != 0xb0 || (parsed[5] != 0xb0 && parsed[5] != 0xb1)) {
        error_setg(errp, "unsupported external-intel-nv contract");
        return;
    }
    memcpy(s->external_intel_fields, parsed, sizeof(parsed));
    s->external_intel_nv = true;
}
/* split-source-end: 9568669fd697c1aa */
/* split-source: 71ea70257e766ba1 */


static bool msm5xxx_poc_get_primary_x16_write_while_suspended(
    Object *obj, Error **errp)
{
    return MSM5XXX_POC_MACHINE(obj)->primary_x16_write_while_suspended;
}
/* split-source-end: 71ea70257e766ba1 */
/* split-source: fd46f6f2a6a06b95 */


static void msm5xxx_poc_set_primary_x16_write_while_suspended(
    Object *obj, bool value, Error **errp)
{
    MSM5XXX_POC_MACHINE(obj)->primary_x16_write_while_suspended = value;
}
/* split-source-end: fd46f6f2a6a06b95 */
/* split-source: 311c6d69d282a444 */


static char *msm5xxx_poc_get_sio_dte_idle(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    return s->sio_dte_address ?
        g_strdup_printf("%x:%x:%x", s->sio_dte_address,
                        s->sio_dte_mask, s->sio_dte_level) : g_strdup("");
}
/* split-source-end: 311c6d69d282a444 */
/* split-source: d3e84af1e1b66be1 */


static void msm5xxx_poc_set_sio_dte_idle(Object *obj, const char *value,
                                         Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    unsigned address, mask, level;
    char trailing;

    if (s->msm.name || s->sio_dte_address ||
        sscanf(value, "%x:%x:%x%c", &address, &mask, &level, &trailing) != 3 ||
        address < MSM5XXX_POC_MSM_BASE ||
        address >= MSM5XXX_POC_MSM_BASE + MSM5XXX_POC_MSM_SIZE ||
        !mask || mask > UINT8_MAX || (mask & (mask - 1)) || (level & ~mask)) {
        error_setg(errp, "sio-dte-idle must be ADDRESS:MASK:LEVEL before realization");
        return;
    }
    s->sio_dte_address = address;
    s->sio_dte_mask = mask;
    s->sio_dte_level = level;
}
/* split-source-end: d3e84af1e1b66be1 */
/* split-source: 0b112168b51a0c62 */


static bool msm5xxx_poc_get_sharp_nv_wp_high(Object *obj, Error **errp)
{
    return MSM5XXX_POC_MACHINE(obj)->sharp_nv_wp_high;
}
/* split-source-end: 0b112168b51a0c62 */
/* split-source: 8ee8b41f6ed9a640 */


static void msm5xxx_poc_set_sharp_nv_wp_high(Object *obj, bool value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    if (s->cpu) {
        error_setg(errp, "sharp-nv-wp-high must be configured before realization");
        return;
    }
    s->sharp_nv_wp_high = value;
}
/* split-source-end: 8ee8b41f6ed9a640 */
/* split-source: d5a55838c141825b */


static bool msm5xxx_poc_get_sharp_nv_status_mirror(Object *obj, Error **errp)
{
    return MSM5XXX_POC_MACHINE(obj)->sharp_nv_status_mirror;
}
/* split-source-end: d5a55838c141825b */
/* split-source: c6223b53193a817d */


static void msm5xxx_poc_set_sharp_nv_status_mirror(Object *obj, bool value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    if (s->cpu) {
        error_setg(errp, "sharp-nv-status-mirror must be configured before realization");
        return;
    }
    s->sharp_nv_status_mirror = value;
}
/* split-source-end: c6223b53193a817d */
/* split-source: 405fc725e71f29b8 */


static char *msm5xxx_poc_get_virtual_time(Object *obj, Error **errp)
{
    return g_strdup_printf("%" PRId64, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL));
}

static bool get_verification_lossless(Object *obj, Error **errp)
{
    return MSM5XXX_POC_MACHINE(obj)->verification_lossless;
}

static void set_verification_lossless(Object *obj, bool value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    if (s->msm.name) {
        error_setg(errp, "verification-lossless must be set before realization");
        return;
    }
    if (value && s->lcd_trace_enabled) {
        error_setg(errp, "verification-lossless cannot use the bounded LCD trace");
        return;
    }
    s->verification_lossless = value;
}

static char *get_verification_drops(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint64_t drops = s->verification_stream_drops + s->audio_stream_dropped;
    if (s->audio_synth_lock_initialized) {
        qemu_mutex_lock(&s->audio_synth_lock);
        drops += s->audio_synth.overflow_frames + s->ma5_pcm_output.dropped_frames;
        drops += msm5xxx_ma_hw_dropped(s->ma_hw);
        qemu_mutex_unlock(&s->audio_synth_lock);
    }
    return g_strdup_printf("%" PRIu64, drops);
}

static char *get_verification_accesses(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    return g_strdup_printf("%" PRIu64 ":%" PRIu64 ":%" PRIu64 ":%" PRIu64
                           ":%" PRIu64 ":%" PRIu64 ":%" PRIu64 ":%" PRIu64
                           ":%" PRIu64 ":%" PRIu64 ":%" PRIu64 ":%" PRIu64,
                           s->sbi_reads, s->sbi_writes,
                           s->lcd_aperture_reads, s->lcd_aperture_writes,
                           s->lcd_reads[0], s->lcd_writes[0],
                           s->lcd_reads[1], s->lcd_writes[1],
                           s->lcd_reads[2], s->lcd_writes[2],
                           s->lcd_reads[3], s->lcd_writes[3]);
}

static void verification_pause(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;

    /* Keep idle icount warp at the deadline until a vCPU stop is handled. */
    timer_mod(s->verification_pause_timer,
              qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + 1);
    vm_stop(RUN_STATE_PAUSED);
    if (!runstate_is_running()) {
        timer_del(s->verification_pause_timer);
    }
    msm5xxx_poc_audio_verification_flush(s);
    if (s->lcd_trace_timer) {
        msm5xxx_poc_lcd_trace_flush(s);
    }
}

static char *get_verification_pause(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    return g_strdup_printf("%" PRId64, s->verification_pause_ns);
}

static void set_verification_pause(Object *obj, const char *value, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    int64_t deadline;

    if (qemu_strtoi64(value, NULL, 10, &deadline) || deadline > INT64_MAX - 64 ||
        deadline <= qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL)) {
        error_setg(errp, "virtual pause deadline must be a future nanosecond time");
        return;
    }
    if (!s->verification_pause_timer) {
        s->verification_pause_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL,
                                                    verification_pause, s);
    }
    s->verification_pause_ns = deadline;
    timer_mod(s->verification_pause_timer, deadline);
}

static char *get_verification_lcd_pending(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (s->lcd_trace_buffer && s->lcd_trace_buffer->len && s->lcd_trace_timer) {
        if (s->verification_lossless) {
            msm5xxx_poc_lcd_trace_drain(s);
        } else {
            msm5xxx_poc_lcd_trace_flush(s);
        }
    }
    return g_strdup_printf("%u", s->lcd_trace_buffer ? s->lcd_trace_buffer->len : 0);
}

char *msm5xxx_poc_get_searcher_register_access_summary(Object *obj,
                                                       Error **errp)
{
    static const char *const names[] = {"search1", "search2", "fingers"};
    static const unsigned bases[] = {0x03000000, 0x03000800, 0x03000060};
    static const unsigned lengths[] = {0x50, 0x1c, 0x88};
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    GString *out = g_string_new("{");
    unsigned block, offset, width;

    for (block = 0; block < G_N_ELEMENTS(names); block++) {
        bool first = true;

        if (block) {
            g_string_append_c(out, ',');
        }
        g_string_append_printf(out, "\"%s\":[", names[block]);
        for (offset = 0; offset < lengths[block]; offset++) {
            MSM5xxxPOCRegisterAccess *access =
                &s->searcher_register_access[block][offset];
            bool used = false;

            for (width = 0; width < 4; width++) {
                used |= access->reads[width] || access->writes[width];
            }
            if (!used) {
                continue;
            }
            if (!first) {
                g_string_append_c(out, ',');
            }
            first = false;
            g_string_append_printf(out,
                                   "{\"address\":\"0x%08x\",\"reads\":[",
                                   bases[block] + offset);
            for (width = 0; width < 4; width++) {
                if (width) {
                    g_string_append_c(out, ',');
                }
                g_string_append_printf(out, "%" G_GUINT64_FORMAT,
                                       access->reads[width]);
            }
            g_string_append(out, "],\"writes\":[");
            for (width = 0; width < 4; width++) {
                if (width) {
                    g_string_append_c(out, ',');
                }
                g_string_append_printf(out, "%" G_GUINT64_FORMAT,
                                       access->writes[width]);
            }
            g_string_append(out, "]}");
        }
        g_string_append_c(out, ']');
    }
    g_string_append_c(out, '}');
    return g_string_free(out, FALSE);
}

char *msm5xxx_poc_get_decoder_register_access_summary(Object *obj,
                                                      Error **errp)
{
    static const unsigned positions[] = {
        0x030000f4, 0x030000f8, 0x030000fc
    };
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    GString *out = g_string_new("[");
    unsigned index, width;
    bool first = true;

    for (index = 0; index < G_N_ELEMENTS(s->decoder_register_access); index++) {
        MSM5xxxPOCRegisterAccess *access = &s->decoder_register_access[index];
        unsigned address = index < 0x80 ? 0x03000a00 + index :
                           positions[index - 0x80];
        bool used = false;

        for (width = 0; width < 4; width++) {
            used |= access->reads[width] || access->writes[width];
        }
        if (!used) {
            continue;
        }
        if (!first) {
            g_string_append_c(out, ',');
        }
        first = false;
        g_string_append_printf(out,
                               "{\"address\":\"0x%08x\",\"reads\":[",
                               address);
        for (width = 0; width < 4; width++) {
            if (width) {
                g_string_append_c(out, ',');
            }
            g_string_append_printf(out, "%" G_GUINT64_FORMAT,
                                   access->reads[width]);
        }
        g_string_append(out, "],\"writes\":[");
        for (width = 0; width < 4; width++) {
            if (width) {
                g_string_append_c(out, ',');
            }
            g_string_append_printf(out, "%" G_GUINT64_FORMAT,
                                   access->writes[width]);
        }
        g_string_append(out, "]}");
    }
    g_string_append_c(out, ']');
    return g_string_free(out, FALSE);
}

void msm5xxx_poc_machine_class_init(ObjectClass *oc, const void *data)
{
    MachineClass *mc = MACHINE_CLASS(oc);

    machine_add_audiodev_property(mc);
    object_class_property_add_str(oc, "virtual-time-ns",
                                  msm5xxx_poc_get_virtual_time, NULL);
    object_class_property_add_bool(oc, "verification-lossless",
                                   get_verification_lossless, set_verification_lossless);
    object_class_property_add_str(oc, "verification-stream-drops",
                                  get_verification_drops, NULL);
    object_class_property_add_str(oc, "verification-accesses",
                                  get_verification_accesses, NULL);
    object_class_property_add_str(oc, "pause-at-virtual-ns",
                                  get_verification_pause, set_verification_pause);
    object_class_property_add_str(oc, "verification-lcd-pending",
                                  get_verification_lcd_pending, NULL);
    object_class_property_add_str(oc, "legacy-cdma",
                                  msm5xxx_poc_get_legacy_cdma,
                                  msm5xxx_poc_set_legacy_cdma);
    object_class_property_add_str(oc, "legacy-search",
                                  msm5xxx_poc_get_legacy_search,
                                  msm5xxx_poc_set_legacy_search);
    object_class_property_add_str(oc, "legacy-profile",
                                  msm5xxx_poc_get_legacy_profile,
                                  msm5xxx_poc_set_legacy_profile);
    object_class_property_add_str(oc, "legacy-decoder",
                                  msm5xxx_poc_get_legacy_decoder,
                                  msm5xxx_poc_set_legacy_decoder);
    object_class_property_add_str(oc, "search2-virtual",
                                  msm5xxx_poc_get_search2_virtual,
                                  msm5xxx_poc_set_search2_virtual);
    object_class_property_set_description(oc, "search2-virtual",
        "Experimental ideal single-pilot search with explicit phase, raw energy and virtual delay");
    object_class_property_add_bool(oc, "searcher-register-model",
                                   msm5xxx_poc_get_searcher_register_model,
                                   msm5xxx_poc_set_searcher_register_model);
    object_class_property_set_description(oc, "searcher-register-model",
        "Route the detected MSM5000 searcher and finger registers through the native model");
    object_class_property_add_str(oc, "searcher-register-access-summary",
                                  msm5xxx_poc_get_searcher_register_access_summary,
                                  NULL);
    object_class_property_add_bool(oc, "decoder-register-model",
                                   msm5xxx_poc_get_decoder_register_model,
                                   msm5xxx_poc_set_decoder_register_model);
    object_class_property_set_description(oc, "decoder-register-model",
        "Route detected MSM5000 sync and paging decoder registers through the native model");
    object_class_property_add_str(oc, "decoder-register-access-summary",
                                  msm5xxx_poc_get_decoder_register_access_summary,
                                  NULL);
    object_class_property_add_str(oc, "search1-virtual",
                                  msm5xxx_poc_get_search1_virtual,
                                  msm5xxx_poc_set_search1_virtual);
    object_class_property_set_description(oc, "search1-virtual",
        "Experimental byte-program/selected-result search using the shared virtual pilot");
    object_class_property_add_str(oc, "virtual-service",
                                  msm5xxx_poc_get_virtual_service,
                                  msm5xxx_poc_set_virtual_service);
    object_class_property_add_str(oc, "decoder-sync-source",
                                  msm5xxx_poc_get_decoder_sync_source,
                                  msm5xxx_poc_set_decoder_sync_source);
    object_class_property_set_description(oc, "decoder-sync-source",
        "Opt-in repeated decoded sync stream with shared ideal roll/frame clock; not RF calibration");
    object_class_property_add_str(oc, "decoder-paging-source",
                                  msm5xxx_poc_get_decoder_paging_source,
                                  msm5xxx_poc_set_decoder_paging_source);
    object_class_property_add_str(oc, "decoder-traffic-source",
                                  msm5xxx_poc_get_decoder_traffic_source,
                                  msm5xxx_poc_set_decoder_traffic_source);
    object_class_property_add_str(oc, "decoder-traffic-frame",
                                  msm5xxx_poc_get_decoder_traffic_frame,
                                  msm5xxx_poc_set_decoder_traffic_frame);
    object_class_property_add_str(oc, "traffic-service-source",
                                  msm5xxx_poc_get_traffic_service_source,
                                  msm5xxx_poc_set_traffic_service_source);
    object_class_property_set_description(oc, "traffic-service-source",
        "Opt-in detector-bound request/revision source for the verified virtual service class");
    object_class_property_add_str(oc, "decoder-traffic-response",
                                  msm5xxx_poc_get_decoder_traffic_frame,
                                  msm5xxx_poc_set_decoder_traffic_response);
    object_class_property_set_description(oc, "decoder-traffic-response",
        "Explicit service response repeated until a validated encoder FIFO ACK; no voice or RF backend");
    object_class_property_set_description(oc, "decoder-traffic-frame",
        "Explicit ideal decoded 192-bit traffic frame with CRC-derived status; not RF or SIP");
    object_class_property_set_description(oc, "decoder-paging-source",
        "Opt-in decoded paging packets and shared 20ms clock; ideal error metrics, not RF calibration");
    object_class_property_add_str(oc, "tx-init-probe",
                                  msm5xxx_poc_get_tx_init_probe,
                                  msm5xxx_poc_set_tx_init_probe);
    object_class_property_set_description(oc, "tx-init-probe",
        "Explicit one-shot encoder initialization event; no physical period or call completion claim");
    object_class_property_add_bool(oc, "access-response-probe",
                                  msm5xxx_poc_get_access_response_probe,
                                  msm5xxx_poc_set_access_response_probe);
    object_class_property_set_description(oc, "access-response-probe",
        "Opt-in legacy access ACK through the paging source; no traffic or connected-call claim");
    object_class_property_add_str(oc, "access-assignment-code",
                                  msm5xxx_poc_get_access_assignment_code,
                                  msm5xxx_poc_set_access_assignment_code);
    object_class_property_set_description(oc, "access-assignment-code",
        "Experimental legacy assignment code in hexadecimal; zero retains ACK-only responses");
    object_class_property_add_str(oc, "decoder-init-probe",
                                  msm5xxx_poc_get_decoder_init_probe,
                                  msm5xxx_poc_set_decoder_init_probe);
    object_class_property_set_description(oc, "decoder-init-probe",
        "Opt-in one-shot decoder initialization IRQ; no decoded frames or service");
    object_class_property_add_str(oc, "finger-virtual",
                                  msm5xxx_poc_get_finger_virtual,
                                  msm5xxx_poc_set_finger_virtual);
    object_class_property_set_description(oc, "finger-virtual",
        "Experimental selected-bank RSSI/position latched from the shared ideal virtual pilot");
    mc->desc = "MSM5xxx ARMv4T CPU/MMIO boundary probe";
    mc->init = msm5xxx_poc_init;
    mc->default_cpu_type = ARM_CPU_TYPE_NAME("ti925t");
    mc->default_cpus = 1;
    mc->max_cpus = 1;
    mc->default_ram_size = 16 * MiB;
    mc->default_ram_id = "msm5xxx-poc.ram";
    object_class_property_add_str(oc, "external-intel-nv",
                                  msm5xxx_poc_get_external_intel_nv,
                                  msm5xxx_poc_set_external_intel_nv);
    object_class_property_set_description(oc, "external-intel-nv",
        "Source-qualified external NOR BASE:SIZE:SECTOR:QUERY:ID0:ID1");
    object_class_property_add_bool(oc, "sbi-a00", msm5xxx_poc_get_sbi_a00,
                                   msm5xxx_poc_set_sbi_a00);
    object_class_property_set_description(oc, "sbi-a00",
        "Enable source-qualified A00 SBI bridge and PMIC ADC");
    object_class_property_add_bool(oc, "sbi", msm5xxx_poc_get_sbi,
                                   msm5xxx_poc_set_sbi);
    object_class_property_set_description(
        oc, "sbi", "Enable detector-approved runtime-admitted SBI registers");
    object_class_property_add_str(oc, "sbi-battery-input",
                                  msm5xxx_poc_get_sbi_battery_input,
                                  msm5xxx_poc_set_sbi_battery_input);
    object_class_property_set_description(oc, "sbi-battery-input",
        "Live SBI battery mux and ADC byte; a00: selects queued PMIC input; empty restores board input");
    object_class_property_add_bool(
        oc, "sbi-bootstrap-only", msm5xxx_poc_get_sbi_bootstrap_only,
        msm5xxx_poc_set_sbi_bootstrap_only
    );
    object_class_property_set_description(
        oc, "sbi-bootstrap-only",
        "Reject post-bootstrap SBI semantics after exact validation"
    );
    object_class_property_add_str(
        oc, "sbi-bootstrap-repeat", msm5xxx_poc_get_sbi_bootstrap_repeat,
        msm5xxx_poc_set_sbi_bootstrap_repeat
    );
    object_class_property_set_description(
        oc, "sbi-bootstrap-repeat",
        "Source-closed write PC for repeated exact SBI bootstrap validation"
    );
    object_class_property_add_str(oc, "uart2-tx-ready",
                                 msm5xxx_poc_get_uart2_tx_ready,
                                 msm5xxx_poc_set_uart2_tx_ready);
    object_class_property_set_description(oc, "uart2-tx-ready",
        "Source-bound ROM read PC for synchronous UART2 TX sink ready bit");
    object_class_property_add_bool(oc, "boot-legacy-map",
        msm5xxx_poc_get_boot_legacy_map, msm5xxx_poc_set_boot_legacy_map);
    object_class_property_add_str(oc, "ldr-unaligned-range",
        msm5xxx_poc_get_ldr_unaligned_range,
        msm5xxx_poc_set_ldr_unaligned_range);
    object_class_property_add_bool(oc, "boot-legacy-services",
        msm5xxx_poc_get_boot_legacy_services, msm5xxx_poc_set_boot_legacy_services);
    object_class_property_add_bool(oc, "boot-legacy-clock",
        msm5xxx_poc_get_boot_legacy_clock, msm5xxx_poc_set_boot_legacy_clock);
    object_class_property_add_bool(oc, "serial-rf-synth",
        msm5xxx_poc_get_serial_rf_synth, msm5xxx_poc_set_serial_rf_synth);
    object_class_property_add_bool(oc, "boot-status-nor",
        msm5xxx_poc_get_boot_status_nor, msm5xxx_poc_set_boot_status_nor);
    object_class_property_add_bool(oc, "boot-w18",
        msm5xxx_poc_get_boot_w18, msm5xxx_poc_set_boot_w18);
    object_class_property_add_bool(oc, "byte-dcs-lcd",
        msm5xxx_poc_get_byte_dcs_lcd, msm5xxx_poc_set_byte_dcs_lcd);
    object_class_property_add_bool(oc, "boot-dual-nor-low-lcd",
        msm5xxx_poc_get_boot_dual_nor_low_lcd, msm5xxx_poc_set_boot_dual_nor_low_lcd);
    object_class_property_add_bool(oc, "boot-dual-nor-wide-lcd",
        msm5xxx_poc_get_boot_dual_nor_wide_lcd, msm5xxx_poc_set_boot_dual_nor_wide_lcd);
    object_class_property_add_bool(oc, "boot-dual-nor",
        msm5xxx_poc_get_boot_dual_nor, msm5xxx_poc_set_boot_dual_nor);
    object_class_property_add_bool(oc, "standalone-boot-events",
        msm5xxx_poc_get_standalone_boot_events,
        msm5xxx_poc_set_standalone_boot_events);
    object_class_property_add_bool(oc, "boot-ebi-config",
        msm5xxx_poc_get_boot_ebi_config, msm5xxx_poc_set_boot_ebi_config);
    object_class_property_add_bool(oc, "boot-output-580",
        msm5xxx_poc_get_boot_output_580, msm5xxx_poc_set_boot_output_580);
    object_class_property_add_bool(oc, "boot-output-600",
        msm5xxx_poc_get_boot_output_600, msm5xxx_poc_set_boot_output_600);
    object_class_property_add_bool(oc, "boot-output-880",
        msm5xxx_poc_get_boot_output_880, msm5xxx_poc_set_boot_output_880);
    object_class_property_add(oc, "external-ram-base", "uint32",
        msm5xxx_poc_get_external_ram_base,
        msm5xxx_poc_set_external_ram_base, NULL, NULL);
    object_class_property_add_bool(oc, "boot-sbi-fifo",
        msm5xxx_poc_get_boot_sbi_fifo, msm5xxx_poc_set_boot_sbi_fifo);
    object_class_property_add_bool(oc, "boot-rex-timer",
        msm5xxx_poc_get_boot_rex_timer, msm5xxx_poc_set_boot_rex_timer);
    object_class_property_add_bool(oc, "boot-power-key",
        msm5xxx_poc_get_boot_power_key, msm5xxx_poc_set_boot_power_key);
    object_class_property_add(oc, "boot-wake-input", "uint32",
        msm5xxx_poc_get_boot_wake_input, msm5xxx_poc_set_boot_wake_input,
        NULL, NULL);
    object_class_property_add_str(oc, "mdsp-master",
        msm5xxx_poc_get_mdsp_master, msm5xxx_poc_set_mdsp_master);
    object_class_property_add_str(oc, "signal-memory",
        msm5xxx_poc_get_signal_memory, msm5xxx_poc_set_signal_memory);
    object_class_property_set_description(oc, "external-ram-base",
        "Base address of optional detector-selected external RAM");
    object_class_property_add(oc, "external-ram-size", "uint32",
        msm5xxx_poc_get_external_ram_size,
        msm5xxx_poc_set_external_ram_size, NULL, NULL);
    object_class_property_set_description(oc, "external-ram-size",
        "Byte size of optional external RAM; zero disables the bank");
    object_class_property_add(oc, "external-strap-value", "uint32",
        msm5xxx_poc_get_external_strap_value,
        msm5xxx_poc_set_external_strap_value, NULL, NULL);
    object_class_property_set_description(oc, "external-strap-value",
        "Experimental contract: initial value at 0x09000070; maps only that byte unless external-cs09 is selected");
    object_class_property_add(oc, "bootstrap-nand-main-size", "uint32",
        msm5xxx_poc_get_boot_nand_size, msm5xxx_poc_set_boot_nand_size, NULL, NULL);
    object_class_property_set_description(oc, "bootstrap-nand-main-size",
        "Source-bound high-vector bootstrap with split 512+16 byte NAND media");
    object_class_property_add(oc, "bootstrap-nand-word-interface", "uint32",
        msm5xxx_poc_get_boot_nand_word, msm5xxx_poc_set_boot_nand_word, NULL, NULL);
    object_class_property_add(oc, "bootstrap-nand-id-status", "uint32",
        msm5xxx_poc_get_boot_nand_identity, msm5xxx_poc_set_boot_nand_identity, NULL, NULL);
    object_class_property_add(oc, "bootstrap-nand-word-peripherals", "uint32",
        msm5xxx_poc_get_boot_nand_peripherals, msm5xxx_poc_set_boot_nand_peripherals, NULL, NULL);
    object_class_property_add(oc, "bootstrap-nand-lcd-data-port", "uint32",
        msm5xxx_poc_get_boot_nand_data_port, msm5xxx_poc_set_boot_nand_data_port, NULL, NULL);
    object_class_property_add(oc, "bootstrap-nand-lcd-id", "uint32",
        msm5xxx_poc_get_boot_nand_lcd_id, msm5xxx_poc_set_boot_nand_lcd_id, NULL, NULL);
    object_class_property_add_str(oc, "bootstrap-nand-control-windows",
        msm5xxx_poc_get_boot_control_windows, msm5xxx_poc_set_boot_control_windows);
    object_class_property_add_bool(oc, "legacy-a80-timer",
        msm5xxx_poc_get_a80_timer, msm5xxx_poc_set_a80_timer);
    object_class_property_add_str(oc, "a80-timer-stats",
        msm5xxx_poc_get_a80_timer_stats, NULL);
    object_class_property_add_bool(oc, "external-cs09",
        msm5xxx_poc_get_external_cs09, msm5xxx_poc_set_external_cs09);
    object_class_property_set_description(oc, "external-cs09",
        "Experimental contract: enable the 4 KiB 0x09000000 chip-select RAM window");
    object_class_property_add_bool(oc, "external-cs0a",
        msm5xxx_poc_get_external_cs0a, msm5xxx_poc_set_external_cs0a);
    object_class_property_set_description(oc, "external-cs0a",
        "Experimental contract: enable the 4 KiB 0x0a000000 chip-select RAM window");
    object_class_property_add_bool(oc, "external-indexed-18",
        msm5xxx_poc_get_external_indexed_18, msm5xxx_poc_set_external_indexed_18);
    object_class_property_set_description(oc, "external-indexed-18",
        "Enable halfword selector/data register readback at 0x18080000/0x180c0000");
    object_class_property_add_bool(oc, "external-dsp-memory",
        msm5xxx_poc_get_external_dsp_memory, msm5xxx_poc_set_external_dsp_memory);
    object_class_property_set_description(oc, "external-dsp-memory",
        "Source-qualified QDSP program and data memory aperture");
    object_class_property_add_bool(oc, "external-window-08c",
        msm5xxx_poc_get_external_window_08c,
        msm5xxx_poc_set_external_window_08c);
    object_class_property_set_description(oc, "external-window-08c",
        "Experimental contract: zero-initialized 4 KiB read/write storage at 0x08c00000");
    object_class_property_add_bool(oc, "external-window-1a",
        msm5xxx_poc_get_external_window_1a,
        msm5xxx_poc_set_external_window_1a);
    object_class_property_set_description(oc, "external-window-1a",
        "Experimental contract: enable the 4 KiB 0x1a000000 chip-select RAM window");
    object_class_property_add_bool(oc, "experimental-contract-status-0b408",
        msm5xxx_poc_get_experimental_contract_status_0b408,
        msm5xxx_poc_set_experimental_contract_status_0b408);
    object_class_property_set_description(oc, "experimental-contract-status-0b408",
        "Experimental contract: zero-initialized 2-byte read/write storage at 0x0b000408");
    object_class_property_add_bool(oc, "experimental-contract-window-0b",
        msm5xxx_poc_get_experimental_contract_window_0b,
        msm5xxx_poc_set_experimental_contract_window_0b);
    object_class_property_set_description(oc, "experimental-contract-window-0b",
        "Experimental contract: enable 4 KiB read/write RAM at 0x0b000000");
    object_class_property_add_bool(oc, "experimental-contract-window-18",
        msm5xxx_poc_get_experimental_contract_window_18,
        msm5xxx_poc_set_experimental_contract_window_18);
    object_class_property_set_description(oc, "experimental-contract-window-18",
        "Experimental contract: enable 4 KiB read/write RAM at 0x18000000");
    object_class_property_add_bool(oc, "experimental-contract-window-1c",
        msm5xxx_poc_get_experimental_contract_window_1c,
        msm5xxx_poc_set_experimental_contract_window_1c);
    object_class_property_set_description(oc, "experimental-contract-window-1c",
        "Experimental contract: enable 4 KiB read/write RAM at 0x1c000000");
    object_class_property_add_bool(oc, "experimental-boot-upload",
        msm5xxx_poc_get_boot_upload, msm5xxx_poc_set_boot_upload);
    object_class_property_add_bool(oc, "external-uart",
        msm5xxx_poc_get_external_uart, msm5xxx_poc_set_external_uart);
    object_class_property_set_description(oc, "external-uart",
        "Experimental UART contract at 0x03000b10: RX empty, TX empty, TX level");
    object_class_property_add_bool(oc, "external-uart-tx-log",
        msm5xxx_poc_get_external_uart_tx_log,
        msm5xxx_poc_set_external_uart_tx_log);
    object_class_property_set_description(oc, "external-uart-tx-log",
        "Log UART transmit bytes using printable characters or escaped hex");
    object_class_property_add_bool(oc, "external-lcd-18",
        msm5xxx_poc_get_external_lcd_18, msm5xxx_poc_set_external_lcd_18);
    object_class_property_set_description(oc, "external-lcd-18",
        "Experimental contract: route the 0x18000000 panel bus into the existing LCD trace stream");
    object_class_property_add_bool(oc, "external-lcd-18-window",
        msm5xxx_poc_get_external_lcd_18_window,
        msm5xxx_poc_set_external_lcd_18_window);
    object_class_property_set_description(oc, "external-lcd-18-window",
        "Experimental contract: model a windowed halfword LCD bus; data port offset is configurable");
    object_class_property_add_bool(oc, "external-lcd-18-dcs",
        msm5xxx_poc_get_external_lcd_18_dcs,
        msm5xxx_poc_set_external_lcd_18_dcs);
    object_class_property_set_description(oc, "external-lcd-18-dcs",
        "Experimental contract: bridge source-qualified LCD DCS data writes");
    object_class_property_add(oc, "external-lcd-18-data-offset", "uint32",
        msm5xxx_poc_get_external_lcd_18_data_offset,
        msm5xxx_poc_set_external_lcd_18_data_offset, NULL, NULL);
    object_class_property_set_description(oc, "external-lcd-18-data-offset",
        "Data FIFO offset from 0x18000000: 0 (default 0x40000), 0x40000, or 0x80000");
    object_class_property_add(oc, "external-lcd-18-register-offset", "uint32",
        msm5xxx_poc_get_external_lcd_18_register_offset,
        msm5xxx_poc_set_external_lcd_18_register_offset, NULL, NULL);
    object_class_property_add_bool(oc, "external-lcd-1a",
        msm5xxx_poc_get_external_lcd_1a, msm5xxx_poc_set_external_lcd_1a);
    object_class_property_set_description(oc, "external-lcd-1a",
        "Experimental contract: route the 0x1a000000 panel bus into the existing LCD trace stream");
    object_class_property_add_bool(oc, "external-lcd-1c",
        msm5xxx_poc_get_external_lcd_1c, msm5xxx_poc_set_external_lcd_1c);
    object_class_property_set_description(oc, "external-lcd-1c",
        "Experimental contract: route the 0x1c000000 panel bus into the existing LCD trace stream");
    object_class_property_add_bool(oc, "external-lcd-1c-trace-addresses",
        msm5xxx_poc_get_external_lcd_1c_trace_addresses,
        msm5xxx_poc_set_external_lcd_1c_trace_addresses);
    object_class_property_set_description(oc, "external-lcd-1c-trace-addresses",
        "Preserve external LCD addresses in the observer stream");
    object_class_property_add_bool(oc, "experimental-contract-lcd-1c-selector",
        msm5xxx_poc_get_experimental_contract_lcd_1c_selector,
        msm5xxx_poc_set_experimental_contract_lcd_1c_selector);
    object_class_property_set_description(oc,
        "experimental-contract-lcd-1c-selector",
        "Experimental contract: route selector-controlled writes at 0x1c000000 to command or data LCD trace addresses");
    object_class_property_add_bool(oc, "gpio-ready-bit21",
        msm5xxx_poc_get_gpio_ready_bit21,
        msm5xxx_poc_set_gpio_ready_bit21);
    object_class_property_set_description(oc, "gpio-ready-bit21",
        "Experimental contract: supply GPIO bit 21 at 0x03000720 through the existing GPIO bank owner");
    object_class_property_add_bool(oc, "experimental-contract-gpio-bit9-low",
        msm5xxx_poc_get_experimental_contract_gpio_bit9_low,
        msm5xxx_poc_set_experimental_contract_gpio_bit9_low);
    object_class_property_set_description(oc,
        "experimental-contract-gpio-bit9-low",
        "Experimental contract: read GPIO 0x03000720 bit 9 low through its existing owner; guest writes and backing are preserved");
    object_class_property_add_str(oc, "pmic-control",
        msm5xxx_poc_get_pmic_control, msm5xxx_poc_set_pmic_control);
    object_class_property_add_str(oc, "pmic-control-state",
        msm5xxx_poc_get_pmic_control_state, NULL);
    object_class_property_add_bool(oc, "experimental-contract-gpio-pmic-serial",
        msm5xxx_poc_get_experimental_contract_gpio_pmic_serial,
        msm5xxx_poc_set_experimental_contract_gpio_pmic_serial);
    object_class_property_set_description(oc,
        "experimental-contract-gpio-pmic-serial",
        "Experimental contract: serial GPIO register readback through the existing GPIO bank");
    object_class_property_add_bool(oc, "direct-lcd",
                                  msm5xxx_poc_get_direct_lcd,
                                  msm5xxx_poc_set_direct_lcd);
    object_class_property_set_description(oc, "direct-lcd",
        "Source-qualified 176x220 raw VRAM and ASIC register backing; SPI RX unmodeled");
    object_class_property_add_bool(oc, "display-native",
                                  msm5xxx_poc_get_display_native,
                                  msm5xxx_poc_set_display_native);
    object_class_property_add_bool(oc, "lcd-trace", msm5xxx_poc_get_lcd_trace,
                                   msm5xxx_poc_set_lcd_trace);
    object_class_property_set_description(
        oc, "lcd-trace", "Capture LCD writes for batched host display replay");
    object_class_property_add_str(oc, "lcd-trace-chardev",
                                  msm5xxx_poc_get_lcd_trace_chardev,
                                  msm5xxx_poc_set_lcd_trace_chardev);
    object_class_property_set_description(
        oc, "lcd-trace-chardev", "Stream LCD writes in 33 ms host batches");
    object_class_property_add_str(oc, "input-chardev",
                                  msm5xxx_poc_get_input_chardev,
                                  msm5xxx_poc_set_input_chardev);
    object_class_property_set_description(
        oc, "input-chardev", "Exchange host input and acknowledgements");
    object_class_property_add_str(oc, "audio-stream-chardev",
                                  msm5xxx_poc_get_audio_stream_chardev,
                                  msm5xxx_poc_set_audio_stream_chardev);
    object_class_property_set_description(
        oc, "audio-stream-chardev", "Stream native M5P2 PCM chunks");
    object_class_property_add_str(oc, "ma2-hw-dll",
                                  msm5xxx_poc_get_ma2_hw_dll,
                                  msm5xxx_poc_set_ma2_hw_dll);
    object_class_property_set_description(
        oc, "ma2-hw-dll", "Optional MA2 hardware audio DLL path");
    object_class_property_add_str(oc, "ma3-hw-dll",
                                  msm5xxx_poc_get_ma3_hw_dll,
                                  msm5xxx_poc_set_ma3_hw_dll);
    object_class_property_set_description(
        oc, "ma3-hw-dll", "Optional MA3 hardware audio DLL path");
    object_class_property_add_str(oc, "ma5-hw-dll",
                                  msm5xxx_poc_get_ma5_hw_dll,
                                  msm5xxx_poc_set_ma5_hw_dll);
    object_class_property_set_description(
        oc, "ma5-hw-dll", "Optional MA5 hardware audio DLL path");
    object_class_property_add_str(oc, "ma7-hw-so",
                                  msm5xxx_poc_get_ma7_hw_so,
                                  msm5xxx_poc_set_ma7_hw_so);
    object_class_property_set_description(
        oc, "ma7-hw-so", "Path to a user-owned aarch64 MA-7 native audio library");
    object_class_property_add_str(oc, "ma7-hw-fallback-so",
                                  msm5xxx_poc_get_ma7_hw_fallback_so,
                                  msm5xxx_poc_set_ma7_hw_fallback_so);
    object_class_property_add_str(oc, "ma7-ma5-rom",
                                  msm5xxx_poc_get_ma7_ma5_rom,
                                  msm5xxx_poc_set_ma7_ma5_rom);
    object_class_property_add_str(oc, "ma-hw-helper",
                                  msm5xxx_poc_get_ma_hw_helper,
                                  msm5xxx_poc_set_ma_hw_helper);
    object_class_property_set_description(
        oc, "ma-hw-helper", "Path to the isolated 32-bit MA audio helper");
    object_class_property_add_str(oc, "ma-hw-wine",
                                  msm5xxx_poc_get_ma_hw_wine,
                                  msm5xxx_poc_set_ma_hw_wine);
    object_class_property_set_description(
        oc, "ma-hw-wine", "Wine executable for the MA helper on non-Windows hosts");
    object_class_property_add_bool(oc, "audio-pcm",
                                   msm5xxx_poc_get_audio_pcm,
                                   msm5xxx_poc_set_audio_pcm);
    object_class_property_set_description(
        oc, "audio-pcm", "Enable host PCM synthesis and output");
    object_class_property_add_bool(oc, "tone",
                                   msm5xxx_poc_get_tone,
                                   msm5xxx_poc_set_tone);
    object_class_property_set_description(
        oc, "tone", "Enable the register-level MSM5xxx two-channel tone block");
    object_class_property_add_bool(oc, "tone-log",
                                   msm5xxx_poc_get_tone_log,
                                   msm5xxx_poc_set_tone_log);
    object_class_property_set_description(
        oc, "tone-log", "Log tone register writes with guest timestamps");
    object_class_property_add_bool(oc, "experimental-ma5-pcm-output",
                                   msm5xxx_poc_get_ma5_pcm_output,
                                   msm5xxx_poc_set_ma5_pcm_output);
    object_class_property_set_description(
        oc, "experimental-ma5-pcm-output",
        "Enable the bounded experimental MA5 WT PCM renderer and host output");
    object_class_property_add_str(oc, "memory-profile",
                                  msm5xxx_poc_get_memory_profile,
                                  msm5xxx_poc_set_memory_profile);
    object_class_property_set_description(
        oc, "memory-profile",
        "Detector-provided flash size, RAM base, and initial SP");
    object_class_property_add_str(oc, "ram-reserved",
                                  msm5xxx_poc_get_ram_reserved,
                                  msm5xxx_poc_set_ram_reserved);
    object_class_property_set_description(
        oc, "ram-reserved", "Unmapped interior RAM aperture BASE:SIZE in hexadecimal");
    object_class_property_add_str(oc, "experimental-uart-halfword-console",
        msm5xxx_poc_get_uart_halfword_console, msm5xxx_poc_set_uart_halfword_console);
    object_class_property_add_str(oc, "uart-console", msm5xxx_poc_get_uart_console,
                                  msm5xxx_poc_set_uart_console);
    object_class_property_set_description(oc, "uart-console",
        "Provisional null TX BASE[:WIDTH:CSR], classes 2:99 or 1:ff (default off)");
    object_class_property_add_str(oc, "uart-console-status",
                                  msm5xxx_poc_get_uart_console_status, NULL);
    object_class_property_add(oc, "watchdog-register", "uint32",
        msm5xxx_poc_get_watchdog_register, msm5xxx_poc_set_watchdog_register, NULL, NULL);
    object_class_property_add(oc, "watchdog-mask", "uint32",
        msm5xxx_poc_get_watchdog_mask, msm5xxx_poc_set_watchdog_mask, NULL, NULL);
    object_class_property_add(oc, "watchdog-timeout-ms", "uint32",
        msm5xxx_poc_get_watchdog_timeout_ms, msm5xxx_poc_set_watchdog_timeout_ms, NULL, NULL);
    object_class_property_add_str(oc, "ready-poll",
                                  msm5xxx_poc_get_ready_poll,
                                  msm5xxx_poc_set_ready_poll);
    object_class_property_set_description(
        oc, "ready-poll", "Detector-provided byte-ready/pulse protocol");
    object_class_property_add_str(oc, "ready-poll-sites",
                                  msm5xxx_poc_get_ready_poll_sites,
                                  msm5xxx_poc_set_ready_poll_sites);
    object_class_property_set_description(
        oc, "ready-poll-sites",
        "Detector-provided shared byte-ready/pulse protocol sites");
    object_class_property_add_str(oc, "ready-poll-control",
                                  msm5xxx_poc_get_ready_poll_control,
                                  msm5xxx_poc_set_ready_poll_control);
    object_class_property_set_description(
        oc, "ready-poll-control",
        "Detector-provided byte-ready/pulse/control protocol");
    object_class_property_add_str(oc, "lcd-status-poll",
                                  msm5xxx_poc_get_lcd_status_poll,
                                  msm5xxx_poc_set_lcd_status_poll);
    object_class_property_set_description(
        oc, "lcd-status-poll",
        "Detector-provided LCD halfword busy-status protocol");
    object_class_property_add_str(oc, "board-revision",
                                  msm5xxx_poc_get_board_revision,
                                  msm5xxx_poc_set_board_revision);
    object_class_property_set_description(
        oc, "board-revision", "Detector-provided fixed revision readback");
    object_class_property_add_str(oc, "dmd5100-program-760",
        msm5xxx_poc_get_dmd5100, msm5xxx_poc_set_dmd5100_760);
    object_class_property_add_str(oc, "dmd5100-program-760-layout",
        msm5xxx_poc_get_dmd5100_760_layout, msm5xxx_poc_set_dmd5100_760_layout);

    object_class_property_add_str(oc, "experimental-lcd029",
        msm5xxx_poc_get_lcd029, msm5xxx_poc_set_lcd029);
    object_class_property_add_str(oc, "experimental-gpio660-lcd",
        msm5xxx_poc_get_gpio_lcd, msm5xxx_poc_set_gpio_lcd);
    object_class_property_add_str(oc, "gpio660-lcd-state",
        msm5xxx_poc_get_gpio_lcd_state, NULL);
    object_class_property_add_bool(oc, "experimental-gpio728-raster",
        msm5xxx_poc_get_gpio728_raster, msm5xxx_poc_set_gpio728_raster);

    object_class_property_add_str(oc, "dmd5000-program",
                                  msm5xxx_poc_get_dmd5000, msm5xxx_poc_set_dmd5000);
    object_class_property_add_str(oc, "dmd5100-program",
                                  msm5xxx_poc_get_dmd5100, msm5xxx_poc_set_dmd5100);
    object_class_property_add_str(oc, "dmd5100-stats",
                                  msm5xxx_poc_get_dmd5100_stats, NULL);
    object_class_property_add_str(oc, "dmd5100-rejection",
                                  msm5xxx_poc_get_dmd5100_rejection, NULL);
    object_class_property_add_str(oc, "dmd-5500",
                                  msm5xxx_poc_get_dmd_5500,
                                  msm5xxx_poc_set_dmd_5500);
    object_class_property_set_description(
        oc, "dmd-5500", "Detector-provided exact DMD completion protocol");
    object_class_property_add_str(oc, "board-status-input",
                                  msm5xxx_poc_get_board_status_input,
                                  msm5xxx_poc_set_board_status_input);
    object_class_property_set_description(
        oc, "board-status-input",
        "Detector-provided persistent board-status bits");
    object_class_property_add_str(oc, "sio-dte-idle",
                                  msm5xxx_poc_get_sio_dte_idle,
                                  msm5xxx_poc_set_sio_dte_idle);
    object_class_property_add_str(oc, "board-status-input-peer",
                                  msm5xxx_poc_get_board_status_peer,
                                  msm5xxx_poc_set_board_status_peer);
    object_class_property_set_description(oc, "board-status-input-peer",
        "Optional second source-declared GPIO input ADDRESS:MASK:LEVEL");
    object_class_property_add_str(oc, "board-status-descriptor",
                                  msm5xxx_poc_get_board_status_descriptor,
                                  msm5xxx_poc_set_board_status_descriptor);
    object_class_property_set_description(
        oc, "board-status-descriptor",
        "Experimental live descriptor guard for halfword status GPIO");
    object_class_property_add_str(oc, "sd810-fold-irq",
                                  msm5xxx_poc_get_sd810_fold_irq,
                                  msm5xxx_poc_set_sd810_fold_irq);
    object_class_property_set_description(
        oc, "sd810-fold-irq", "Source-qualified GPIO0 edge route");
    object_class_property_add_str(oc, "matrix-input",
                                  msm5xxx_poc_get_matrix_input,
                                  msm5xxx_poc_set_matrix_input);
    object_class_property_set_description(
        oc, "matrix-input", "Detector-provided direct matrix input state");
    object_class_property_add_bool(oc, "matrix-halfword-electrical",
                                   msm5xxx_poc_get_matrix_electrical,
                                   msm5xxx_poc_set_matrix_electrical);
    object_class_property_add_str(oc, "matrix-halfword",
                                  msm5xxx_poc_get_matrix_halfword,
                                  msm5xxx_poc_set_matrix_halfword);
    object_class_property_set_description(
        oc, "matrix-halfword", "Experimental descriptor-gated halfword matrix "
        "with optional active-low ROW_MASK");
    object_class_property_add_str(oc, "matrix-halfword-wires",
                                  msm5xxx_poc_get_matrix_halfword_wires,
                                  msm5xxx_poc_set_matrix_halfword_wires);
    object_class_property_set_description(oc, "matrix-halfword-wires",
        "Descriptor-gated halfword matrix with selected GPIO row wires");
    object_class_property_add_str(oc, "matrix-halfword-third-port",
        msm5xxx_poc_get_matrix_third_port,
        msm5xxx_poc_set_matrix_third_port);
    object_class_property_set_description(oc, "matrix-halfword-third-port",
        "Highest of three GPIO ports carrying halfword matrix row wires");
    object_class_property_add_str(oc, "matrix-key-irq",
        msm5xxx_poc_get_matrix_key_irq,
        msm5xxx_poc_set_matrix_key_irq);
    object_class_property_set_description(oc, "matrix-key-irq",
        "Source-qualified C80 line raised by a closing matrix contact");
    object_class_property_add_str(oc, "matrix-halfword-wire-registers",
        msm5xxx_poc_get_matrix_halfword_wire_registers,
        msm5xxx_poc_set_matrix_halfword_wire_registers);
    object_class_property_set_description(oc, "matrix-halfword-wire-registers",
        "Source-bound sense and row-control registers for halfword GPIO wires");
    object_class_property_add_str(oc, "matrix-halfword-five-wires",
        msm5xxx_poc_get_matrix_halfword_five_wires,
        msm5xxx_poc_set_matrix_halfword_five_wires);
    object_class_property_set_description(oc, "matrix-halfword-five-wires",
        "Halfword GPIO row wires and five active-low sense pins");
    object_class_property_add_str(oc, "matrix-external-wires",
        msm5xxx_poc_get_matrix_external_wires,
        msm5xxx_poc_set_matrix_external_wires);
    object_class_property_set_description(oc, "matrix-external-wires",
        "External row latches and active-low keypad sense wires");
    object_class_property_add_str(oc, "matrix-encoded-ports",
        msm5xxx_poc_get_matrix_encoded_ports,
        msm5xxx_poc_set_matrix_encoded_ports);
    object_class_property_set_description(oc, "matrix-encoded-ports",
        "Descriptor-gated encoded keypad on GPIO728 and GPIO72c");
    object_class_property_add_str(oc, "experimental-matrix-contact",
                                  msm5xxx_poc_get_experimental_matrix_contact,
                                  msm5xxx_poc_set_experimental_matrix_contact);
    object_class_property_set_description(oc, "experimental-matrix-contact",
        "Explicit mapped-matrix contact electrical approximation; no default level");
    object_class_property_add_str(oc, "matrix-row734",
        msm5xxx_poc_get_matrix_row734, msm5xxx_poc_set_matrix_row734);
    object_class_property_add_str(oc, "matrix-row734-state",
        msm5xxx_poc_get_matrix_row734_state, NULL);
    object_class_property_add_str(oc, "matrix-low5",
                                  msm5xxx_poc_get_matrix_low5,
                                  msm5xxx_poc_set_matrix_low5);
    object_class_property_set_description(
        oc, "matrix-low5", "Temporary descriptor-qualified low-five sense plane");
    object_class_property_add_str(oc, "matrix-kp-low5",
                                  msm5xxx_poc_get_matrix_kp_low5,
                                  msm5xxx_poc_set_matrix_kp_low5);
    object_class_property_set_description(
        oc, "matrix-kp-low5", "KP descriptor-qualified low-five sense plane");
    object_class_property_add_str(oc, "matrix-sv130",
                                  msm5xxx_poc_get_matrix_sv130,
                                  msm5xxx_poc_set_matrix_sv130);
    object_class_property_set_description(
        oc, "matrix-sv130", "SV130 descriptor-qualified low-five sense plane");
    object_class_property_add_str(oc, "matrix-halfword-loop",
                                  msm5xxx_poc_get_matrix_loop,
                                  msm5xxx_poc_set_matrix_loop);
    object_class_property_set_description(oc, "matrix-halfword-loop",
        "Temporary opt-in loop matrix sense plane; contact released approximation");
    object_class_property_add_str(oc, "matrix-gpio",
                                  msm5xxx_poc_get_matrix_gpio,
                                  msm5xxx_poc_set_matrix_gpio);
    object_class_property_set_description(
        oc, "matrix-gpio", "Temporary qualified distributed byte matrix");
    object_class_property_add_str(oc, "audio-aperture",
                                  msm5xxx_poc_get_audio_aperture,
                                  msm5xxx_poc_set_audio_aperture);
    object_class_property_set_description(
        oc, "audio-aperture", "Detector-provided audio transport aperture");
    object_class_property_add_str(oc, "audio-irq-route",
                                  msm5xxx_poc_get_audio_irq_route,
                                  msm5xxx_poc_set_audio_irq_route);
    object_class_property_add_str(oc, "audio-sites",
                                  msm5xxx_poc_get_audio_sites,
                                  msm5xxx_poc_set_audio_sites);
    object_class_property_set_description(
        oc, "audio-sites", "Detector-provided audio bus access PCs");
    object_class_property_add_str(oc, "experimental-ma5-byte-ns",
                                  msm5xxx_poc_get_ma5_byte_ns,
                                  msm5xxx_poc_set_ma5_byte_ns);
    object_class_property_set_description(
        oc, "experimental-ma5-byte-ns",
        "Opt-in uncalibrated MA5 cold-init byte service period; no renderer");
    object_class_property_add_str(oc, "experimental-ma5-clki-hz",
                                  msm5xxx_poc_get_ma5_clki_hz,
                                  msm5xxx_poc_set_ma5_clki_hz);
    object_class_property_set_description(
        oc, "experimental-ma5-clki-hz",
        "Explicit experimental START-driven counter clock; empty-FIFO timing unverified");
    object_class_property_add_str(oc, "experimental-ma5-target-rate-hz",
                                  msm5xxx_poc_get_ma5_target_rate_hz,
                                  msm5xxx_poc_set_ma5_target_rate_hz);
    object_class_property_set_description(
        oc, "experimental-ma5-target-rate-hz",
        "Temporary clock inference from runtime PLL bytes and PC target rate; uncalibrated");
    object_class_property_add_str(oc, "experimental-ma5-irq-route",
                                  msm5xxx_poc_get_ma5_irq_route,
                                  msm5xxx_poc_set_ma5_irq_route);
    object_class_property_add_str(oc, "ma3-gpio-irq",
                                  msm5xxx_poc_get_ma3_gpio_irq,
                                  msm5xxx_poc_set_ma3_gpio_irq);
    object_class_property_set_description(
        oc, "experimental-ma5-irq-route",
        "Opt-in same-image GPIO/parent route with live callback/polarity/enable gates");
    object_class_property_add_bool(oc, "experimental-audio-readback",
                                  msm5xxx_poc_get_audio_readback,
                                  msm5xxx_poc_set_audio_readback);
    object_class_property_set_description(
        oc, "experimental-audio-readback",
        "Opt-in inferred reset readback; not validated silicon behavior");
    object_class_property_add_str(oc, "experimental-audio-packet-bus",
                                  msm5xxx_poc_get_audio_packet_bus,
                                  msm5xxx_poc_set_audio_packet_bus);
    object_class_property_set_description(
        oc, "experimental-audio-packet-bus",
        "Opt-in primary-NOR wrapper for partial command-2 state; no renderer");
    object_class_property_add_bool(oc, "audio-packet-sequence",
                                  msm5xxx_poc_get_audio_packet_sequence,
                                  msm5xxx_poc_set_audio_packet_sequence);
    object_class_property_set_description(
        oc, "audio-packet-sequence",
        "Opt-in raw sequence packet receiver after executed reset; no timing or renderer");
    object_class_property_add_bool(oc, "audio-packet-clear-pulse",
                                  msm5xxx_poc_get_audio_packet_clear_pulse,
                                  msm5xxx_poc_set_audio_packet_clear_pulse);
    object_class_property_set_description(
        oc, "audio-packet-clear-pulse",
        "Opt-in bounded aggregate control pulse; no FIFO timing or renderer");
    object_class_property_add_str(oc, "experimental-protected-nor",
        msm5xxx_poc_get_protected, msm5xxx_poc_set_protected);
    object_class_property_add_str(oc, "protected-nor-source",
        msm5xxx_poc_get_protected_source, msm5xxx_poc_set_protected_source);
    object_class_property_add_str(oc, "protected-nor-bank",
        msm5xxx_poc_get_protected_bank, msm5xxx_poc_set_protected_bank);
    object_class_property_add_str(oc, "protected-nor-stats",
        msm5xxx_poc_get_protected_stats, NULL);
    object_class_property_add_str(oc, "dinor-part",
        msm5xxx_poc_get_dinor_part, msm5xxx_poc_set_dinor_part);
    object_class_property_set_description(
        oc, "dinor-part",
        "Generic DINOR flash bank BANK_BASE:BANK_SIZE:SECTOR_SIZE[:ID[:ERASE_NS]]");
    object_class_property_add_str(oc, "experimental-whole-primary-x16-nor",
                                  msm5xxx_poc_get_whole_primary_x16,
                                  msm5xxx_poc_set_whole_primary_x16);
    object_class_property_set_description(
        oc, "experimental-whole-primary-x16-nor",
        "Explicit virtual whole-primary base0 x16 SIZE:SECTOR:ID0:ID1[:COUNT:LENGTH...]");
    object_class_property_add_str(oc, "primary-x16-nor",
                                  msm5xxx_poc_get_primary_x16_nor,
                                  msm5xxx_poc_set_primary_x16_nor);
    object_class_property_set_description(
        oc, "primary-x16-nor",
        "Detector-provided writable primary x16 NOR tail");
    object_class_property_add_bool(
        oc, "primary-x16-write-while-suspended",
        msm5xxx_poc_get_primary_x16_write_while_suspended,
        msm5xxx_poc_set_primary_x16_write_while_suspended);
    object_class_property_set_description(
        oc, "primary-x16-write-while-suspended",
        "Permit primary x16 NOR programming during erase suspend");
    object_class_property_add_str(oc, "record-x16-nor",
                                  msm5xxx_poc_get_record_x16_nor,
                                  msm5xxx_poc_set_record_x16_nor);
    object_class_property_set_description(
        oc, "record-x16-nor",
        "Detector-provided descriptor-mapped Record x16 NOR");
    object_class_property_add_str(oc, "intel-x16-nor",
                                  msm5xxx_poc_get_intel_x16_nor,
                                  msm5xxx_poc_set_intel_x16_nor);
    object_class_property_set_description(
        oc, "intel-x16-nor",
        "Detector-provided external direct-command Intel x16 NOR");
    object_class_property_add_bool(oc, "sharp-nv-status-mirror",
                                  msm5xxx_poc_get_sharp_nv_status_mirror,
                                  msm5xxx_poc_set_sharp_nv_status_mirror);
    object_class_property_add_bool(oc, "sharp-nv-wp-high",
                                  msm5xxx_poc_get_sharp_nv_wp_high,
                                  msm5xxx_poc_set_sharp_nv_wp_high);
    object_class_property_add_str(oc, "intel-adjacent-nv16",
                                 msm5xxx_poc_get_intel_adjacent_nv16,
                                 msm5xxx_poc_set_intel_adjacent_nv16);
    object_class_property_add_str(oc, "sharp-primary-nv",
                                 msm5xxx_poc_get_sharp_primary_nv,
                                 msm5xxx_poc_set_sharp_primary_nv);
    object_class_property_add_str(oc, "intel-adjacent-nv",
                                 msm5xxx_poc_get_intel_adjacent_nv,
                                 msm5xxx_poc_set_intel_adjacent_nv);
    object_class_property_set_description(oc, "intel-adjacent-nv",
        "Explicit adjacent Intel compatible NV experiment with two x8 status lanes");
    object_class_property_add_bool(oc, "amd-adjacent-nv",
                                  msm5xxx_poc_get_amd_adjacent_nv,
                                  msm5xxx_poc_set_amd_adjacent_nv);
    object_class_property_set_description(oc, "amd-adjacent-nv",
        "Explicit disjoint CFI02 NV bank immediately after ROM and below RAM/MMIO");
    object_class_property_add_str(oc, "amd-x16-nor",
                                  msm5xxx_poc_get_amd_x16_nor,
                                  msm5xxx_poc_set_amd_x16_nor);
    object_class_property_set_description(
        oc, "amd-x16-nor",
        "Detector-provided RAM-overlap direct-command AMD x16 NOR");
    object_class_property_add_str(oc, "mapped-primary-x16-nor",
                                  msm5xxx_poc_get_mapped_primary_x16_nor,
                                  msm5xxx_poc_set_mapped_primary_x16_nor);
    object_class_property_set_description(
        oc, "mapped-primary-x16-nor",
        "Detector-provided mapped primary Intel x16 NOR aperture");
    object_class_property_add_str(oc, "fujitsu-x16-nor",
                                  msm5xxx_poc_get_fujitsu_x16_nor,
                                  msm5xxx_poc_set_fujitsu_x16_nor);
    object_class_property_set_description(
        oc, "fujitsu-x16-nor",
        "Detector-provided primary/secondary Fujitsu x16 NOR layout");
    object_class_property_add_bool(oc, "upper-x8-nor",
                                   msm5xxx_poc_get_upper_x8_nor,
                                   msm5xxx_poc_set_upper_x8_nor);
    object_class_property_set_description(
        oc, "upper-x8-nor",
        "Enable the detector-admitted fixed upper x8 AMD NOR class");
    object_class_property_add_bool(oc, "upper-x16-nor",
                                   msm5xxx_poc_get_upper_x16_nor,
                                   msm5xxx_poc_set_upper_x16_nor);
    object_class_property_set_description(
        oc, "upper-x16-nor",
        "Enable the detector-admitted fixed upper x16 AMD NOR class");
    object_class_property_add_str(oc, "rex-irq", msm5xxx_poc_get_rex_irq,
                                  msm5xxx_poc_set_rex_irq);
    object_class_property_set_description(
        oc, "rex-irq", "Detector-provided REX periodic IRQ route");
    object_class_property_add_str(oc, "experimental-rex-copied-c80",
        msm5xxx_poc_get_rex_copied_c80, msm5xxx_poc_set_rex_copied_c80);
    object_class_property_add_str(oc, "rex-static-c80",
                                  msm5xxx_poc_get_rex_static_c80,
                                  msm5xxx_poc_set_rex_static_c80);
    object_class_property_set_description(
        oc, "rex-static-c80",
        "Explicit detector- and runtime-gated C80 periodic IRQ route");
    object_class_property_add_str(oc, "rex-sv130",
                                  msm5xxx_poc_get_rex_sv130,
                                  msm5xxx_poc_set_rex_sv130);
    object_class_property_set_description(
        oc, "rex-sv130", "Source-qualified byte-armed overlay IRQ route");
    object_class_property_add_str(oc, "experimental-small-page-nand-state",
                                  msm5xxx_poc_get_small_nand_state, NULL);
    object_class_property_add_str(oc, "experimental-small-page-nand",
                                  msm5xxx_poc_get_small_nand,
                                  msm5xxx_poc_set_small_nand);
    object_class_property_set_description(
        oc, "experimental-small-page-nand",
        "Explicit virtual NAND DATA:ALE:CLE:READY:MASK[:IDLE_RESET_NS] route");
    object_class_property_add_str(oc, "nand-part", msm5xxx_poc_get_nand_part,
                                  msm5xxx_poc_set_nand_part);
    object_class_property_set_description(
        oc, "nand-part",
        "Generic standard-part NAND DATA:ALE:CLE:READY:MASK:ACTIVE_HI:BLOCKS:PAGE:SPARE:PPB:WIDTH[:ID]");
    object_class_property_add_str(oc, "mdocplus", msm5xxx_poc_get_mdocplus,
                                  msm5xxx_poc_set_mdocplus);
    object_class_property_set_description(
        oc, "mdocplus",
        "Detector-provided DiskOnChip Millennium Plus window BASE");
    object_class_property_add_str(oc, "companion-link",
                                  msm5xxx_poc_get_companion_link,
                                  msm5xxx_poc_set_companion_link);
    object_class_property_set_description(
        oc, "companion-link",
        "Detector-provided companion processor command lane STATUS:BASE");
    object_class_property_add_str(oc, "raw-nand-main",
                                  msm5xxx_poc_get_raw_nand_main,
                                  msm5xxx_poc_set_raw_nand_main);
    object_class_property_add_str(oc, "raw-nand-ready",
                                  msm5xxx_poc_get_raw_nand_ready,
                                  msm5xxx_poc_set_raw_nand_ready);
    object_class_property_set_description(
        oc, "raw-nand-main",
        "Detector-provided main-area-only small-page x16 NAND route");
    object_class_property_add_str(oc, "experimental-boot-contact",
        msm5xxx_poc_get_boot_contact, msm5xxx_poc_set_boot_contact);
    object_class_property_add_str(oc, "boot-contact-state",
        msm5xxx_poc_get_boot_contact_state, NULL);
    object_class_property_add_str(oc, "boot-keysense-release",
                                   msm5xxx_poc_get_boot_keysense_release,
                                   msm5xxx_poc_set_boot_keysense_release);
    object_class_property_add_str(oc, "boot-keysense-state",
                                   msm5xxx_poc_get_boot_keysense_state, NULL);
    object_class_property_add_str(oc, "spi-nv-source-geometry",
                                   msm5xxx_poc_get_spi_nv_source_geometry,
                                   msm5xxx_poc_set_spi_nv_source_geometry);
    object_class_property_add_str(oc, "experimental-spi-nv-write-ns",
                                   msm5xxx_poc_get_spi_nv_write_ns,
                                   msm5xxx_poc_set_spi_nv_write_ns);
    object_class_property_set_description(
        oc, "experimental-spi-nv-write-ns",
        "Virtual 16KiB/page32 GPIO serial NVM write period in ns; uncalibrated");
    object_class_property_add_str(oc, "experimental-spi-nv-state",
                                   msm5xxx_poc_get_spi_nv_state, NULL);
    object_class_property_add_str(oc, "eeprom-24lcxx-gpio",
                                  msm5xxx_poc_get_eeprom_gpio,
                                  msm5xxx_poc_set_eeprom_gpio);
    object_class_property_set_description(
        oc, "eeprom-24lcxx-gpio",
        "Detector-provided bit-banged 24LCxx GPIO route");
    object_class_property_add(oc, "board-adc-value", "uint32",
                              msm5xxx_poc_get_board_adc_value,
                              msm5xxx_poc_set_board_adc_value, NULL, NULL);
    object_class_property_set_description(
        oc, "board-adc-value", "Detector-provided board ADC byte");
    object_class_property_add(oc, "dc0-battery-mux", "uint32",
                              msm5xxx_poc_get_dc0_battery_mux,
                              msm5xxx_poc_set_dc0_battery_mux,
                              NULL, NULL);
    object_class_property_set_description(
        oc, "dc0-battery-mux", "PMIC ADC mux byte that reads a full battery");
    object_class_property_add(oc, "dc0-board-adc-value", "uint32",
                              msm5xxx_poc_get_dc0_board_adc_value,
                              msm5xxx_poc_set_dc0_board_adc_value,
                              NULL, NULL);
    object_class_property_set_description(
        oc, "dc0-board-adc-value", "Detector-provided DC0 board ADC byte");
    msm5xxx_poc_bank_class_init(oc);
    MSM5XXX_POC_FOR_EACH_BLOCK(block) {
        if (block->class_init) {
            block->class_init(oc);
        }
    }
}
/* split-source-end: 405fc725e71f29b8 */

