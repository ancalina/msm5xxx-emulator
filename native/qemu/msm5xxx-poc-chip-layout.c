#include "msm5xxx-poc-internal.h"

static MSM5xxxPOCChipLayout *chip_layout_mut(MSM5xxxPOCMachineState *s)
{
    if (!s->chip_layout) {
        s->chip_layout = g_new0(MSM5xxxPOCChipLayout, 1);
    }
    return s->chip_layout;
}

static char *msm5xxx_poc_get_chip_family(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    return g_strdup((s->chip_layout && s->chip_layout->has_family)
                    ? s->chip_layout->family : "");
}

static void msm5xxx_poc_set_chip_family(Object *obj, const char *value,
                                        Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    const char *err;

    if (s->cpu) {
        error_setg(errp, "chip-family is immutable after initialization");
        return;
    }
    err = msm5xxx_poc_chip_layout_parse_family(value, chip_layout_mut(s));
    if (err) {
        error_setg(errp, "chip-family: %s", err);
    }
}

static char *format_block_layout(const MSM5xxxPOCBlockLayout *block)
{
    if (!block || !block->present) {
        return g_strdup("");
    }
    if (block->has_base) {
        return g_strdup_printf("%s:%08x", block->variant, block->base);
    }
    return g_strdup(block->variant);
}

static void parse_block_layout(MSM5xxxPOCMachineState *s, const char *prop,
                               const char *value, MSM5xxxPOCBlockLayout *dst,
                               Error **errp)
{
    const char *err;

    if (s->cpu) {
        error_setg(errp, "%s is immutable after initialization", prop);
        return;
    }
    err = msm5xxx_poc_chip_layout_parse_block(value, dst);
    if (err) {
        error_setg(errp, "%s: %s", prop, err);
    }
}

#define CHIP_LAYOUT_BLOCK_PROP(field, prop_name)                            \
    static char *msm5xxx_poc_get_chip_layout_##field(Object *obj,           \
                                                     Error **errp)          \
    {                                                                       \
        MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);               \
        return format_block_layout(s->chip_layout                           \
                                   ? &s->chip_layout->field : NULL);        \
    }                                                                       \
    static void msm5xxx_poc_set_chip_layout_##field(Object *obj,            \
                                                    const char *value,      \
                                                    Error **errp)           \
    {                                                                       \
        MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);               \
        parse_block_layout(s, prop_name, value,                             \
                           &chip_layout_mut(s)->field, errp);               \
    }

CHIP_LAYOUT_BLOCK_PROP(uart, "chip-layout-uart")
CHIP_LAYOUT_BLOCK_PROP(uart_secondary, "chip-layout-uart-secondary")
CHIP_LAYOUT_BLOCK_PROP(irq, "chip-layout-irq")
CHIP_LAYOUT_BLOCK_PROP(timer, "chip-layout-timer")
CHIP_LAYOUT_BLOCK_PROP(gpio, "chip-layout-gpio")
CHIP_LAYOUT_BLOCK_PROP(sbi, "chip-layout-sbi")
CHIP_LAYOUT_BLOCK_PROP(watchdog, "chip-layout-watchdog")

#undef CHIP_LAYOUT_BLOCK_PROP

static void msm5xxx_poc_chip_layout_class_init(ObjectClass *oc)
{
    object_class_property_add_str(oc, "chip-family",
                                  msm5xxx_poc_get_chip_family,
                                  msm5xxx_poc_set_chip_family);
    object_class_property_set_description(
        oc, "chip-family", "Detected chip register family");

#define ADD_BLOCK_PROP(field, prop_name, desc)                              \
    object_class_property_add_str(oc, prop_name,                            \
                                  msm5xxx_poc_get_chip_layout_##field,      \
                                  msm5xxx_poc_set_chip_layout_##field);     \
    object_class_property_set_description(oc, prop_name, desc)

    ADD_BLOCK_PROP(uart, "chip-layout-uart", "Detected UART variant[:base]");
    ADD_BLOCK_PROP(uart_secondary, "chip-layout-uart-secondary",
                   "Detected secondary UART variant[:base]");
    ADD_BLOCK_PROP(irq, "chip-layout-irq", "Detected IRQ variant[:base]");
    ADD_BLOCK_PROP(timer, "chip-layout-timer", "Detected timer variant[:base]");
    ADD_BLOCK_PROP(gpio, "chip-layout-gpio", "Detected GPIO variant[:base]");
    ADD_BLOCK_PROP(sbi, "chip-layout-sbi", "Detected SBI variant[:base]");
    ADD_BLOCK_PROP(watchdog, "chip-layout-watchdog",
                   "Detected watchdog variant[:base]");

#undef ADD_BLOCK_PROP
}

static MSM5xxxPOCBlock msm5xxx_poc_chip_layout_block = {
    .name = "chip-layout",
    .class_init = msm5xxx_poc_chip_layout_class_init,
};
MSM5XXX_POC_BLOCK(msm5xxx_poc_chip_layout_block)
