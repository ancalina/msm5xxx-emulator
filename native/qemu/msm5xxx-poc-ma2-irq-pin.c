#include "msm5xxx-poc-internal.h"

/* Active-low MA2 interrupt request that the guest polls as a GPIO input. */
static struct {
    uint32_t address;
    uint8_t mask;
} irq_pin;

static char *irq_pin_get(Object *obj, Error **errp)
{
    return irq_pin.mask ?
        g_strdup_printf("%x:%x", irq_pin.address, irq_pin.mask) : g_strdup("");
}

static void irq_pin_set(Object *obj, const char *value, Error **errp)
{
    uint64_t address, mask;
    const char *end;

    if (MSM5XXX_POC_MACHINE(obj)->cpu) {
        error_setg(errp, "ma2-irq-pin is immutable after initialization");
        return;
    }
    if (qemu_strtou64(value, &end, 16, &address) < 0 || *end != ':' ||
        qemu_strtou64(end + 1, &end, 16, &mask) < 0 || *end ||
        address < MSM5XXX_POC_MSM_BASE + 0x660 ||
        address > MSM5XXX_POC_MSM_BASE + 0x77f ||
        !mask || mask > UINT8_MAX || (mask & (mask - 1))) {
        error_setg(errp, "ma2-irq-pin requires ADDRESS:BIT of a GPIO input");
        return;
    }
    irq_pin.address = address;
    irq_pin.mask = mask;
}

static bool irq_pin_requested(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;
    bool requested;

    qemu_mutex_lock(&s->audio_core_lock);
    requested = !msm5xxx_ma2_rejected(&s->ma2_audio) &&
                msm5xxx_ma2_irq_pending(&s->ma2_audio);
    qemu_mutex_unlock(&s->audio_core_lock);
    return requested;
}

static void irq_pin_class_init(ObjectClass *oc)
{
    object_class_property_add_str(oc, "ma2-irq-pin", irq_pin_get, irq_pin_set);
}

/* The block name sorts before pad-gpio, which maps the attached pins. */
static void irq_pin_init(MSM5xxxPOCMachineState *s)
{
    if (irq_pin.mask && s->audio_ma2) {
        msm5xxx_poc_gpio_pad_attach_pin(s, irq_pin.address, irq_pin.mask, false,
                                        NULL, irq_pin_requested, s, &error_fatal);
    }
}

static MSM5xxxPOCBlock irq_pin_block = {
    .name = "ma2-irq-pin",
    .class_init = irq_pin_class_init,
    .init = irq_pin_init,
};
MSM5XXX_POC_BLOCK(irq_pin_block)
