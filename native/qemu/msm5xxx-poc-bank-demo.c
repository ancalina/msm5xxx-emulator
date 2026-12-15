#include "msm5xxx-poc-internal.h"

#define MSM5XXX_POC_DEMO_UART_STATUS_OFFSET UINT32_C(0x7b4)
#define MSM5XXX_POC_DEMO_UART_STATUS_SIZE UINT32_C(4)

static bool msm5xxx_poc_get_bank_uart_status_demo(Object *obj, Error **errp)
{
    return MSM5XXX_POC_MACHINE(obj)->bank_uart_status_demo;
}

static void msm5xxx_poc_set_bank_uart_status_demo(Object *obj, bool value,
                                                  Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    if (s->cpu) {
        error_setg(errp, "bank-uart-status-demo is immutable after initialization");
        return;
    }
    s->bank_uart_status_demo = value;
}

static void msm5xxx_poc_bank_demo_class_init(ObjectClass *oc)
{
    object_class_property_add_bool(oc, "bank-uart-status-demo",
                                   msm5xxx_poc_get_bank_uart_status_demo,
                                   msm5xxx_poc_set_bank_uart_status_demo);
    object_class_property_set_description(
        oc, "bank-uart-status-demo",
        "Default-off demo overlay on 0x030007b4..0x030007b7 forwarding to RAM");
}

static void msm5xxx_poc_bank_demo_init(MSM5xxxPOCMachineState *s)
{
    if (!s->bank_uart_status_demo) {
        return;
    }
    const MSM5xxxPOCBankRangeDesc range = {
        .offset = MSM5XXX_POC_DEMO_UART_STATUS_OFFSET,
        .size = MSM5XXX_POC_DEMO_UART_STATUS_SIZE,
        .name = "bank.uart-status-demo",
        .read = NULL,
        .write = NULL,
        .opaque = s,
    };
    msm5xxx_poc_bank_register(s, &range);
}

static MSM5xxxPOCBlock msm5xxx_poc_bank_demo_block = {
    .name = "bank-demo",
    .class_init = msm5xxx_poc_bank_demo_class_init,
    .init = msm5xxx_poc_bank_demo_init,
};
MSM5XXX_POC_BLOCK(msm5xxx_poc_bank_demo_block)
