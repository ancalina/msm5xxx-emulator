#include "msm5xxx-poc-internal.h"

/*
 * QDSP vocoder mailbox, from audio/qdsp.py. Halfword 0 holds the DSP in reset
 * while 1; halfword 2 interrupts the DSP to take the command whose code the
 * ARM left in the flag variable. Variables are resolved through the firmware's
 * own index table each time. The DSP program is not executed: the model gives
 * the states the vocoder waits for after reset release and after commands.
 * shortcut: mailbox replies only, add DSP execution for voice samples.
 */
typedef struct MSM5xxxPOCQdsp {
    bool enabled;
    uint32_t control;
    uint32_t table;
    uint32_t state_index;
    uint32_t flag_index;
    uint32_t reset_state;
    uint32_t command[4][2];
    unsigned command_count;
    uint8_t regs[8];
    MemoryRegion region;
} MSM5xxxPOCQdsp;

static MSM5xxxPOCQdsp msm5xxx_poc_qdsp;

static bool msm5xxx_poc_qdsp_variable(MSM5xxxPOCQdsp *q, uint32_t index,
                                      hwaddr *address)
{
    uint32_t entries = address_space_ldl_le(&address_space_memory,
                                            q->table + 4,
                                            MEMTXATTRS_UNSPECIFIED, NULL);
    uint32_t count = address_space_ldl_le(&address_space_memory,
                                          q->table + 8,
                                          MEMTXATTRS_UNSPECIFIED, NULL);
    uint32_t entry;

    if (index >= count) {
        return false;
    }
    entry = address_space_ldl_le(&address_space_memory, entries + 4 * index,
                                 MEMTXATTRS_UNSPECIFIED, NULL);
    /* Unmapped entries hold 0xfffff; only DSP memory in the MSM block. */
    if (entry & 1 || entry < 0x03000000 || entry >= 0x04000000) {
        return false;
    }
    *address = entry;
    return true;
}

static void msm5xxx_poc_qdsp_set_state(MSM5xxxPOCQdsp *q, uint32_t state)
{
    hwaddr address;

    if (msm5xxx_poc_qdsp_variable(q, q->state_index, &address)) {
        address_space_stw_le(&address_space_memory, address, state,
                             MEMTXATTRS_UNSPECIFIED, NULL);
    }
}

static uint64_t msm5xxx_poc_qdsp_read(void *opaque, hwaddr offset,
                                      unsigned size)
{
    MSM5xxxPOCQdsp *q = opaque;

    if (offset + size > sizeof(q->regs)) {
        return 0;
    }
    return msm5xxx_poc_backing_read(q->regs, offset, size);
}

static void msm5xxx_poc_qdsp_write(void *opaque, hwaddr offset,
                                   uint64_t value, unsigned size)
{
    MSM5xxxPOCQdsp *q = opaque;
    uint64_t held = msm5xxx_poc_backing_read(q->regs, 0, 2);
    hwaddr flag;
    uint32_t code;
    unsigned i;

    if (offset + size > sizeof(q->regs)) {
        return;
    }
    msm5xxx_poc_backing_write(q->regs, offset, value, size);
    if (held == 1 && !msm5xxx_poc_backing_read(q->regs, 0, 2)) {
        msm5xxx_poc_qdsp_set_state(q, q->reset_state);
    }
    if (msm5xxx_poc_backing_read(q->regs, 2, 2) != 1) {
        return;
    }
    msm5xxx_poc_backing_write(q->regs, 2, 0, 2);
    if (!msm5xxx_poc_qdsp_variable(q, q->flag_index, &flag)) {
        return;
    }
    code = address_space_lduw_le(&address_space_memory, flag,
                                 MEMTXATTRS_UNSPECIFIED, NULL);
    if (!code) {
        return;
    }
    for (i = 0; i < q->command_count; i++) {
        if (q->command[i][0] == code) {
            msm5xxx_poc_qdsp_set_state(q, q->command[i][1]);
        }
    }
    address_space_stw_le(&address_space_memory, flag, 0,
                         MEMTXATTRS_UNSPECIFIED, NULL);
}

static const MemoryRegionOps msm5xxx_poc_qdsp_ops = {
    .read = msm5xxx_poc_qdsp_read,
    .write = msm5xxx_poc_qdsp_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = {
        .min_access_size = 1,
        .max_access_size = 4,
        .unaligned = true,
    },
    .impl = {
        .min_access_size = 1,
        .max_access_size = 4,
        .unaligned = true,
    },
};

static char *msm5xxx_poc_get_qdsp_vocoder(Object *obj, Error **errp)
{
    MSM5xxxPOCQdsp *q = &msm5xxx_poc_qdsp;
    GString *text;
    unsigned i;

    (void)obj;
    (void)errp;
    if (!q->enabled) {
        return g_strdup("");
    }
    text = g_string_new(NULL);
    g_string_printf(text, "%x:%x:%x:%x:%x:", q->control, q->table,
                    q->state_index, q->flag_index, q->reset_state);
    for (i = 0; i < q->command_count; i++) {
        g_string_append_printf(text, "%s%x=%x", i ? ";" : "",
                               q->command[i][0], q->command[i][1]);
    }
    return g_string_free(text, false);
}

static void msm5xxx_poc_set_qdsp_vocoder(Object *obj, const char *value,
                                         Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    MSM5xxxPOCQdsp *q = &msm5xxx_poc_qdsp;
    uint32_t fields[5];
    uint32_t commands[4][2];
    unsigned count = 0;
    const char *part = value, *end;
    unsigned long parsed;
    unsigned i, j;

    if (s->cpu || q->enabled || !part) {
        goto malformed;
    }
    for (i = 0; i < 5; i++) {
        if (!g_ascii_isxdigit(*part) ||
            qemu_strtoul(part, &end, 16, &parsed) || parsed > UINT32_MAX ||
            *end != ':') {
            goto malformed;
        }
        fields[i] = parsed;
        part = end + 1;
    }
    while (*part) {
        if (count == 4) {
            goto malformed;
        }
        for (j = 0; j < 2; j++) {
            if (!g_ascii_isxdigit(*part) ||
                qemu_strtoul(part, &end, 16, &parsed) || !parsed ||
                parsed > UINT16_MAX ||
                (j == 0 ? *end != '=' : (*end != ';' && *end != '\0'))) {
                goto malformed;
            }
            commands[count][j] = parsed;
            if (j == 1 && *end == ';' && !end[1]) {
                goto malformed;
            }
            part = *end ? end + 1 : end;
        }
        for (i = 0; i < count; i++) {
            if (commands[i][0] == commands[count][0]) {
                goto malformed;
            }
        }
        count++;
    }
    /* Control halfwords sit in the MSM block; the table is guest RAM. */
    if (!count || fields[0] < 0x03000000 || fields[0] > 0x03fffff8 ||
        fields[0] & 7 || !fields[1] || fields[1] & 3 ||
        fields[2] > UINT16_MAX || fields[3] > UINT16_MAX ||
        fields[2] == fields[3] || !fields[4] || fields[4] > UINT16_MAX) {
        goto malformed;
    }
    q->control = fields[0];
    q->table = fields[1];
    q->state_index = fields[2];
    q->flag_index = fields[3];
    q->reset_state = fields[4];
    memcpy(q->command, commands, sizeof(commands));
    q->command_count = count;
    q->enabled = true;
    return;
malformed:
    error_setg(errp, "qdsp-vocoder requires CONTROL:TABLE:STATE:FLAG:RESET:"
               "CODE=STATE[;...] with one to four distinct commands");
}

static void msm5xxx_poc_qdsp_class_init(ObjectClass *oc)
{
    object_class_property_add_str(oc, "qdsp-vocoder",
                                  msm5xxx_poc_get_qdsp_vocoder,
                                  msm5xxx_poc_set_qdsp_vocoder);
    object_class_property_set_description(
        oc, "qdsp-vocoder",
        "QDSP vocoder reset release and command acknowledgement");
}

static void msm5xxx_poc_qdsp_init(MSM5xxxPOCMachineState *s)
{
    MSM5xxxPOCQdsp *q = &msm5xxx_poc_qdsp;

    if (!q->enabled) {
        return;
    }
    memory_region_init_io(&q->region, OBJECT(s), &msm5xxx_poc_qdsp_ops, q,
                          "msm5xxx-poc.qdsp-vocoder", sizeof(q->regs));
    memory_region_add_subregion_overlap(get_system_memory(), q->control,
                                        &q->region, 1);
}

static void msm5xxx_poc_qdsp_reset(MSM5xxxPOCMachineState *s)
{
    (void)s;
    memset(msm5xxx_poc_qdsp.regs, 0, sizeof(msm5xxx_poc_qdsp.regs));
}

static MSM5xxxPOCBlock msm5xxx_poc_qdsp_block = {
    .name = "qdsp",
    .class_init = msm5xxx_poc_qdsp_class_init,
    .init = msm5xxx_poc_qdsp_init,
    .reset = msm5xxx_poc_qdsp_reset,
};
MSM5XXX_POC_BLOCK(msm5xxx_poc_qdsp_block)
