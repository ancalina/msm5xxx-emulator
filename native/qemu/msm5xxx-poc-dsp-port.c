#include "msm5xxx-poc-internal.h"

static char *msm5xxx_poc_get_dsp_port(Object *obj, Error **errp);
static void msm5xxx_poc_set_dsp_port(Object *obj, const char *value,
                                        Error **errp);
/* split-source: 175e99865c175bc7 */


/* shortcut: models only firmware-waited mailbox results, when boot evidence
 * requires output computed from DSP instructions instead of uploaded replies.
 * Uploaded MDSP master: device-owned ready, mailbox and module result.
 * Selection comes from linked reset/upload/completion instructions, and a
 * command completes only after an actual program upload and reset release. */
static const hwaddr dsp_port_bases[] = {
    0x50000000, 0x50200000, 0x50400000, 0x50c00000
};
/* split-source-end: 175e99865c175bc7 */
/* split-source: f3a25fe3dcaf1a60 */

static const unsigned dsp_port_sizes[] = { 0x4000, 0x4000, 0x1000, 0x1000 };
/* split-source-end: f3a25fe3dcaf1a60 */
/* split-source: b07274200aada7ee */


static uint64_t msm5xxx_poc_dsp_port_read(void *opaque, hwaddr offset, unsigned size)
{
    const typeof(((MSM5xxxPOCMachineState *)0)->dsp_port.context[0]) *port = opaque;
    if (!size || size > 4 || offset >= dsp_port_sizes[port->index] ||
        size > dsp_port_sizes[port->index] - offset) {
        return 0;
    }
    return msm5xxx_poc_backing_read(
        port->machine->dsp_port.backing[port->index], offset, size);
}
/* split-source-end: b07274200aada7ee */
/* split-source: fcb41116a115bb8f */


static void msm5xxx_poc_dsp_port_write(void *opaque, hwaddr offset,
                                    uint64_t value, unsigned size)
{
    const typeof(((MSM5xxxPOCMachineState *)0)->dsp_port.context[0]) *port = opaque;
    MSM5xxxPOCMachineState *s = port->machine;
    hwaddr address = dsp_port_bases[port->index] + offset;
    unsigned command;
    uint8_t *data = s->dsp_port.backing[1];
    uint8_t *modules = s->dsp_port.backing[2];

    if (!size || size > 4 || offset >= dsp_port_sizes[port->index] ||
        size > dsp_port_sizes[port->index] - offset) {
        return;
    }
    msm5xxx_poc_backing_write(s->dsp_port.backing[port->index], offset, value, size);
    if (port->index == 0 && value &&
        msm5xxx_poc_backing_read(s->dsp_port.backing[3], 0, 4) & 1) {
        s->dsp_port.uploaded = true;
    }
    if (address == 0x50c00000 && size == 4) {
        if (value & 1) {
            s->dsp_port.held = true;
            s->dsp_port.uploaded = false;
            s->dsp_port.pending = 0;
            msm5xxx_poc_backing_write(data, 0x1514, 0, 2);
            msm5xxx_poc_backing_write(data, s->dsp_port.mailbox - 0x50200000, 0, 2);
            msm5xxx_poc_boot_events_irq(s);
        } else if (s->dsp_port.held && s->dsp_port.uploaded &&
                   (msm5xxx_poc_backing_read(s->dsp_port.backing[3], 0x10, 4) &
                    0x3b) == 0x3b) {
            msm5xxx_poc_backing_write(data, 0x1514, 1, 2);
        }
    }
    if (address != 0x50c00008 || size != 4 || !(value & 0x80000000) ||
        !msm5xxx_poc_backing_read(data, 0x1514, 2)) {
        return;
    }
    command = msm5xxx_poc_backing_read(data, s->dsp_port.mailbox - 0x50200000, 2);
    if (command == 1) {
        value = msm5xxx_poc_backing_read(modules,
                                          s->dsp_port.response + 4 - 0x50400000, 4);
        msm5xxx_poc_backing_write(modules,
                                  s->dsp_port.response - 0x50400000, value, 4);
    } else if (command != 4 && command != 5) {
        return; /* Unsupported commands stay pending for firmware timeout. */
    }
    msm5xxx_poc_backing_write(data, s->dsp_port.mailbox - 0x50200000, 0, 2);
    if (command == 1) {
        s->dsp_port.pending |= s->dsp_port.irq_mask;
        msm5xxx_poc_boot_events_irq(s);
    }
}
/* split-source-end: fcb41116a115bb8f */
/* split-source: 256c81acc9f80849 */


static uint64_t msm5xxx_poc_dsp_port_host_read(void *opaque, hwaddr offset,
                                                unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    MSM5xxxPOCDspPort *port = &s->dsp_port;
    uint16_t value;

    if (size != 2 || offset >= 0x20) {
        return 0;
    }
    if (offset == 8) {
        return port->host_audio_address;
    }
    if (offset != 12) {
        return 0;
    }
    value = port->host_audio_words[port->host_audio_address & 0x0fff];
    port->host_audio_address = (port->host_audio_address + 1) & 0x0fff;
    return value;
}
/* split-source-end: 256c81acc9f80849 */
/* split-source: 7d65a66f153c1434 */


static void msm5xxx_poc_dsp_port_host_write(void *opaque, hwaddr offset,
                                             uint64_t value, unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    MSM5xxxPOCDspPort *port = &s->dsp_port;

    if (size != 2 || offset >= 0x20) {
        return;
    }
    if (offset == 8) {
        port->host_audio_address = value & 0x0fff;
    } else if (offset == 12) {
        port->host_audio_words[port->host_audio_address & 0x0fff] = value;
        port->host_audio_address = (port->host_audio_address + 1) & 0x0fff;
    }
}
/* split-source-end: 7d65a66f153c1434 */
/* split-source: c3f2e43d3505ca1b */


static const MemoryRegionOps msm5xxx_poc_dsp_port_host_ops = {
    .read = msm5xxx_poc_dsp_port_host_read,
    .write = msm5xxx_poc_dsp_port_host_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 2, .max_access_size = 2 },
    .impl = { .min_access_size = 2, .max_access_size = 2 },
};
/* split-source-end: c3f2e43d3505ca1b */
/* split-source: cdab20479366a88e */


static uint64_t msm5xxx_poc_dsp_port_host_demod_read(void *opaque,
                                                       hwaddr offset,
                                                       unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    MSM5xxxPOCDspPort *port = &s->dsp_port;
    uint16_t value;

    if (offset == 0x1c && size == 1) {
        return port->host_demod_status;
    }
    if (size != 2 || offset >= 0x20) {
        return 0;
    }
    if (offset == 12) {
        return port->host_demod_address;
    }
    if (offset != 16) {
        return 0;
    }
    value = port->host_demod_words[port->host_demod_address & 0x0fff];
    port->host_demod_address = (port->host_demod_address + 1) & 0x0fff;
    return value;
}
/* split-source-end: cdab20479366a88e */
/* split-source: 26370e5187e322aa */


static void msm5xxx_poc_dsp_port_host_demod_write(void *opaque, hwaddr offset,
                                                   uint64_t value,
                                                   unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    MSM5xxxPOCDspPort *port = &s->dsp_port;

    if (offset == 0x1c && size == 1) {
        port->host_demod_status = value;
    } else if (offset == 12 && size == 2) {
        port->host_demod_address = value & 0x0fff;
    } else if (offset == 16 && size == 2) {
        port->host_demod_words[port->host_demod_address & 0x0fff] = value;
        port->host_demod_address = (port->host_demod_address + 1) & 0x0fff;
    }
}
/* split-source-end: 26370e5187e322aa */
/* split-source: 83f8f87a8e6a69f9 */


static uint64_t msm5xxx_poc_dsp_port_host_readback_read(void *opaque,
                                                        hwaddr offset,
                                                        unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    MSM5xxxPOCDspPort *port = &s->dsp_port;
    uint16_t value;

    if (offset == 12 && size == 1) {
        return port->host_readback_address;
    }
    if (offset != 8 || size != 2 || port->host_readback_mode != 0x0e) {
        return 0;
    }
    value = port->host_demod_words[port->host_readback_address & 0x0fff];
    port->host_readback_address = (port->host_readback_address + 1) & 0x0fff;
    return value;
}
/* split-source-end: 83f8f87a8e6a69f9 */
/* split-source: 8d78caeb218c9010 */


static void msm5xxx_poc_dsp_port_host_readback_write(void *opaque,
                                                      hwaddr offset,
                                                      uint64_t value,
                                                      unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;
    MSM5xxxPOCDspPort *port = &s->dsp_port;

    if (offset == 8 && size == 1) {
        port->host_readback_mode = value;
    } else if (offset == 12 && size == 1) {
        port->host_readback_address = value & 0x0fff;
    }
}
/* split-source-end: 8d78caeb218c9010 */
/* split-source: 4451bc7dcce73058 */


static uint64_t msm5xxx_poc_dsp_port_host_status_read(void *opaque,
                                                      hwaddr offset,
                                                      unsigned size)
{
    MSM5xxxPOCMachineState *s = opaque;

    return offset == 0 && size == 1 ? s->dsp_port.host_status_value : 0;
}
/* split-source-end: 4451bc7dcce73058 */
/* split-source: 4e767423349cd5de */


static void msm5xxx_poc_dsp_port_host_status_write(void *opaque,
                                                     hwaddr offset,
                                                     uint64_t value,
                                                     unsigned size)
{
    (void)opaque;
    (void)offset;
    (void)value;
    (void)size;
}
/* split-source-end: 4e767423349cd5de */
/* split-source: 3305de0899878caa */


static const MemoryRegionOps msm5xxx_poc_dsp_port_host_demod_ops = {
    .read = msm5xxx_poc_dsp_port_host_demod_read,
    .write = msm5xxx_poc_dsp_port_host_demod_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2 },
    .impl = { .min_access_size = 1, .max_access_size = 2 },
};
/* split-source-end: 3305de0899878caa */
/* split-source: 8c6a8f4ad31f7fa9 */


static const MemoryRegionOps msm5xxx_poc_dsp_port_host_readback_ops = {
    .read = msm5xxx_poc_dsp_port_host_readback_read,
    .write = msm5xxx_poc_dsp_port_host_readback_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2 },
    .impl = { .min_access_size = 1, .max_access_size = 2 },
};
/* split-source-end: 8c6a8f4ad31f7fa9 */
/* split-source: 3a56f789da8cb647 */


static const MemoryRegionOps msm5xxx_poc_dsp_port_host_status_ops = {
    .read = msm5xxx_poc_dsp_port_host_status_read,
    .write = msm5xxx_poc_dsp_port_host_status_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 1 },
    .impl = { .min_access_size = 1, .max_access_size = 1 },
};
/* split-source-end: 3a56f789da8cb647 */
/* split-source: 28f572a15c8dbd70 */


static void msm5xxx_poc_dsp_port_legacy_reset(MSM5xxxPOCMachineState *s)
{
    s->dsp_port.legacy_held = false;
    s->dsp_port.legacy_program = false;
    s->dsp_port.legacy_data = false;
    s->dsp_port.legacy_ready = false;
}
/* split-source-end: 28f572a15c8dbd70 */
/* split-source: 04b3a7ff4e12dc4b */


void msm5xxx_poc_dsp_port_legacy_write(
    MSM5xxxPOCMachineState *s, unsigned index, hwaddr offset,
    uint64_t value, unsigned size)
{
    MSM5xxxPOCDspPort *port = &s->dsp_port;

    if (!s->boot_legacy_services) {
        return;
    }
    if (index == LEGACY_DSP_PROGRAM && port->legacy_held) {
        port->legacy_program = true;
    } else if (index == LEGACY_DSP_DATA && port->legacy_held && offset < 0x1000) {
        port->legacy_data = true;
    } else if (index == LEGACY_DSP_CONTROL && offset == 0 && size == 4) {
        if (value & 1) {
            port->legacy_held = true;
            port->legacy_program = port->legacy_data = false;
            port->legacy_ready = false;
            msm5xxx_poc_backing_write(s->boot_legacy_map_data[LEGACY_DSP_DATA],
                                      0x10d4, 0, 2);
        } else if (port->legacy_held && port->legacy_program &&
                   port->legacy_data) {
            port->legacy_held = false;
            port->legacy_ready = true;
            msm5xxx_poc_backing_write(s->boot_legacy_map_data[LEGACY_DSP_DATA],
                                      0x10d4, 1, 2);
        }
    } else if (index == LEGACY_DSP_CONTROL && offset == 8 && size == 4 &&
               (value & UINT32_C(0x80000000)) && port->legacy_ready &&
               msm5xxx_poc_backing_read(s->boot_legacy_map_data[LEGACY_DSP_DATA],
                                        0x1134, 2) == 1) {
        uint64_t requested = msm5xxx_poc_backing_read(
            s->boot_legacy_map_data[LEGACY_DSP_SHARED], 0x700, 4);
        msm5xxx_poc_backing_write(
            s->boot_legacy_map_data[LEGACY_DSP_SHARED], 0x6fc, requested, 4);
        msm5xxx_poc_backing_write(s->boot_legacy_map_data[LEGACY_DSP_DATA],
                                  0x1134, 0, 2);
    }
}
/* split-source-end: 04b3a7ff4e12dc4b */
/* split-source: 56055de0eee51c31 */


bool msm5xxx_poc_dsp_port_enabled(const MSM5xxxPOCMachineState *s)
{
    return s->dsp_port.mailbox != 0;
}
/* split-source-end: 56055de0eee51c31 */
/* split-source: a081dc88c3064ea6 */


uint32_t msm5xxx_poc_dsp_port_irq_mask(const MSM5xxxPOCMachineState *s)
{
    return s->dsp_port.irq_mask;
}
/* split-source-end: a081dc88c3064ea6 */
/* split-source: 1f61abc2d1ee6e25 */


uint32_t msm5xxx_poc_dsp_port_pending(const MSM5xxxPOCMachineState *s)
{
    return s->dsp_port.pending;
}
/* split-source-end: 1f61abc2d1ee6e25 */
/* split-source: 269414b7481c8244 */


void msm5xxx_poc_dsp_port_ack(MSM5xxxPOCMachineState *s, uint32_t bits)
{
    s->dsp_port.pending &= ~bits;
}
/* split-source-end: 269414b7481c8244 */
/* split-source: 5c99b32a8efdae13 */


static uint64_t msm5xxx_poc_mdsp_read(void *opaque, hwaddr offset, unsigned size)
{
    return msm5xxx_poc_dsp_port_read(opaque, offset, size);
}
/* split-source-end: 5c99b32a8efdae13 */
/* split-source: 40419e55144e166f */


static void msm5xxx_poc_mdsp_write(void *opaque, hwaddr offset,
                                    uint64_t value, unsigned size)
{
    msm5xxx_poc_dsp_port_write(opaque, offset, value, size);
}
/* split-source-end: 40419e55144e166f */
/* split-source: 401944ca85e1bb34 */


static const MemoryRegionOps msm5xxx_poc_dsp_port_ops = {
    .read = msm5xxx_poc_mdsp_read,
    .write = msm5xxx_poc_mdsp_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
    .impl = { .min_access_size = 1, .max_access_size = 4, .unaligned = true },
};
/* split-source-end: 401944ca85e1bb34 */
/* split-source: df1d54869e6d2be7 */


void msm5xxx_poc_mdsp_reset(void *opaque)
{
    MSM5xxxPOCMachineState *s = opaque;

    memset(s->dsp_port.backing, 0, sizeof(s->dsp_port.backing));
    s->dsp_port.held = s->dsp_port.uploaded = s->boot_events_irq_level = false;
    s->dsp_port.pending = 0;
    msm5xxx_poc_boot_events_irq(s);
}
/* split-source-end: df1d54869e6d2be7 */
/* split-source: 97b14f505f216fe1 */


static void msm5xxx_poc_dsp_port_block_reset(MSM5xxxPOCMachineState *s)
{
    if (s->dsp_port.mailbox) {
        msm5xxx_poc_mdsp_reset(s);
    }
    if (s->dsp_port.host_audio_base) {
        memset(s->dsp_port.host_audio_words, 0,
               sizeof(s->dsp_port.host_audio_words));
        s->dsp_port.host_audio_address = 0;
    }
    if (s->dsp_port.host_demod_base) {
        memset(s->dsp_port.host_demod_words, 0,
               sizeof(s->dsp_port.host_demod_words));
        s->dsp_port.host_demod_address = 0;
        s->dsp_port.host_readback_address = 0;
        s->dsp_port.host_demod_status = 0;
        s->dsp_port.host_readback_mode = 0;
    }
    msm5xxx_poc_dsp_port_legacy_reset(s);
}
/* split-source-end: 97b14f505f216fe1 */
/* split-source: 8fef4eb2a26d5341 */


static char *msm5xxx_poc_get_dsp_port_host_transfer(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);

    (void)errp;
    return s->dsp_port.host_audio_base ?
        g_strdup_printf("%x:1000:%x:%x:%x:%x", s->dsp_port.host_audio_base,
            s->dsp_port.host_demod_base, s->dsp_port.host_readback_base,
            s->dsp_port.host_status_address, s->dsp_port.host_status_value) :
        g_strdup("");
}
/* split-source-end: 8fef4eb2a26d5341 */
/* split-source: 35fb904b3b5d64c3 */


static void msm5xxx_poc_set_dsp_port_host_transfer(Object *obj,
                                                    const char *value,
                                                    Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint32_t fields[6];
    bool demod;

    if (s->cpu || s->dsp_port.host_audio_base ||
        !msm5xxx_poc_boot_storage_hex(value, fields, 6) ||
        fields[0] < 0x03000000 || fields[0] > 0x03ffffe0 ||
        (fields[0] & 3) || fields[1] != 0x1000) {
        goto malformed;
    }
    demod = fields[2] || fields[3] || fields[4] || fields[5];
    if (demod &&
        (fields[2] < 0x03000000 || fields[2] > 0x03ffffe0 ||
         fields[3] < 0x03000000 || fields[3] > 0x03ffffe0 ||
         fields[4] < 0x03000000 || fields[4] >= 0x04000000 ||
         fields[3] != fields[4] + 4 || fields[5] > UINT8_MAX ||
         (fields[2] & 3) || (fields[3] & 3) || !fields[5] ||
         (fields[0] < fields[2] + 0x20 && fields[2] < fields[0] + 0x20) ||
         (fields[0] < fields[3] + 0x20 && fields[3] < fields[0] + 0x20) ||
         (fields[2] < fields[3] + 0x20 && fields[3] < fields[2] + 0x20) ||
         (fields[4] >= fields[0] && fields[4] < fields[0] + 0x20) ||
         (fields[4] >= fields[2] && fields[4] < fields[2] + 0x20) ||
         (fields[4] >= fields[3] && fields[4] < fields[3] + 0x20))) {
        goto malformed;
    }
    s->dsp_port.host_audio_base = fields[0];
    s->dsp_port.host_demod_base = fields[2];
    s->dsp_port.host_readback_base = fields[3];
    s->dsp_port.host_status_address = fields[4];
    s->dsp_port.host_status_value = fields[5];
    return;
malformed:
    error_setg(errp, "dsp-host-transfer requires AUDIO:0x1000 and optional linked DEMOD:READBACK:STATUS:VALUE ports");
}
/* split-source-end: 35fb904b3b5d64c3 */
/* split-source: 67dd9231d447da9c */


char *msm5xxx_poc_get_mdsp_master(Object *obj, Error **errp)
{
    return msm5xxx_poc_get_dsp_port(obj, errp);
}
/* split-source-end: 67dd9231d447da9c */
/* split-source: 20c40cc7f51b6fbd */


void msm5xxx_poc_set_mdsp_master(Object *obj, const char *value, Error **errp)
{
    msm5xxx_poc_set_dsp_port(obj, value, errp);
}
/* split-source-end: 20c40cc7f51b6fbd */
/* split-source: f5089967ad7ae6ad */


static void msm5xxx_poc_dsp_port_class_init(ObjectClass *oc)
{
    object_class_property_add_str(oc, "mdsp-master",
        msm5xxx_poc_get_mdsp_master, msm5xxx_poc_set_mdsp_master);
    object_class_property_add_str(oc, "dsp-host-transfer",
        msm5xxx_poc_get_dsp_port_host_transfer,
        msm5xxx_poc_set_dsp_port_host_transfer);
}
/* split-source-end: f5089967ad7ae6ad */
/* split-source: 5bb044ecb3e737a7 */


void msm5xxx_poc_mdsp_init(MachineState *machine,
                                  MSM5xxxPOCMachineState *s)
{
    unsigned i;

    if (!s->dsp_port.mailbox) {
        return;
    }
    if (!s->boot_nand_word) {
        error_report("MDSP master requires the admitted word-bootstrap bus");
        exit(EXIT_FAILURE);
    }
    for (i = 0; i < ARRAY_SIZE(dsp_port_bases); i++) {
        s->dsp_port.context[i].machine = s;
        s->dsp_port.context[i].index = i;
        memory_region_init_io(&s->dsp_port.regions[i], OBJECT(machine),
            &msm5xxx_poc_dsp_port_ops, &s->dsp_port.context[i],
            "msm5xxx-poc.mdsp-master", dsp_port_sizes[i]);
        memory_region_add_subregion_overlap(get_system_memory(), dsp_port_bases[i],
                                            &s->dsp_port.regions[i], 3);
    }
}
/* split-source-end: 5bb044ecb3e737a7 */
/* split-source: fffea03fc6474daa */


static void msm5xxx_poc_dsp_port_block_init(MSM5xxxPOCMachineState *s)
{
    MachineState *machine = MACHINE(s);

    msm5xxx_poc_mdsp_init(machine, s);
    if (s->dsp_port.host_audio_base) {
        memory_region_init_io(&s->dsp_port.host_audio_region, OBJECT(machine),
            &msm5xxx_poc_dsp_port_host_ops, s,
            "msm5xxx-poc.dsp-host-transfer", 0x20);
        memory_region_add_subregion_overlap(get_system_memory(),
            s->dsp_port.host_audio_base, &s->dsp_port.host_audio_region, 3);
    }
    if (s->dsp_port.host_demod_base) {
        memory_region_init_io(&s->dsp_port.host_demod_region, OBJECT(machine),
            &msm5xxx_poc_dsp_port_host_demod_ops, s,
            "msm5xxx-poc.dsp-host-demod", 0x20);
        memory_region_add_subregion_overlap(get_system_memory(),
            s->dsp_port.host_demod_base, &s->dsp_port.host_demod_region, 3);
        memory_region_init_io(&s->dsp_port.host_readback_region, OBJECT(machine),
            &msm5xxx_poc_dsp_port_host_readback_ops, s,
            "msm5xxx-poc.dsp-host-readback", 0x20);
        memory_region_add_subregion_overlap(get_system_memory(),
            s->dsp_port.host_readback_base, &s->dsp_port.host_readback_region, 3);
        memory_region_init_io(&s->dsp_port.host_status_region, OBJECT(machine),
            &msm5xxx_poc_dsp_port_host_status_ops, s,
            "msm5xxx-poc.dsp-host-status", 1);
        memory_region_add_subregion_overlap(get_system_memory(),
            s->dsp_port.host_status_address, &s->dsp_port.host_status_region, 3);
    }
}
/* split-source-end: fffea03fc6474daa */
/* split-source: 307c1613fc783ece */


static char *msm5xxx_poc_get_dsp_port(Object *obj, Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    return g_strdup_printf("%x:%x:%x", s->dsp_port.mailbox, s->dsp_port.response,
                            s->dsp_port.irq_mask);
}
/* split-source-end: 307c1613fc783ece */
/* split-source: 5bceacf4c784a99d */


static void msm5xxx_poc_set_dsp_port(Object *obj, const char *value,
                                        Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    uint32_t fields[3];
    if (s->signal_memory_realized || s->dsp_port.mailbox ||
        !msm5xxx_poc_boot_storage_hex(value, fields, 3) ||
        fields[0] < 0x50201500 || fields[0] >= 0x50201600 || (fields[0] & 1) ||
        fields[1] < 0x50400000 || fields[1] > 0x50400ff8 || (fields[1] & 3) ||
        !fields[2] || (fields[2] & (fields[2] - 1))) {
        error_setg(errp, "MDSP master requires source-bound MAILBOX:RESULT:IRQ_MASK before realization");
        return;
    }
    s->dsp_port.mailbox = fields[0];
    s->dsp_port.response = fields[1];
    s->dsp_port.irq_mask = fields[2];
}
/* split-source-end: 5bceacf4c784a99d */
/* split-source: cd9b3690325c25a6 */


static MSM5xxxPOCBlock dsp_port_block = {
    .name = "dsp-port",
    .class_init = msm5xxx_poc_dsp_port_class_init,
    .init = msm5xxx_poc_dsp_port_block_init,
    .reset = msm5xxx_poc_dsp_port_block_reset,
};
/* split-source-end: cd9b3690325c25a6 */
/* split-source: 6b1bf27cb6693826 */

MSM5XXX_POC_BLOCK(dsp_port_block)

/* split-source-end: 6b1bf27cb6693826 */
