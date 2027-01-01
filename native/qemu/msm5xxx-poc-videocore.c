#include "msm5xxx-poc-internal.h"

/*
 * VideoCore multimedia processor found by display/videocore.py. The ARM
 * reaches its memory and registers through three halfword ports: data with
 * address increment, address (low half, then high half) and control. The
 * processor owns both display panels, so every picture is copied into its
 * memory and shown by a message.
 *
 * The uploaded program is stored but not executed. Once released, the device
 * publishes the message block that the ARM driver looks for and answers the
 * display manager and general command services itself. The processor also
 * plays the melodies: they stay silent, but each one ends after its own
 * length, because the firmware waits for that notice.
 * shortcut: camera, video and loadable applications run on the VideoCore
 * itself and are refused; execute the uploaded program to support them.
 */
#define VC_WINDOW 0x8
#define VC_MEMORY 0x100000
#define VC_REGISTERS 0x10000000
#define VC_REGISTER_SPACE 0x4000
#define VC_RUN 0x10000400
#define VC_RUN_KEY 0xa5a50002
#define VC_LOCK 0x10000c00
#define VC_CONTROL_BELL 0x01
#define VC_CONTROL_READY 0x80
#define VC_BOOT_READY 0x1f8
#define VC_BOOT_BLOCK 0x1fc

/* The message block follows what the ARM driver walks: service offsets, one
 * semaphore byte pair for each direction, then each service's two FIFOs. */
#define VC_BLOCK 0xf0000
#define VC_HOST_FLAGS 0x10
#define VC_FLAGS 0x20
#define VC_SERVICE 0x100
#define VC_SERVICE_SIZE 0x2100
#define VC_FIFO 0x1000
#define VC_MESSAGE_MAGIC 0xf1a55a1f
#define VC_MESSAGE_HEADER 0x10

/* Picture buffers lent to the ARM; four full screens in rotation. */
#define VC_BUFFERS 0x90000
#define VC_BUFFER_SIZE 0x13000
#define VC_BUFFER_COUNT 4

#define VC_DISPLAYS 2
#define VC_PIXELS (256 * 256)

enum { VC_GENERAL = 1, VC_DISPLAY_MANAGER = 2, VC_HOST_REQUEST = 6 };
/* Service order in the message block. */
enum { VC_GENERAL_AT, VC_DISPLAY_AT, VC_REQUEST_AT, VC_SERVICES };

/* A request to the ARM that reports one numbered event. */
#define VC_REQUEST_EVENT 0x47
#define VC_EVENT_MELODY_END 8
#define VC_MELODY_LIMIT 0x100000
/* shortcut: compressed and handyphone melodies all count as one second;
 * decode those sequences when a firmware depends on their length. */
#define VC_MELODY_DEFAULT_MS 1000

enum {
    VC_DM_BUFFER = 3, VC_DM_OPEN = 8, VC_DM_SNAPSHOT = 10, VC_DM_FILL = 11,
    VC_DM_SHOW = 13, VC_DM_CREATE = 21,
};
enum { VC_FETCH_IDLE, VC_FETCH_ADDRESS, VC_FETCH_READY, VC_FETCH_RUNNING };

typedef struct MSM5xxxPOCVideocore {
    uint32_t base;
    uint32_t pin;
    uint32_t size[VC_DISPLAYS][2];
    uint32_t address;
    uint32_t fetch;
    uint32_t handle;
    uint8_t state;
    uint8_t buffer;
    uint8_t control;
    bool high;
    bool running;
    bool playing;
    uint32_t sequence;
    QEMUTimer *melody_timer;
    uint16_t pending[3];
    uint8_t memory[VC_MEMORY];
    uint8_t registers[VC_REGISTER_SPACE];
    uint16_t panel[VC_DISPLAYS][VC_PIXELS];
    MSM5xxxPOCMachineState *machine;
    MemoryRegion region;
    MemoryRegion status_region;
} MSM5xxxPOCVideocore;

static MSM5xxxPOCVideocore msm5xxx_poc_videocore;

static void vc_set32(MSM5xxxPOCVideocore *v, uint32_t address, uint32_t value)
{
    stl_le_p(&v->memory[address & (VC_MEMORY - 4)], value);
}

static uint32_t vc_service(unsigned index)
{
    return VC_SERVICE + index * VC_SERVICE_SIZE;
}

static void vc_start(MSM5xxxPOCVideocore *v)
{
    static const uint8_t types[VC_SERVICES] = {
        VC_GENERAL, VC_DISPLAY_MANAGER, VC_HOST_REQUEST,
    };

    memset(&v->memory[VC_BLOCK], 0,
           VC_SERVICE + ARRAY_SIZE(types) * VC_SERVICE_SIZE);
    for (unsigned i = 0; i < ARRAY_SIZE(types); i++) {
        uint32_t service = vc_service(i);
        uint8_t *header = &v->memory[VC_BLOCK + service];

        stw_le_p(&v->memory[VC_BLOCK + i * 2], service);
        stw_le_p(header + 4, types[i]);
        stw_le_p(header + 6, service + 0x100);
        stw_le_p(header + 8, service + 0x100 + VC_FIFO);
        stw_le_p(header + 10, service + 0x100 + VC_FIFO);
        stw_le_p(header + 12, service + 0x100 + 2 * VC_FIFO);
        stw_le_p(header + 0x10, service + 0x100);
        stw_le_p(header + 0x20, service + 0x100);
        stw_le_p(header + 0x30, service + 0x100 + VC_FIFO);
        stw_le_p(header + 0x40, service + 0x100 + VC_FIFO);
    }
    vc_set32(v, VC_BOOT_READY, 1);
    vc_set32(v, VC_BOOT_BLOCK, VC_BLOCK);
    v->running = true;
}

/* Latch the GPIO edge the processor makes when it has set its flags. */
static void vc_interrupt(MSM5xxxPOCVideocore *v)
{
    MSM5xxxPOCMachineState *s = v->machine;
    unsigned bank = v->pin >> 4;
    uint16_t bit = 1u << (v->pin & 15);

    if (!(msm5xxx_poc_backing_read(s->rex_irq_backing, 0x24 + bank * 4, 2) &
          bit)) {
        return;
    }
    if (s->ma5_irq_configured) {
        s->ma5_gpio_pending[bank] |= bit;
        msm5xxx_poc_ma5_irq_update(s);
        return;
    }
    if (s->ma3_gpio_irq_configured) {
        s->ma3_gpio_pending[bank] |= bit;
        msm5xxx_poc_ma3_gpio_irq_update(s);
        return;
    }
    v->pending[bank] |= bit;
    s->rex_irq_pending[1] |= 0x2000; /* GPIO group line, C84 bit 13. */
    msm5xxx_poc_rex_irq_update(s);
}

/* One ring in the ARM's or the processor's direction. */
static void vc_fifo_copy(MSM5xxxPOCVideocore *v, uint32_t start, uint32_t end,
                         uint32_t *at, uint8_t *data, unsigned size, bool write)
{
    for (unsigned i = 0; i < size; i++) {
        uint8_t *byte = &v->memory[(VC_BLOCK + *at) & (VC_MEMORY - 1)];

        if (write) {
            *byte = data[i];
        } else {
            data[i] = *byte;
        }
        if (++*at >= end) {
            *at = start;
        }
    }
}

static void vc_reply(MSM5xxxPOCVideocore *v, unsigned service,
                     const uint8_t *message, const void *payload, unsigned size)
{
    uint32_t start = vc_service(service) + 0x100 + VC_FIFO;
    uint8_t *header = &v->memory[VC_BLOCK + vc_service(service)];
    uint32_t at = lduw_le_p(header + 0x40);
    uint8_t reply[VC_MESSAGE_HEADER + 0x80] = { 0 };

    size = MIN(size, 0x80);
    memcpy(reply, message, VC_MESSAGE_HEADER);
    stl_le_p(reply + 12, size);
    memcpy(reply + VC_MESSAGE_HEADER, payload, size);
    vc_fifo_copy(v, start, start + VC_FIFO, &at, reply,
                 VC_MESSAGE_HEADER + ROUND_UP(size, 16), true);
    stw_le_p(header + 0x40, at);
}

/* A flag differs from its acknowledge byte while a request is pending. */
static void vc_raise(MSM5xxxPOCVideocore *v, uint8_t services)
{
    uint8_t *block = &v->memory[VC_BLOCK];

    services &= ~(block[VC_FLAGS + 1] ^ block[VC_HOST_FLAGS + 1]);
    if (services) {
        block[VC_FLAGS + 1] ^= services;
        vc_interrupt(v);
    }
}

static uint32_t vc_smaf_number(const uint8_t *data, size_t size, size_t *at)
{
    uint32_t value = 0;

    while (*at < size) {
        uint8_t byte = data[(*at)++];

        value = value << 7 | (byte & 0x7f);
        if (!(byte & 0x80)) {
            break;
        }
    }
    return value;
}

/* Ticks up to the end mark of an uncompressed SMAF mobile sequence. */
static uint64_t vc_smaf_ticks(const uint8_t *data, size_t size)
{
    uint64_t ticks = 0;
    size_t at = 0;

    while (at < size) {
        uint8_t event;

        ticks += vc_smaf_number(data, size, &at);
        if (at >= size) {
            break;
        }
        event = data[at++];
        switch (event >> 4) {
        case 0x8:
        case 0x9:
            at += event >> 4 == 0x9 ? 2 : 1;
            vc_smaf_number(data, size, &at);
            break;
        case 0xa:
        case 0xb:
        case 0xe:
            at += 2;
            break;
        case 0xc:
        case 0xd:
            at++;
            break;
        case 0xf:
            if (event == 0xf0) {
                uint32_t length = vc_smaf_number(data, size, &at);

                at += length;
                break;
            }
            if (event == 0xff && at < size && !data[at]) {
                at++;
                break;
            }
            return event == 0xff && at < size && data[at] == 0x2f ? ticks : 0;
        default:
            return 0;
        }
    }
    return 0;
}

static uint32_t vc_melody_ms(const uint8_t *data, size_t size)
{
    static const uint8_t tick_ms[] = { 1, 2, 4, 5 };
    uint64_t longest = 0;

    if (size < 16 || memcmp(data, "MMMD", 4)) {
        return VC_MELODY_DEFAULT_MS;
    }
    for (size_t at = 8; at + 8 <= size; ) {
        const uint8_t *track = data + at + 8;
        size_t length = MIN(ldl_be_p(data + at + 4), size - at - 8);

        /* Format 2 is the uncompressed one: 20 setup bytes, then chunks. */
        if (!memcmp(data + at, "MTR", 3) && length > 20 && track[0] == 2) {
            uint32_t unit = track[2] & 0xf;

            unit = unit < 4 ? tick_ms[unit] * (track[2] & 0x10 ? 10 : 1) : 4;
            for (size_t part = 20; part + 8 <= length; ) {
                size_t bytes = MIN(ldl_be_p(track + part + 4),
                                   length - part - 8);

                if (!memcmp(track + part, "Mtsq", 4)) {
                    longest = MAX(longest, unit *
                                  vc_smaf_ticks(track + part + 8, bytes));
                }
                part += 8 + bytes;
            }
        }
        at += 8 + length;
    }
    return longest ? MIN(longest, 3600 * 1000) : VC_MELODY_DEFAULT_MS;
}

/* Every started melody ends once: played out, stopped or replaced. */
static void vc_melody_end(void *opaque)
{
    MSM5xxxPOCVideocore *v = opaque;
    uint8_t message[VC_MESSAGE_HEADER] = { 0 };
    uint8_t event[8] = { VC_EVENT_MELODY_END };

    timer_del(v->melody_timer);
    if (!v->playing) {
        return;
    }
    v->playing = false;
    stl_le_p(message, VC_MESSAGE_MAGIC);
    stl_le_p(message + 4, ++v->sequence);
    stl_le_p(message + 8, VC_REQUEST_EVENT);
    vc_reply(v, VC_REQUEST_AT, message, event, sizeof(event));
    vc_raise(v, 1u << VC_REQUEST_AT);
}

/* "rg_load 0 a ADDRESS l LENGTH g n COUNT" plays a melody that the ARM can
 * address; count 0 repeats it until it is stopped. Without g it only loads. */
static void vc_melody_load(MSM5xxxPOCVideocore *v, const char *text)
{
    uint32_t address, length, count, ms = VC_MELODY_DEFAULT_MS;
    int fields = sscanf(text, "rg_load %*u a %u l %u g n %u",
                        &address, &length, &count);

    vc_melody_end(v);
    if (fields != 3 && !(sscanf(text, "rg_load %*u f %*s g n %u",
                                &count) == 1)) {
        return;
    }
    if (fields == 3 && length <= VC_MELODY_LIMIT) {
        g_autofree uint8_t *data = g_malloc0(length + 1);

        if (address_space_read(&address_space_memory, address,
                               MEMTXATTRS_UNSPECIFIED, data, length) ==
            MEMTX_OK) {
            ms = vc_melody_ms(data, length);
        }
    }
    v->playing = true;
    if (count) {
        timer_mod(v->melody_timer, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) +
                  (int64_t)ms * MIN(count, 1000));
    }
}

/* The panels are decoded outside QEMU: send each changed pixel pair at its
 * place in that panel, then one halfword to show the finished picture. */
static void vc_scanout(MSM5xxxPOCVideocore *v, unsigned display, uint32_t *rect,
                       uint32_t source, uint16_t colour)
{
    uint32_t width = v->size[display][0], height = v->size[display][1];
    uint32_t port = v->base + 0x100000 * (display + 1);
    uint32_t pitch = ROUND_UP(rect[2], 16) * 2;
    bool changed = false;

    if (rect[0] >= width || rect[1] >= height) {
        return;
    }
    for (uint32_t y = 0; y < MIN(rect[3], height - rect[1]); y++) {
        uint16_t *line = &v->panel[display][(rect[1] + y) * width];
        uint32_t end = rect[0] + MIN(rect[2], width - rect[0]);

        for (uint32_t x = rect[0] & ~1u; x < end; x += 2) {
            uint32_t before = line[x] | (uint32_t)line[x + 1] << 16;
            uint32_t after;

            for (uint32_t i = MAX(x, rect[0]); i < MIN(x + 2, end); i++) {
                line[i] = !source ? colour : lduw_le_p(&v->memory[
                    (source + y * pitch + (i - rect[0]) * 2) &
                    (VC_MEMORY - 2)]);
            }
            after = line[x] | (uint32_t)line[x + 1] << 16;
            if (after != before) {
                changed = true;
                msm5xxx_poc_lcd_trace_write(v->machine, port +
                    ((rect[1] + y) * width + x) * 2, after, 4);
            }
        }
    }
    if (changed) {
        msm5xxx_poc_lcd_trace_write(v->machine, port, 0, 2);
    }
}

static uint32_t vc_lend_buffer(MSM5xxxPOCVideocore *v)
{
    v->buffer = (v->buffer + 1) % VC_BUFFER_COUNT;
    return VC_BUFFERS + v->buffer * VC_BUFFER_SIZE;
}

static void vc_snapshot(MSM5xxxPOCVideocore *v, unsigned display,
                        const uint32_t *rect, uint32_t buffer)
{
    uint32_t width = v->size[display][0], height = v->size[display][1];
    uint32_t pitch = ROUND_UP(MIN(rect[2], width), 16) * 2;

    for (uint32_t y = 0; y < MIN(rect[3], height); y++) {
        for (uint32_t x = 0; x < MIN(rect[2], width); x++) {
            bool inside = rect[0] < width - x && rect[1] < height - y;

            stw_le_p(&v->memory[(buffer + y * pitch + x * 2) &
                                (VC_MEMORY - 2)],
                     inside ? v->panel[display][(rect[1] + y) * width +
                                                rect[0] + x] : 0);
        }
    }
}

static void vc_display_manager(MSM5xxxPOCVideocore *v, unsigned service,
                               const uint8_t *message, const uint8_t *payload)
{
    uint32_t command = ldl_le_p(message + 8);
    uint32_t words[8], result = 0;
    unsigned display;

    for (unsigned i = 0; i < ARRAY_SIZE(words); i++) {
        words[i] = ldl_le_p(payload + i * 4);
    }
    display = words[0] < VC_DISPLAYS ? words[0] : 0;
    switch (command) {
    case VC_DM_BUFFER:
        result = vc_lend_buffer(v);
        break;
    case VC_DM_SNAPSHOT:
        result = vc_lend_buffer(v);
        vc_snapshot(v, display, words + 1, result);
        break;
    case VC_DM_OPEN:
    case VC_DM_CREATE:
        result = ++v->handle;
        break;
    case VC_DM_FILL:
        vc_scanout(v, display, words + 1, 0, words[5]);
        return;
    case VC_DM_SHOW:
        vc_scanout(v, display, words + 1,
                   VC_BUFFERS + v->buffer * VC_BUFFER_SIZE, 0);
        return;
    default:
        qemu_log_mask(LOG_UNIMP, "videocore: display command %u ignored "
                      "(%x %x %x %x %x %x)\n", command, words[0], words[1],
                      words[2], words[3], words[4], words[5]);
        return;
    }
    stl_le_p(words, result);
    vc_reply(v, service, message, words, 4);
}

static void vc_general(MSM5xxxPOCVideocore *v, unsigned service,
                       const uint8_t *message, const uint8_t *payload)
{
    static const char refused[] = "error=1 error_msg=\"not available\"";
    const char *text = (const char *)payload;
    bool run = g_str_has_prefix(text, "load_application");

    qemu_log_mask(LOG_UNIMP, "videocore: general command \"%s\"\n", text);
    if (g_str_has_prefix(text, "rg_load ")) {
        vc_melody_load(v, text);
    } else if (g_str_has_prefix(text, "rg_stop")) {
        vc_melody_end(v);
    }
    vc_reply(v, service, message, run ? refused : "", run ? sizeof(refused) : 1);
}

/* Take every complete message the ARM has queued. */
static void vc_bell(MSM5xxxPOCVideocore *v)
{
    uint8_t *block = &v->memory[VC_BLOCK];
    uint8_t message[VC_MESSAGE_HEADER], payload[0x200];
    uint8_t raise = 0;

    if (!v->running) {
        return;
    }
    block[VC_FLAGS] = block[VC_HOST_FLAGS];
    for (unsigned i = 0; i < VC_SERVICES; i++) {
        uint32_t start = vc_service(i) + 0x100, end = start + VC_FIFO;
        uint8_t *header = block + vc_service(i);
        uint32_t at = lduw_le_p(header + 0x10);
        uint32_t stop = lduw_le_p(header + 0x20);

        while (at != stop) {
            uint32_t size;

            vc_fifo_copy(v, start, end, &at, message, sizeof(message), false);
            size = ldl_le_p(message + 12);
            if (ldl_le_p(message) != VC_MESSAGE_MAGIC ||
                size >= sizeof(payload)) {
                qemu_log_mask(LOG_GUEST_ERROR,
                              "videocore: malformed message dropped\n");
                at = stop;
                break;
            }
            memset(payload, 0, sizeof(payload));
            vc_fifo_copy(v, start, end, &at, payload, ROUND_UP(size, 16),
                         false);
            payload[size] = 0;
            if (i == VC_REQUEST_AT) {
                continue; /* The ARM's answer to an event. */
            }
            if (i == VC_DISPLAY_AT) {
                vc_display_manager(v, i, message, payload);
            } else {
                vc_general(v, i, message, payload);
            }
            raise |= 1u << i;
        }
        stw_le_p(header + 0x10, at);
    }
    vc_raise(v, raise);
}

static uint8_t *vc_cell(MSM5xxxPOCVideocore *v, uint32_t address)
{
    address &= ~1u;
    if (address < VC_REGISTERS) {
        return &v->memory[address & (VC_MEMORY - 1)];
    }
    address -= VC_REGISTERS;
    return address < VC_REGISTER_SPACE ? &v->registers[address] : NULL;
}

static uint16_t vc_fetch(MSM5xxxPOCVideocore *v)
{
    uint8_t *cell = vc_cell(v, v->fetch);
    uint16_t value = cell ? lduw_le_p(cell) : 0;

    if (v->fetch == VC_LOCK) {
        value |= 1; /* The PLL locks at once. */
    }
    v->fetch += 2;
    return value;
}

static uint64_t vc_read(void *opaque, hwaddr offset, unsigned size)
{
    MSM5xxxPOCVideocore *v = opaque;

    (void)size;
    v->high = false;
    if (offset == 6) {
        return v->control | VC_CONTROL_READY;
    }
    if (offset) {
        return 0;
    }
    if (v->state == VC_FETCH_ADDRESS) {
        /* The first read only starts the fetch. */
        v->fetch = v->address;
        v->state = VC_FETCH_READY;
        return 0;
    }
    v->state = VC_FETCH_RUNNING;
    return vc_fetch(v);
}

static void vc_write(void *opaque, hwaddr offset, uint64_t value, unsigned size)
{
    MSM5xxxPOCVideocore *v = opaque;
    uint8_t *cell;

    (void)size;
    if (offset == 4) {
        v->address = v->high ? (v->address & 0xffff) | (uint32_t)value << 16 :
                               (v->address & 0xffff0000) | value;
        v->high = !v->high;
        /* A new address does not disturb a fetch that is still unread. */
        if (v->state != VC_FETCH_READY) {
            v->state = VC_FETCH_ADDRESS;
        }
        return;
    }
    v->high = false;
    if (offset == 6) {
        v->control = value & 0x7e;
        if (value & VC_CONTROL_BELL) {
            vc_bell(v);
        }
        return;
    }
    if (offset) {
        return;
    }
    v->state = VC_FETCH_IDLE;
    cell = vc_cell(v, v->address);
    if (cell) {
        stw_le_p(cell, value);
    }
    if ((v->address & ~1u) == VC_RUN + 2 &&
        ldl_le_p(&v->registers[VC_RUN - VC_REGISTERS]) == VC_RUN_KEY) {
        vc_start(v);
    }
    v->address += 2;
}

static const MemoryRegionOps msm5xxx_poc_videocore_ops = {
    .read = vc_read,
    .write = vc_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 2, .max_access_size = 2 },
};

/* GPIO group status: write one to clear. */
static uint64_t vc_status_read(void *opaque, hwaddr offset, unsigned size)
{
    MSM5xxxPOCVideocore *v = opaque;

    (void)offset;
    (void)size;
    return v->pending[v->pin >> 4];
}

static void vc_status_write(void *opaque, hwaddr offset, uint64_t value,
                            unsigned size)
{
    MSM5xxxPOCVideocore *v = opaque;

    (void)offset;
    (void)size;
    v->pending[v->pin >> 4] &= ~value;
}

static const MemoryRegionOps msm5xxx_poc_videocore_status_ops = {
    .read = vc_status_read,
    .write = vc_status_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 2, .max_access_size = 2 },
    .impl = { .min_access_size = 2, .max_access_size = 2 },
};

static char *msm5xxx_poc_get_videocore(Object *obj, Error **errp)
{
    MSM5xxxPOCVideocore *v = &msm5xxx_poc_videocore;

    (void)obj;
    (void)errp;
    return !v->base ? g_strdup("") :
        g_strdup_printf("%x:%x:%x:%x:%x:%x", v->base, v->pin, v->size[0][0],
                        v->size[0][1], v->size[1][0], v->size[1][1]);
}

static void msm5xxx_poc_set_videocore(Object *obj, const char *value,
                                      Error **errp)
{
    MSM5xxxPOCMachineState *s = MSM5XXX_POC_MACHINE(obj);
    MSM5xxxPOCVideocore *v = &msm5xxx_poc_videocore;
    uint32_t base, pin, size[4];
    char tail;
    bool valid = !s->cpu && !v->base && value &&
        sscanf(value, "%x:%x:%x:%x:%x:%x%c", &base, &pin, &size[0], &size[1],
               &size[2], &size[3], &tail) == 6 &&
        !(base & 0xfff) && base >= 0x02000000 && base < 0x03000000 && pin < 48;

    for (unsigned i = 0; valid && i < 4; i++) {
        valid = size[i] > 1 && size[i] <= 256 && !(size[i] & 1);
    }
    if (!valid) {
        error_setg(errp, "videocore-host requires BASE:PIN:WIDTH:HEIGHT:"
                   "OUTSIDE_WIDTH:OUTSIDE_HEIGHT");
        return;
    }
    v->base = base;
    v->pin = pin;
    memcpy(v->size, size, sizeof(size));
}

static void msm5xxx_poc_videocore_class_init(ObjectClass *oc)
{
    object_class_property_add_str(oc, "videocore-host",
                                  msm5xxx_poc_get_videocore,
                                  msm5xxx_poc_set_videocore);
    object_class_property_set_description(
        oc, "videocore-host",
        "VideoCore host port, its interrupt pin and its two display panels");
}

static void msm5xxx_poc_videocore_init(MSM5xxxPOCMachineState *s)
{
    MSM5xxxPOCVideocore *v = &msm5xxx_poc_videocore;

    if (!v->base) {
        return;
    }
    v->machine = s;
    v->melody_timer = timer_new_ms(QEMU_CLOCK_VIRTUAL, vc_melody_end, v);
    memory_region_init_io(&v->region, OBJECT(s), &msm5xxx_poc_videocore_ops, v,
                          "msm5xxx-poc.videocore", VC_WINDOW);
    memory_region_add_subregion_overlap(get_system_memory(), v->base,
                                        &v->region, 2);
    /* The sound chip's route already keeps the GPIO group status. */
    if (!s->ma5_irq_configured && !s->ma3_gpio_irq_configured) {
        memory_region_init_io(&v->status_region, OBJECT(s),
                              &msm5xxx_poc_videocore_status_ops, v,
                              "msm5xxx-poc.videocore-status", 2);
        memory_region_add_subregion_overlap(get_system_memory(),
            0x03000c88 + (v->pin >> 4) * 4, &v->status_region, 3);
    }
}

static void msm5xxx_poc_videocore_reset(MSM5xxxPOCMachineState *s)
{
    MSM5xxxPOCVideocore *v = &msm5xxx_poc_videocore;

    (void)s;
    if (v->melody_timer) {
        timer_del(v->melody_timer);
    }
    v->running = v->high = v->playing = false;
    v->state = VC_FETCH_IDLE;
    v->control = 0;
    v->address = 0;
    memset(v->pending, 0, sizeof(v->pending));
    memset(v->memory, 0, sizeof(v->memory));
    memset(v->registers, 0, sizeof(v->registers));
}

static MSM5xxxPOCBlock msm5xxx_poc_videocore_block = {
    .name = "videocore",
    .class_init = msm5xxx_poc_videocore_class_init,
    .init = msm5xxx_poc_videocore_init,
    .reset = msm5xxx_poc_videocore_reset,
};
MSM5XXX_POC_BLOCK(msm5xxx_poc_videocore_block)
