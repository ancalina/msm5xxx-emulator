/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef MSM5XXX_BOOT_UPLOAD_H
#define MSM5XXX_BOOT_UPLOAD_H
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

/* shortcut: observed boot-upload peer only; add its CPU/peripherals when a
 * traced application transaction requires execution of the uploaded program. */
typedef struct MSM5xxxBootUpload {
    uint8_t vectors[256], registers[512], *program;
    uint32_t address, bytes;
    uint8_t phase, address_bytes, width, response;
    bool released;
} MSM5xxxBootUpload;

static void msm5xxx_boot_upload_reset(MSM5xxxBootUpload *p)
{
    uint8_t *program = p->program;
    memset(p, 0, sizeof(*p));
    p->program = program;
    memset(program, 0xff, 0x400000);
    p->response = 6;
}

static uint8_t *msm5xxx_boot_upload_byte(MSM5xxxBootUpload *p, uint32_t at)
{
    if (at < sizeof(p->vectors)) {
        return p->vectors + at;
    }
    if (at >= 0xfffff900 && at < 0xfffffb00) {
        return p->registers + at - 0xfffff900;
    }
    if (at >= 0xffc00000 && at < 0xfffff900) {
        return p->program + at - 0xffc00000;
    }
    return NULL;
}

static uint8_t msm5xxx_boot_upload_read(MSM5xxxBootUpload *p, unsigned offset)
{
    if (offset == 0) {
        return p->response ? 0x40 : 0;
    }
    if (offset == 6) {
        uint8_t value = p->response;
        p->response = 0;
        return value;
    }
    return 0;
}

static void msm5xxx_boot_upload_write(MSM5xxxBootUpload *p, unsigned offset,
                                      uint8_t value)
{
    if (offset == 0 && value == 0x80) {
        if (p->phase == 2 && p->bytes && !(p->bytes % p->width)) {
            p->released = true;
        }
        return;
    }
    if (offset == 2 && value == 0x80) {
        if (p->phase == 2) {
            p->response = p->bytes && !(p->bytes % p->width) ? 6 : 0x15;
            p->phase = 0;
        }
        return;
    }
    if (offset != 6 || p->released) {
        return;
    }
    if (p->response) {
        p->phase = 3;
        p->response = 0x15;
        return;
    }
    if (p->phase == 0) {
        if (value < 0xac || value > 0xae) {
            p->response = 0x15;
            return;
        }
        p->width = 1u << (value - 0xac);
        p->address = p->address_bytes = p->bytes = 0;
        p->phase = 1;
    } else if (p->phase == 1) {
        p->address |= (uint32_t)value << (8 * p->address_bytes++);
        if (p->address_bytes == 4) {
            bool valid = !(p->address & (p->width - 1)) &&
                         msm5xxx_boot_upload_byte(p, p->address) &&
                         msm5xxx_boot_upload_byte(p, p->address + p->width - 1);
            p->response = valid ? 6 : 0x15;
            p->phase = valid ? 2 : 3;
        }
    } else if (p->phase == 2) {
        uint8_t *byte = msm5xxx_boot_upload_byte(p, p->address);
        if (!byte || p->bytes == UINT32_MAX) {
            p->phase = 3;
            p->response = 0x15;
        } else {
            *byte = value;
            p->address++;
            p->bytes++;
        }
    }
}
#endif
