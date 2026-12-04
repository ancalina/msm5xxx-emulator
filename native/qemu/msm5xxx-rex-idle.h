/* Code-qualified intrusive REX idle admission. SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef MSM5XXX_REX_IDLE_H
#define MSM5XXX_REX_IDLE_H
#include <stdbool.h>
#include <stdint.h>

typedef bool (*MSM5xxxRexRead)(void *opaque, uint32_t address, uint32_t *value);

static inline bool msm5xxx_rex_all_blocked(MSM5xxxRexRead read, void *opaque,
    uint32_t current, uint32_t head, uint32_t idle, bool callbacks)
{
    uint32_t node, back, next, wait, sigs, running;
    uint32_t pending, status, suspended;
    unsigned next_offset = callbacks ? 28 : 24;
    unsigned count;
    bool found_idle = false;

    if (!read(opaque, current, &running) || running != idle ||
        !read(opaque, head + next_offset, &node)) {
        return false;
    }
    for (count = 0; node && count < 256; count++) {
        if (node > UINT32_MAX - (callbacks ? 48 : 28) ||
            !read(opaque, node + next_offset + 4, &back) || back != head ||
            !read(opaque, node + next_offset, &next) ||
            !read(opaque, node + 16, &wait) ||
            !read(opaque, node + 12, &sigs)) {
            return false;
        }
        pending = status = suspended = 0;
        if (callbacks && (!read(opaque, node + 24, &pending) ||
            !read(opaque, node + 36, &status) ||
            !read(opaque, node + 48, &suspended))) {
            return false;
        }
        if (pending && pending < 0x80000000U) {
            return false;
        }
        if (node == idle) {
            if (found_idle || wait || next || pending || status || (suspended & 255)) {
                return false;
            }
            found_idle = true;
        } else if ((!wait && !status && !(suspended & 255)) || (sigs & wait)) {
            return false;
        }
        head = node;
        node = next;
    }
    return !node && found_idle;
}
#endif
