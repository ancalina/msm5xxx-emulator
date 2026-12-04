/* Code-qualified intrusive REX idle admission. SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef MSM5XXX_REX_IDLE_H
#define MSM5XXX_REX_IDLE_H
#include <stdbool.h>
#include <stdint.h>

typedef bool (*MSM5xxxRexRead)(void *opaque, uint32_t address, uint32_t *value);

static inline bool msm5xxx_rex_all_blocked(MSM5xxxRexRead read, void *opaque,
    uint32_t current, uint32_t head, uint32_t idle, unsigned layout)
{
    uint32_t node, back, next, wait, sigs, running;
    uint32_t pending, status, suspended;
    static const unsigned next_offsets[] = {24, 28, 28, 36, 28, 24};
    static const unsigned callback_offsets[] = {0, 24, 24, 32, 0, 0};
    static const unsigned status_offsets[] = {0, 36, 36, 44, 36, 32};
    static const unsigned suspend_offsets[] = {0, 48, 80, 88, 48, 44};
    unsigned next_offset;
    unsigned count;
    bool found_idle = false;
    bool blocked;

    if (layout > 5 || head > UINT32_MAX - next_offsets[layout]) {
        return false;
    }
    next_offset = next_offsets[layout];
    if (!read(opaque, current, &running) || running != idle ||
        !read(opaque, head + next_offset, &node)) {
        return false;
    }
    for (count = 0; node && count < 256; count++) {
        if (node > UINT32_MAX - (layout ? suspend_offsets[layout] : 28) ||
            !read(opaque, node + next_offset + 4, &back) || back != head ||
            !read(opaque, node + next_offset, &next) ||
            !read(opaque, node + 16, &wait) ||
            !read(opaque, node + 12, &sigs)) {
            return false;
        }
        pending = status = suspended = 0;
        if (layout && ((callback_offsets[layout] &&
            !read(opaque, node + callback_offsets[layout], &pending)) ||
            !read(opaque, node + status_offsets[layout], &status) ||
            !read(opaque, node + suspend_offsets[layout], &suspended))) {
            return false;
        }
        blocked = status || (suspended & 255) || (wait && !(sigs & wait));
        if (pending && pending < 0x80000000U) {
            blocked = layout > 1 && (status || (suspended & 255));
        }
        if (node == idle) {
            if (found_idle || wait || next || pending || status || (suspended & 255)) {
                return false;
            }
            found_idle = true;
        } else if (!blocked) {
            return false;
        }
        head = node;
        node = next;
    }
    return !node && found_idle;
}
#endif
