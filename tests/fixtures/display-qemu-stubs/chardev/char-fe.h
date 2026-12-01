#ifndef DISPLAY_TEST_CHAR_FE_H
#define DISPLAY_TEST_CHAR_FE_H
#include "qemu/osdep.h"
typedef struct CharFrontend {
    int (*can_read)(void *);
    void (*read)(void *, const uint8_t *, int);
    void *opaque;
} CharFrontend;
static inline void qemu_chr_fe_set_handlers(CharFrontend *chr,
    int (*can_read)(void *), void (*read)(void *, const uint8_t *, int),
    void *event, void *change, void *opaque, GMainContext *context, bool open)
{
    (void)event; (void)change; (void)context; (void)open;
    chr->can_read = can_read;
    chr->read = read;
    chr->opaque = opaque;
}
#endif
