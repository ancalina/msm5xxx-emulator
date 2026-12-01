#ifndef MSM5XXX_DISPLAY_BRIDGE_H
#define MSM5XXX_DISPLAY_BRIDGE_H
#include "chardev/char-fe.h"
#include "msm5xxx-display-fast.h"
typedef struct MSM5xxxDisplayBridge MSM5xxxDisplayBridge;
MSM5xxxDisplayBridge *msm5xxx_display_bridge_new(CharFrontend *chr, GByteArray *out);
bool msm5xxx_display_bridge_record(MSM5xxxDisplayBridge *b, const uint8_t record[16]);
void msm5xxx_display_bridge_checkpoint(MSM5xxxDisplayBridge *b);
/* Call before removing written bytes from out, including partial writes. */
void msm5xxx_display_bridge_sent(MSM5xxxDisplayBridge *b, size_t written);
/* Discard queued whole messages/plans, retaining an already-started TX tail
 * and the framing prefix of any stale inbound seed. Owns trimming out. */
void msm5xxx_display_bridge_reset(MSM5xxxDisplayBridge *b);
#endif
