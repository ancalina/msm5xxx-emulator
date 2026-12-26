/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "msm5xxx-uim.h"
#include <string.h>

enum { MF = 0x3f00, TELECOM = 0x7f10, CDMA = 0x7f25 };

typedef struct {
    uint8_t *data;
    uint16_t size;
    uint8_t record;
    bool writable;
} CardFile;

static CardFile lookup(MSM5xxxUIM *card, uint16_t id)
{
    MSM5xxxUIMImage *image = &card->image;
    if (card->directory == MF && id == 0x2fe2) {
        return (CardFile){ NULL, 10, 0, false }; /* Unassigned ICCID. */
    }
    if (card->directory == TELECOM && id == 0x6f3a) {
        return (CardFile){ (uint8_t *)image->records.contacts, sizeof(image->records.contacts),
                           sizeof(image->records.contacts[0]), true };
    }
    if (card->directory == CDMA) {
        switch (id) {
        case 0x6f22: return (CardFile){ image->imsi_m, 10, 0, false };
        case 0x6f23: return (CardFile){ image->imsi_t, 10, 0, false };
        case 0x6f28: return (CardFile){ image->home, 5, 5, false };
        case 0x6f3c: return (CardFile){ (uint8_t *)image->records.sms, sizeof(image->records.sms),
                                        sizeof(image->records.sms[0]), true };
        case 0x6f44: return (CardFile){ image->mdn, 11, 11, false };
        /* Unprogrammed files have no keys, operator name or assigned ID. */
        case 0x6f21: return (CardFile){ NULL, 2, 2, false };
        case 0x6f25: return (CardFile){ NULL, 2, 0, false };
        case 0x6f31: case 0x6f32: return (CardFile){ NULL, 8, 0, false };
        /* No OTA features, default service programming status. */
        case 0x6f36: case 0x6f46: return (CardFile){ NULL, 1, 0, false };
        case 0x6f41: return (CardFile){ NULL, 35, 0, false };
        case 0x6f47: return (CardFile){ NULL, 15, 0, false };
        }
    }
    return (CardFile){ 0 };
}

size_t msm5xxx_uim_reset(MSM5xxxUIM *card, uint8_t *reply)
{
    card->directory = MF;
    card->file = 0;
    card->verified = false;
    card->received = card->record = 0;
    reply[0] = 0x3b; /* Direct convention, default T=0, no historical bytes. */
    reply[1] = 0;
    return 2;
}

static size_t status(uint8_t *reply, uint16_t sw)
{
    reply[0] = sw >> 8;
    reply[1] = sw;
    return 2;
}

static bool protected_card(const MSM5xxxUIM *card)
{
    return card->image.pin[0] != 0xff;
}

static bool requires_pin(const MSM5xxxUIM *card)
{
    /* The terminal reads the public ICCID before asking for a PIN. */
    return card->file != 0x2fe2 && protected_card(card);
}

static size_t describe(MSM5xxxUIM *card, uint8_t *reply, unsigned count)
{
    bool ef = card->file && card->header[1] == 0xc0;
    unsigned length = ef ? 15 : 22;
    uint16_t id = ef ? card->file : card->directory;
    uint8_t *f = reply + 1;
    if (count > length) {
        return status(reply, 0x6700);
    }
    memset(f, 0, length);
    f[4] = id >> 8;
    f[5] = id;
    f[6] = ef ? 4 : id == MF ? 1 : 2;
    f[12] = length - 13;
    if (ef) {
        CardFile file = lookup(card, id);
        f[2] = file.size >> 8;
        f[3] = file.size;
        f[8] = (requires_pin(card) ? 0x10 : 0) |
               (file.writable ? (requires_pin(card) ? 1 : 0) : 15);
        f[9] = f[10] = 0xff;
        f[11] = 1;
        f[13] = id == 0x6f21 ? 3 : file.record ? 1 : 0;
        f[14] = file.record;
    } else {
        f[13] = protected_card(card) ? 0 : 0x80;
        f[14] = id == MF ? 2 : 0;
        f[15] = id == CDMA ? 13 : 1;
        f[16] = 1;
        f[18] = 0x80 | card->image.attempts;
    }
    reply[0] = card->header[1];
    return 1 + count + status(f + count, 0x9000);
}

static size_t verify(MSM5xxxUIM *card, uint8_t *reply)
{
    uint8_t old = card->image.attempts;
    if (!protected_card(card)) {
        return status(reply, 0x9802);
    }
    if (!old) {
        return status(reply, 0x9840);
    }
    bool correct = !memcmp(card->image.pin, card->data, sizeof(card->image.pin));
    card->verified = false;
    card->image.attempts = correct ? 3 : old - 1;
    if (!card->save(card->opaque, &card->image)) {
        card->image.attempts = old;
        return status(reply, 0x9240);
    }
    card->verified = correct;
    return status(reply, correct ? 0x9000 : old == 1 ? 0x9840 : 0x9804);
}

static size_t command(MSM5xxxUIM *card, uint8_t *reply)
{
    uint8_t ins = card->header[1], p1 = card->header[2], p2 = card->header[3];
    unsigned count = card->header[4] ? card->header[4] : 256;
    unsigned offset = (p1 << 8) | p2;
    unsigned record = card->record;
    CardFile file = lookup(card, card->file);

    switch (ins) {
    case 0xa4: { /* SELECT */
        uint16_t id = (card->data[0] << 8) | card->data[1];
        if (id == MF || id == TELECOM || id == CDMA) {
            card->directory = id;
            card->file = 0;
            return status(reply, 0x9f16);
        }
        if (!lookup(card, id).size) {
            return status(reply, 0x9404);
        }
        card->record = 0;
        card->file = id;
        return status(reply, 0x9f0f);
    }
    case 0xc0: /* GET RESPONSE */
    case 0xf2: /* STATUS */
        return describe(card, reply, count);
    case 0x20: /* VERIFY CHV1 */
        return verify(card, reply);
    case 0xde:
        /* STORE ESN_ME is a volatile terminal association, not provisioning.
         * shortcut: discard it until a supported command consumes the ESN. */
        return status(reply, 0x9000);
    }
    if (!file.size) {
        return status(reply, 0x9400);
    }
    if (requires_pin(card) && !card->verified) {
        return status(reply, card->image.attempts ? 0x9804 : 0x9840);
    }
    if (ins == 0xb0) { /* READ BINARY */
        if (file.record) {
            return status(reply, 0x9408);
        }
    } else { /* READ RECORD / UPDATE RECORD */
        if (!file.record) {
            return status(reply, 0x9408);
        }
        unsigned records = file.size / file.record;
        if (p2 == 4) {
            record = p1 ? p1 : record;
        } else if (!p1 && p2 == 2) {
            record++;
        } else if (!p1 && p2 == 3) {
            record = record ? record - 1 : records;
        } else {
            return status(reply, 0x6b00);
        }
        if (card->file == 0x6f21 && p2 != 4) {
            record = 1; /* Single cyclic counter. */
        }
        if (!record || record > records) {
            return status(reply, 0x9402);
        }
        if (count != file.record) {
            return status(reply, 0x6700);
        }
        offset = (record - 1) * file.record;
    }
    if (offset + count > file.size) {
        return status(reply, 0x9402);
    }
    if (ins == 0xdc) {
        uint8_t old[255];
        if (!file.writable) {
            return status(reply, 0x9804);
        }
        memcpy(old, file.data + offset, count);
        memcpy(file.data + offset, card->data, count);
        if (!card->save(card->opaque, &card->image)) {
            memcpy(file.data + offset, old, count);
            return status(reply, 0x9240);
        }
        card->record = record;
        return status(reply, 0x9000);
    }
    card->record = record;
    reply[0] = ins;
    if (file.data) {
        memcpy(reply + 1, file.data + offset, count);
    } else {
        memset(reply + 1, card->file == 0x2fe2 ? 0xff : 0, count);
    }
    return 1 + count + status(reply + 1 + count, 0x9000);
}

size_t msm5xxx_uim_tx(MSM5xxxUIM *card, uint8_t byte, uint8_t *reply)
{
    uint8_t *h = card->header;
    if (card->received < 5) {
        h[card->received++] = byte;
        if (card->received < 5) {
            return 0;
        }
        card->received = 0;
        if (h[0] != 0xa0) {
            return status(reply, 0x6e00);
        }
        switch (h[1]) {
        case 0xb0: case 0xb2: case 0xc0: case 0xf2:
            return command(card, reply);
        case 0xa4: case 0x20: case 0xdc: case 0xde:
            if (!h[4] || (h[1] == 0xa4 && h[4] != 2) ||
                ((h[1] == 0x20 || h[1] == 0xde) && h[4] != 8)) {
                return status(reply, 0x6700);
            }
            if (h[1] == 0x20 && (h[2] || h[3] != 1)) {
                return status(reply, 0x6b00);
            }
            card->received = 5;
            reply[0] = h[1]; /* T=0 ACK requests all Lc data bytes. */
            return 1;
        default:
            return status(reply, 0x6d00);
        }
    }
    card->data[card->received++ - 5] = byte;
    if (card->received < 5u + h[4]) {
        return 0;
    }
    card->received = 0;
    return command(card, reply);
}

void msm5xxx_uim_lines(MSM5xxxUIMSlot *slot, MSM5xxxUART *uart, bool active)
{
    if (active == slot->active) {
        return;
    }
    slot->active = active;
    slot->next = slot->length = 0;
    slot->receive_ns = slot->stale_ns = 0;
    if (active) {
        slot->length = msm5xxx_uim_reset(&slot->card, slot->reply);
        slot->receive_ns = msm5xxx_uart_character_ns(uart);
    }
}

static void receive(MSM5xxxUIMSlot *slot, MSM5xxxUART *uart, uint8_t byte)
{
    msm5xxx_uart_receive(uart, byte);
    if (uart->rx_count) {
        slot->stale_ns = (uart->ipr & 31) * msm5xxx_uart_character_ns(uart);
    }
}

/* Drive the single wire at character boundaries. An echo belongs to the
 * transmitter. The first procedure byte follows the last echo by one frame. */
uint64_t msm5xxx_uim_advance(MSM5xxxUIMSlot *slot, MSM5xxxUART *uart,
                             uint64_t elapsed_ns)
{
    msm5xxx_uart_advance(uart, 0);
    for (;;) {
        uint64_t tx = uart->tx_busy && uart->tx_enabled && !(uart->mr1 & 0x40)
                      ? uart->remaining_ns : 0;
        uint64_t step = tx;
        if (!uart->rx_count) {
            slot->stale_ns = 0;
        }
        if (slot->receive_ns && (!step || slot->receive_ns < step)) {
            step = slot->receive_ns;
        }
        if (slot->stale_ns && (!step || slot->stale_ns < step)) {
            step = slot->stale_ns;
        }
        if (!step || !elapsed_ns) {
            return step;
        }
        if (step > elapsed_ns) {
            step = elapsed_ns;
        }
        uint8_t byte = uart->tx_shift;
        msm5xxx_uart_advance(uart, step);
        elapsed_ns -= step;
        if (slot->stale_ns && !(slot->stale_ns -= step)) {
            uart->rx_stale = true;
        }
        if (slot->receive_ns && !(slot->receive_ns -= step)) {
            receive(slot, uart, slot->reply[slot->next++]);
            if (slot->next < slot->length) {
                slot->receive_ns = msm5xxx_uart_character_ns(uart);
            }
        }
        if (tx == step && slot->active) {
            receive(slot, uart, byte);
            if (!slot->receive_ns) {
                slot->length = msm5xxx_uim_tx(&slot->card, byte, slot->reply);
                slot->next = 0;
                if (slot->length) {
                    slot->receive_ns = msm5xxx_uart_character_ns(uart);
                }
            }
        }
    }
}
