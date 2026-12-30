/* SPDX-License-Identifier: MIT */
#include "jdns_packet.h"
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <string.h>

static void check_label(unsigned char prefix, int valid)
{
    unsigned char data[] = {
        0, 1, 1, 0, 0, 2, 0, 0, 0, 0, 0, 0,
        3, 'f', 'o', 'o', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1,
        0, 12, 0, 1, 0, 1
    };
    jdns_packet_t *packet = NULL;
    data[25] = prefix;
    assert(jdns_packet_import(&packet, data, sizeof(data)));
    assert(packet->fully_parsed == valid);
    assert(packet->qdcount == 2);
    assert(packet->questions->count == 1 + valid);
    if(valid) {
        const jdns_packet_question_t *q = packet->questions->item[1];
        assert(q->qname->size == 8 && !memcmp(q->qname->data, "foo.com.", 8));
    }
    jdns_packet_delete(packet);

    packet = NULL;
    assert(jdns_packet_import_complete(&packet, data, sizeof(data)) == valid);
    jdns_packet_delete(packet);
}

int main(void)
{
    check_label(0x40, 0);
    check_label(0x80, 0);
    check_label(0xc0, 1);
    return 0;
}
