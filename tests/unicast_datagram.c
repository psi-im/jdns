/* Offline unicast transport contract. SPDX-License-Identifier: MIT */
#include "jdns.h"
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <string.h>

typedef struct {
    int now, serial, blocked, sends;
    int port, length, pending;
    unsigned long source;
    unsigned char reply[1024];
} Network;

static int clock_now(jdns_session_t *s, void *app)
{
    (void)s;
    return ((Network *)app)->now;
}

static int random_number(jdns_session_t *s, void *app)
{
    (void)s;
    return ++((Network *)app)->serial;
}

static void debug_log(jdns_session_t *s, void *app, const char *line)
{
    (void)s; (void)app; (void)line;
}

static int bind_udp(jdns_session_t *s, void *app, const jdns_address_t *addr,
                    int port, const jdns_address_t *group)
{
    (void)s; (void)app; (void)addr;
    assert(!group && !port);
    return 7;
}

static void unbind_udp(jdns_session_t *s, void *app, int handle)
{
    (void)s; (void)app;
    assert(handle == 7);
}

static int receive_udp(jdns_session_t *s, void *app, int handle, jdns_address_t *addr,
                       int *port, unsigned char *buf, int *size)
{
    Network *net = (Network *)app;
    (void)s;
    assert(handle == 7);
    if(!net->pending)
        return 0;
    net->pending = 0;
    assert(*size >= net->length);
    memcpy(buf, net->reply, (size_t)net->length);
    *size = net->length;
    *port = net->port;
    jdns_address_set_ipv4(addr, net->source);
    return 1;
}

static int send_udp(jdns_session_t *s, void *app, int handle, const jdns_address_t *addr,
                    int port, unsigned char *data, int size)
{
    static const unsigned char answer[] = {
        0xc0, 12, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 192, 0, 2, 10
    };
    Network *net = (Network *)app;
    (void)s;
    assert(handle == 7 && addr && !addr->isIpv6);
    assert(size > 16 && size + sizeof(answer) <= sizeof(net->reply));
    net->source = addr->addr.v4;
    net->port = port;
    memcpy(net->reply, data, (size_t)size);
    net->reply[2] = 0x81;
    net->reply[3] = 0x80;
    net->reply[7] = 1;
    memcpy(net->reply + size, answer, sizeof(answer));
    net->length = size + (int)sizeof(answer);
    if(net->blocked)
        return 0;
    ++net->sends;
    return 1;
}

static void configure(jdns_session_t *s, int first, int second)
{
    jdns_nameserverlist_t *list = jdns_nameserverlist_new();
    jdns_address_t *addr = jdns_address_new();
    if(first) {
        jdns_address_set_ipv4(addr, 0xc0000201);
        jdns_nameserverlist_append(list, addr, 53);
    }
    if(second) {
        jdns_address_set_ipv4(addr, 0xc0000202);
        jdns_nameserverlist_append(list, addr, 53);
    }
    if(!first && !second) {
        jdns_address_set_ipv4(addr, 0xe00000fb);
        jdns_nameserverlist_append(list, addr, 5353);
    }
    assert(jdns_set_nameservers(s, list));
    jdns_address_delete(addr);
    jdns_nameserverlist_delete(list);
}

static jdns_session_t *start(Network *net, int legacy, int *id)
{
    jdns_callbacks_t common = {0};
    jdns_datagram_callbacks_t io = {0};
    jdns_session_t *s;
    common.app = net;
    common.time_now = clock_now;
    common.rand_int = random_number;
    common.debug_line = debug_log;
    io.transport_bind = bind_udp;
    io.transport_unbind = unbind_udp;
    io.transport_read = receive_udp;
    io.transport_write = send_udp;
    s = jdns_session_new(&common);
    assert(s && jdns_init_unicast(s, &io, NULL, 0));
    configure(s, !legacy, !legacy);
    *id = jdns_query(s, (const unsigned char *)"test.local.", JDNS_RTYPE_A);
    assert(*id >= 0);
    jdns_step(s);
    assert(net->length > 16);
    return s;
}

static void deliver(jdns_session_t *s, Network *net, int expected_id)
{
    jdns_event_t *event;
    net->pending = 1;
    jdns_set_handle_readable(s, 7);
    jdns_step(s);
    assert(!net->pending);
    event = jdns_next_event(s);
    if(expected_id < 0)
        assert(!event);
    else {
        assert(event && event->id == expected_id && event->status == JDNS_STATUS_SUCCESS);
        assert(event->response && event->response->answerCount == 1);
        jdns_event_delete(event);
        assert(!jdns_next_event(s));
    }
}

static void check_matching(void)
{
    Network net = {0};
    int id, i;
    jdns_session_t *s = start(&net, 0, &id);
    const int offsets[] = {1, 2, 2, 13, net.length - 19, net.length - 17};
    const unsigned char changes[] = {1, 0x80, 8, 1, 2, 2};
    assert(net.sends == 1 && net.source == 0xc0000201);
    net.source = 0xc0000202; /* configured but not contacted */
    deliver(s, &net, -1);
    net.source = 0xc0000203;
    deliver(s, &net, -1);
    net.source = 0xc0000201;
    ++net.port;
    deliver(s, &net, -1);
    --net.port;
    for(i = 0; i < (int)sizeof(changes); ++i) {
        net.reply[offsets[i]] ^= changes[i];
        deliver(s, &net, -1);
        net.reply[offsets[i]] ^= changes[i];
    }
    net.reply[13] = 'T';
    deliver(s, &net, id);
    jdns_session_delete(s);
}

static void check_pending_and_removed(void)
{
    Network net = {0};
    int id;
    jdns_session_t *s;
    net.blocked = 1;
    s = start(&net, 0, &id);
    assert(net.sends == 0);
    deliver(s, &net, -1);
    net.blocked = 0;
    jdns_set_handle_writable(s, 7);
    jdns_step(s);
    assert(net.sends == 1);
    configure(s, 0, 1);
    configure(s, 1, 1); /* reinstating an endpoint cannot reinstate a send */
    deliver(s, &net, -1);
    net.now = 1000;
    jdns_step(s);
    assert(net.sends == 2 && net.source == 0xc0000202);
    deliver(s, &net, id);
    jdns_session_delete(s);
}

static void check_truncation_and_long_idle(void)
{
    Network net = {0};
    int id;
    jdns_session_t *s = start(&net, 0, &id);
    net.reply[2] |= 2; /* TC, even though the declared record fits */
    deliver(s, &net, -1);
    deliver(s, &net, -1); /* a repeated error must not fail another server */
    net.now = (int)3000000000u; /* resume after more than INT32_MAX ms */
    jdns_step(s);
    assert(!jdns_next_event(s));
    assert(net.sends == 2 && net.source == 0xc0000202);
    deliver(s, &net, id);
    jdns_session_delete(s);
}

static void check_rejected_names(void)
{
    Network net = {0};
    int id;
    jdns_session_t *s = start(&net, 0, &id);
    int bad = jdns_query(s, (const unsigned char *)"a..b.", JDNS_RTYPE_A);
    int cancelled = jdns_query(s, (const unsigned char *)"ok.", 65536);
    jdns_event_t *event;
    assert(bad > 0 && cancelled > 0 && bad != cancelled);
    jdns_cancel_query(s, cancelled);
    event = jdns_next_event(s);
    assert(event && event->id == bad && event->status == JDNS_STATUS_ERROR);
    jdns_event_delete(event);
    jdns_step(s);
    assert(net.sends == 1 && !jdns_next_event(s));
    deliver(s, &net, id);
    jdns_session_delete(s);
}

static void check_legacy(void)
{
    Network net = {0};
    int id;
    jdns_session_t *s = start(&net, 1, &id);
    assert(net.port == 5353);
    net.source = 0xc0000204;
    net.port = 53;
    deliver(s, &net, -1);
    net.port = 5353;
    deliver(s, &net, id);
    jdns_session_delete(s);
}

int main(void)
{
    check_matching();
    check_pending_and_removed();
    check_legacy();
    check_truncation_and_long_idle();
    check_rejected_names();
    return 0;
}
