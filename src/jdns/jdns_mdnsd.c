/*
 * Copyright (C) 2005       Jeremie Miller
 * Copyright (C) 2005,2006  Justin Karneges
 *
 * Permission is hereby granted, free of charge, to any person obtaining a
 * copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 *
 * The above copyright notice and this permission notice shall be included
 * in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
 * OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
 * IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
 * CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
 * TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
 * SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 */

#include "jdns_mdnsd.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define QTYPE_A     JDNS_RTYPE_A
#define QTYPE_AAAA  JDNS_RTYPE_AAAA
#define QTYPE_MX    JDNS_RTYPE_MX
#define QTYPE_SRV   JDNS_RTYPE_SRV
#define QTYPE_CNAME JDNS_RTYPE_CNAME
#define QTYPE_PTR   JDNS_RTYPE_PTR
#define QTYPE_TXT   JDNS_RTYPE_TXT
#define QTYPE_HINFO JDNS_RTYPE_HINFO
#define QTYPE_NS    JDNS_RTYPE_NS
#define QTYPE_ANY   JDNS_RTYPE_ANY

// size of query/publish hashes
#define SPRIME 108
// size of cache hash
#define LPRIME 1009
// Do not let an idle session sleep through a wrap of the application's clock.
#define MAX_SLEEP_MS 86400000
#define MAX_RETRY_MS 3600000

// maximum number of items to cache.  if an attacker on the LAN advertises
//   a million services, we don't want to crash our program trying to collect
//   them all.  any dns records received beyond this max are ignored.  this
//   means the attacker would succeed in DoS'ing the multicast dns network,
//   but he wouldn't succeed in running our program out of memory.
#define MAX_CACHE 16384

struct query
{
    char *name;
    int type;
    uint64_t nexttry;  // exponential discovery, separate from cache maintenance
    uint64_t deadline; // earliest discovery/refresh, or zero if invalidated
    uint64_t not_before;
    unsigned int retry_ms;
    int sending;
    int (*answer)(mdnsda, void *);
    void *arg;
    struct query *next, *list;
};

// Limit queued unicast datagrams if the transport is temporarily blocked.
#define MAX_UNICAST 64

struct unicast
{
    int id;
    jdns_address_t *to;
    unsigned short int port;
    jdns_list_t *questions; // legacy replies only
    mdnsdr *records;
    size_t count;
    struct unicast *next;
};

struct cached
{
    struct mdnsda_struct rr;
    uint64_t received, expires, refresh;
    unsigned int stage;
    int unique, retiring;
    struct cached *next, *known_next;
};

struct mdnsdr_struct
{
    struct mdnsda_struct rr;
    uint64_t multicast_ms;
    // Per-datagram scratch space, separate from the publication queues.
    struct mdnsdr_struct *matched;
    int reply;
    char unique; // # of checks performed to ensure
    int tries;
    void (*pubresult)(int, char *, int, void *);
    void *arg;
    struct mdnsdr_struct *next, *list;
};

struct mdnsd_struct
{
    char shutdown;
    uint64_t next_expiry;
    struct cached *known; // pending Known-Answer list, borrowed from cache
    struct mytimeval now, sleep, pause, probe, publish;
    int class, frame;
    struct cached *cache[LPRIME];
    int cache_count;
    struct mdnsdr_struct *published[SPRIME], *probing, *a_now, *a_pause, *a_publish;
    struct unicast *uanswers;
    int unicast_count;
    struct query *queries[SPRIME], *qlist;
    uint64_t (*cb_time_now)(struct mdnsd_struct *dp, void *arg);
    int (*cb_rand_int)(struct mdnsd_struct *dp, void *arg);
    void *cb_arg;
    int port;
};

static uint64_t _tv_ms(struct mytimeval tv)
{
    // Addition to tv_usec in the responder can carry into the next second.
    return tv.tv_sec * 1000 + tv.tv_usec / 1000;
}

static void mygettimeofday(mdnsd d, struct mytimeval *tv)
{
    uint64_t msec = d->cb_time_now(d, d->cb_arg);
    tv->tv_sec = msec / 1000;
    tv->tv_usec = (msec % 1000) * 1000;
}

static uint64_t earlier(uint64_t a, uint64_t b)
{
    return a < b ? a : b;
}

void query_free(struct query *q)
{
    jdns_free(q->name);
    jdns_free(q);
}

void mdnsda_content_free(struct mdnsda_struct *rr)
{
    if(rr->name)
        jdns_free(rr->name);
    if(rr->rdata)
        jdns_free(rr->rdata);
    if(rr->rdname)
        jdns_free(rr->rdname);
}

static int _namehash_nocase(const char *s)
{
    const unsigned char *name = (const unsigned char *)s;
    unsigned long h = 0;

    while (*name)
    {
        unsigned long g;
        h = (h << 4) + (unsigned long)jdns_ascii_lower(*name++);
        if ((g = (h & 0xF0000000UL))!=0)
            h ^= (g >> 24);
        h &= ~g;
    }

    return (int)h;
}

// basic linked list and hash primitives
struct query *_q_next(mdnsd d, struct query *q, char *host, int type)
{
    if(q == 0) q = d->queries[_namehash_nocase(host) % SPRIME];
    else q = q->next;
    for(;q != 0; q = q->next)
        if(q->type == type && jdns_domain_cmp((unsigned char *)q->name, (unsigned char *)host))
            return q;
    return 0;
}
struct cached *_c_next(mdnsd d, struct cached *c, char *host, int type)
{
    if(c == 0) c = d->cache[_namehash_nocase(host) % LPRIME];
    else c = c->next;
    for(;c != 0; c = c->next)
        if((type == c->rr.type || type == QTYPE_ANY) && jdns_domain_cmp(c->rr.name, (unsigned char *)host))
            return c;
    return 0;
}
mdnsdr _r_next(mdnsd d, mdnsdr r, char *host, int type)
{
    if(r == 0) r = d->published[_namehash_nocase(host) % SPRIME];
    else r = r->next;
    for(;r != 0; r = r->next)
        if((type == QTYPE_ANY || type == r->rr.type) && jdns_domain_cmp(r->rr.name, (unsigned char *)host))
            return r;
    return 0;
}

/*
int _rr_len(mdnsda rr)
{
    int len = 12; // name is always compressed (dup of earlier), plus normal stuff
    if(rr->rdata) len += rr->rdlen;
    if(rr->rdname) len += strlen((char *)rr->rdname); // worst case
    if(rr->ip) len += 4;
    if(rr->type == QTYPE_PTR) len += 6; // srv record stuff
    return len;
}
*/

/*
int _a_match(struct resource *r, mdnsda a)
{ // compares new rdata with known a, painfully
    if(strcmp((char *)r->name,(char *)a->name) || r->type != a->type) return 0;
    if(r->type == QTYPE_SRV && !strcmp((char *)r->known.srv.name,(char *)a->rdname) && a->srv.port == r->known.srv.port && a->srv.weight == r->known.srv.weight && a->srv.priority == r->known.srv.priority) return 1;
    if((r->type == QTYPE_PTR || r->type == QTYPE_NS || r->type == QTYPE_CNAME) && !strcmp((char *)a->rdname,(char *)r->known.ns.name)) return 1;
    if(r->rdlength == a->rdlen && !memcmp(r->rdata,a->rdata,r->rdlength)) return 1;
    return 0;
}
*/

int _a_match(const jdns_rr_t *r, mdnsda a)
{
    if(r->type != a->type || !jdns_domain_cmp(r->owner, a->name))
        return 0;
    if(a->rdname && (r->type == QTYPE_SRV || r->type == QTYPE_MX))
        return jdns_domain_cmp(r->data.server->name, a->rdname)
            && r->data.server->priority == a->srv.priority
            && (r->type == QTYPE_MX || (r->data.server->port == a->srv.port
                                       && r->data.server->weight == a->srv.weight));
    if(a->rdname && (r->type == QTYPE_PTR || r->type == QTYPE_NS || r->type == QTYPE_CNAME))
        return jdns_domain_cmp(r->data.name, a->rdname);
    return r->rdlength == a->rdlen
        && (!r->rdlength || (a->rdata && !memcmp(r->rdata, a->rdata, r->rdlength)));
}

// The responder only needs the sign. Avoid unsigned subtraction and narrowing
// a long delay to an int number of microseconds.
static int _tvdiff(struct mytimeval old, struct mytimeval new)
{
    uint64_t a = _tv_ms(old), b = _tv_ms(new);
    return (b > a) - (b < a);
}

// make sure not already on the list, then insert
void _r_push(mdnsdr *list, mdnsdr r)
{
    mdnsdr cur;
    for(cur = *list; cur != 0; cur = cur->list)
        if(cur == r) return;
    r->list = *list;
    *list = r;
}

// set this r to probing, set next probe time
void _r_probe(mdnsd d, mdnsdr r)
{
    (void)d;
    (void)r;
}

// force any r out right away, if valid
static void _r_unlink(mdnsdr *list, mdnsdr r)
{
    while(*list && *list != r)
        list = &(*list)->list;
    if(*list)
        *list = r->list;
}

static void _r_unschedule(mdnsd d, mdnsdr r)
{
    // A publication has one intrusive list link. Remove it from its old
    // queue before moving it, including when it is not the queue head.
    _r_unlink(&d->probing, r);
    _r_unlink(&d->a_now, r);
    _r_unlink(&d->a_pause, r);
    _r_unlink(&d->a_publish, r);
    r->list = 0;
}

void _r_publish(mdnsd d, mdnsdr r)
{
    if(r->unique && r->unique < 5) return; // probing already
    _r_unschedule(d, r);
    r->tries = 0;
    d->publish.tv_sec = d->now.tv_sec; d->publish.tv_usec = d->now.tv_usec;
    _r_push(&d->a_publish,r);
}

// send r out asap
void _r_send(mdnsd d, mdnsdr r)
{
    // removing record
    if(r->rr.ttl == 0)
    {
        _r_unschedule(d, r);
        _r_push(&d->a_now, r);
        return;
    }

    if(r->tries < 4)
    { // being published, make sure that happens soon
        d->publish.tv_sec = d->now.tv_sec; d->publish.tv_usec = d->now.tv_usec;
        return;
    }
    if(r->unique)
    { // known unique ones can be sent asap
        _r_unschedule(d, r);
        _r_push(&d->a_now,r);
        return;
    }
    // Keep the original 20-120 ms deadline when aggregating more answers.
    if(!d->a_pause)
    {
        d->pause = d->now;
        d->pause.tv_usec += (((unsigned)d->cb_rand_int(d, d->cb_arg) % 101) + 20) * 1000;
    }
    _r_unschedule(d, r);
    _r_push(&d->a_pause,r);
}

static void _u_pop(mdnsd d)
{
    struct unicast *u = d->uanswers;
    d->uanswers = u->next;
    --d->unicast_count;
    jdns_list_delete(u->questions);
    jdns_address_delete(u->to);
    jdns_free(u->records);
    jdns_free(u);
}

static void _q_done(mdnsd d, struct query *q)
{
    struct query *cur;
    int i = _namehash_nocase(q->name) % SPRIME;
    d->known = 0;
    if(d->qlist == q) d->qlist = q->list;
    else {
        for(cur=d->qlist;cur->list != q;cur = cur->list);
        cur->list = q->list;
    }
    if(d->queries[i] == q) d->queries[i] = q->next;
    else {
        for(cur=d->queries[i];cur->next != q;cur = cur->next);
        cur->next = q->next;
    }
    query_free(q);
}

void _r_done(mdnsd d, mdnsdr r)
{ // buh-bye, remove from hash and free
    mdnsdr cur = 0;
    struct unicast *u;
    int i = _namehash_nocase((char *)r->rr.name) % SPRIME;
    _r_unschedule(d, r);
    for(u = d->uanswers; u; u = u->next)
    {
        size_t n;
        for(n = 0; n < u->count; ++n)
            if(u->records[n] == r)
                u->records[n] = NULL;
    }
    if(d->published[i] == r) d->published[i] = r->next;
    else {
        for(cur=d->published[i];cur && cur->next != r;cur = cur->next);
        if(cur) cur->next = r->next;
    }
    mdnsda_content_free(&r->rr);
    jdns_free(r);
}

// Exact and ANY subscriptions may coexist. Never keep a subscriber pointer
// in the cache: cancelling either query must not detach the other.
static void _q_changed(mdnsd d, struct cached *c, int notify)
{
    struct query *q = d->queries[_namehash_nocase((char *)c->rr.name) % SPRIME];
    while(q)
    {
        struct query *next = q->next;
        if((q->type == c->rr.type || q->type == QTYPE_ANY)
           && jdns_domain_cmp((unsigned char *)q->name, c->rr.name))
        {
            q->deadline = 0;
            if(notify && q->answer(&c->rr, q->arg) == -1)
                _q_done(d, q);
        }
        q = next;
    }
}

void _conflict(mdnsd d, mdnsdr r)
{
    r->pubresult(0, (char *)r->rr.name,r->rr.type,r->arg);
    mdnsd_done(d,r);
}

void _published(mdnsd d, mdnsdr r)
{
    (void)d;
    r->pubresult(1, (char *)r->rr.name,r->rr.type,r->arg);
}

// At most one full sweep when an actual expiry deadline is reached. A
// positive refresh may leave an earlier wake-up, never a late expiry.
void mdnsd_expire(mdnsd d)
{
    int i;
    uint64_t now;
    mygettimeofday(d, &d->now);
    now = _tv_ms(d->now);
    if(now < d->next_expiry || d->shutdown)
        return;

    d->next_expiry = UINT64_MAX;
    for(i = 0; i < LPRIME; ++i)
    {
        struct cached **link = &d->cache[i];
        while(*link)
        {
            struct cached *c = *link;
            if(c->expires <= now)
            {
                *link = c->next;
                --d->cache_count;
                d->known = 0;
                c->rr.ttl = c->rr.real_ttl = 0;
                _q_changed(d, c, 1);
                mdnsda_content_free(&c->rr);
                jdns_free(c);
            }
            else
            {
                d->next_expiry = earlier(d->next_expiry, c->expires);
                link = &c->next;
            }
        }
    }
}

// RFC 6762 section 5.2. Use the original receipt time for every retry so
// scheduler delays do not shift expiry. A stage represents 80/85/90/95%.
static void _c_schedule(mdnsd d, struct cached *c)
{
    if(c->stage < 4)
    {
        unsigned int jitter = (unsigned int)d->cb_rand_int(d, d->cb_arg) % 21;
        c->refresh = c->received + (uint64_t)c->rr.ttl * (800 + 50 * c->stage + jitter);
    }
    else
        c->refresh = UINT64_MAX;
}

// RFC 6762 sections 10.1 and 10.2. Neither repeated withdrawals nor a
// cache-flush burst should extend an already shorter lifetime.
static void _c_retire(mdnsd d, struct cached *c)
{
    c->expires = earlier(c->expires, _tv_ms(d->now) + 1000);
    c->retiring = 1;
    c->refresh = UINT64_MAX;
    d->next_expiry = earlier(d->next_expiry, c->expires);
    _q_changed(d, c, 0);
}

static void _c_refresh(mdnsd d, struct cached *c, const jdns_rr_t *r, int notify)
{
    c->rr.ttl = c->rr.real_ttl = r->ttl;
    c->received = _tv_ms(d->now);
    c->expires = c->received + (uint64_t)r->ttl * 1000;
    c->unique = (r->qclass & 0x8000) != 0;
    c->retiring = 0;
    c->stage = 0;
    _c_schedule(d, c);
    d->next_expiry = earlier(d->next_expiry, c->expires);
    _q_changed(d, c, notify);
}

static void _cache(mdnsd d, const jdns_rr_t *r)
{
    struct cached *c = 0, *same = 0;
    int i = _namehash_nocase((char *)r->owner) % LPRIME;
    uint64_t now = _tv_ms(d->now);

    while((c = _c_next(d, c, (char *)r->owner, r->type)))
    {
        if(_a_match(r, &c->rr))
            same = c;
        else if(r->ttl > 0 && (r->qclass & 0x8000) && c->received + 1000 < now)
            _c_retire(d, c);
    }

    if(r->ttl <= 0)
    {
        if(same)
            _c_retire(d, same);
        return;
    }

    if(same)
    {
        _c_refresh(d, same, r, 0);
        return;
    }

    if(d->cache_count >= MAX_CACHE)
        return;

    c = (struct cached *)jdns_alloc(sizeof(struct cached));
    memset(c, 0, sizeof(struct cached));
    c->rr.name = (unsigned char *)jdns_strdup((char *)r->owner);
    c->rr.type = r->type;
    c->rr.rdlen = r->rdlength;
    c->rr.rdata = jdns_copy_array(r->rdata, r->rdlength);
    switch(r->type)
    {
    case QTYPE_A:
        c->rr.ip = r->data.address->addr.v4;
        break;
    case QTYPE_NS:
    case QTYPE_CNAME:
    case QTYPE_PTR:
        c->rr.rdname = (unsigned char *)jdns_strdup((const char *)r->data.name);
        break;
    case QTYPE_MX:
    case QTYPE_SRV:
        c->rr.rdname = (unsigned char *)jdns_strdup((const char *)r->data.server->name);
        c->rr.srv.port = r->data.server->port;
        c->rr.srv.weight = r->data.server->weight;
        c->rr.srv.priority = r->data.server->priority;
        break;
    }
    c->next = d->cache[i];
    d->cache[i] = c;
    ++d->cache_count;
    _c_refresh(d, c, r, 1);
}

/*
void _a_copy(struct message *m, mdnsda a)
{ // copy the data bits only
    if(a->rdata) { message_rdata_raw(m, a->rdata, a->rdlen); return; }
    if(a->ip) message_rdata_long(m, a->ip);
    if(a->type == QTYPE_SRV) message_rdata_srv(m, a->srv.priority, a->srv.weight, a->srv.port, a->rdname);
    else if(a->rdname) message_rdata_name(m, a->rdname);
}
*/

void _a_copyq(jdns_list_t *dest, unsigned char *name, unsigned short type, unsigned short class)
{
    jdns_packet_question_t *q = jdns_packet_question_new();
    q->qname = jdns_string_new();
    jdns_string_set_cstr(q->qname, (char *)name);
    q->qtype = type;
    q->qclass = class;
    jdns_list_insert(dest, q, -1);
    jdns_packet_question_delete(q);
}

void _a_copy(jdns_list_t *dest, unsigned char *name, unsigned short type, unsigned short class, unsigned long int ttl, mdnsda a)
{
    jdns_packet_resource_t *r = jdns_packet_resource_new();
    r->qname = jdns_string_new();
    jdns_string_set_cstr(r->qname, (char *)name);
    r->qtype = type;
    r->qclass = class;
    r->ttl = ttl;
    if(a->rdata)
        jdns_packet_resource_add_bytes(r, a->rdata, a->rdlen);
    else if(a->ip)
    {
        unsigned long int ip;
        ip = htonl(a->ip);
        jdns_packet_resource_add_bytes(r, (unsigned char *)&ip, 4);
    }
    else if(a->type == QTYPE_SRV || a->type == QTYPE_MX)
    {
        unsigned short priority, weight, port;
        jdns_string_t *name;
        priority = htons(a->srv.priority);
        weight = htons(a->srv.weight);
        port = htons(a->srv.port);
        name = jdns_string_new();
        jdns_string_set_cstr(name, (const char *)a->rdname);
        jdns_packet_resource_add_bytes(r, (unsigned char *)&priority, 2);
        if(a->type == QTYPE_SRV)
        {
            jdns_packet_resource_add_bytes(r, (unsigned char *)&weight, 2);
            jdns_packet_resource_add_bytes(r, (unsigned char *)&port, 2);
        }
        jdns_packet_resource_add_name(r, name);
        jdns_string_delete(name);
    }
    else if(a->rdname)
    {
        jdns_string_t *name;
        name = jdns_string_new();
        jdns_string_set_cstr(name, (const char *)a->rdname);
        jdns_packet_resource_add_name(r, name);
        jdns_string_delete(name);
    }
    jdns_list_insert(dest, r, -1);
    jdns_packet_resource_delete(r);
}

/*
int _r_out(mdnsd d, struct message *m, mdnsdr *list)
{ // copy a published record into an outgoing message
    mdnsdr r; //, next;
    int ret = 0;
    while((r = *list) != 0 && message_packet_len(m) + _rr_len(&r->rr) < d->frame)
    {
        *list = r->list;
        ret++;
        if(r->unique)
            message_an(m, r->rr.name, r->rr.type, (unsigned short)(d->class + 32768), r->rr.ttl);
        else
            message_an(m, r->rr.name, r->rr.type, (unsigned short)d->class, r->rr.ttl);
        _a_copy(m, &r->rr);
        if(r->rr.ttl == 0) _r_done(d,r);
    }
    return ret;
}
*/

static void _multicast_answer(mdnsd d, jdns_packet_t *m, mdnsdr r)
{
    unsigned short class = r->unique ? d->class | 0x8000 : d->class;
    _a_copy(m->answerRecords, r->rr.name, r->rr.type, class, r->rr.ttl, &r->rr);
    r->multicast_ms = _tv_ms(d->now);
}

int _r_out(mdnsd d, jdns_packet_t *m, mdnsdr *list)
{ // copy a published record into an outgoing message
    mdnsdr r; //, next;
    int ret = 0;
    while((r = *list) != 0)
    {
        *list = r->list;
        ret++;
        _multicast_answer(d, m, r);
        if(r->rr.ttl == 0) _r_done(d,r);
    }
    return ret;
}


mdnsd mdnsd_new(int qclass, int frame, int port, uint64_t (*time_now)(mdnsd d, void *arg), int (*rand_int)(mdnsd d, void *arg), void *arg)
{
    //int i;
    mdnsd d;
    d = (mdnsd)jdns_alloc(sizeof(struct mdnsd_struct));
    memset(d, 0, sizeof(struct mdnsd_struct));
    d->cb_time_now = time_now;
    d->cb_rand_int = rand_int;
    d->cb_arg = arg;
    mygettimeofday(d, &d->now);
    d->next_expiry = UINT64_MAX;
    d->class = qclass;
    d->frame = frame;
    d->cache_count = 0;
    d->port = port;
    return d;
}

void mdnsd_shutdown(mdnsd d)
{ // shutting down, zero out ttl and push out all records
    int i;
    mdnsdr cur,next;
    d->a_now = d->a_pause = d->a_publish = d->probing = 0;
    for(i=0;i<SPRIME;i++)
        for(cur = d->published[i]; cur != 0;)
        {
            next = cur->next;
            cur->rr.ttl = 0;
            cur->list = d->a_now;
            d->a_now = cur;
            cur = next;
        }
    d->shutdown = 1;
}

void mdnsd_flush(mdnsd d)
{
    // set all querys to 0 tries
    // free whole cache
    // set all mdnsdr to probing
    // reset all answer lists

    (void)d;
}

void mdnsd_free(mdnsd d)
{
    int i;

    // loop through all hashes, free everything
    // free answers if any

    for(i = 0; i < LPRIME; ++i)
    {
        while(d->cache[i])
        {
            struct cached *cur = d->cache[i];
            d->cache[i] = cur->next;
            mdnsda_content_free(&cur->rr);
            jdns_free(cur);
        }
    }

    for(i = 0; i < SPRIME; ++i)
    {
        while(d->published[i])
        {
            struct mdnsdr_struct *cur = d->published[i];
            d->published[i] = cur->next;
            mdnsda_content_free(&cur->rr);
            jdns_free(cur);
        }
    }

    while(d->uanswers)
        _u_pop(d);

    for(i = 0; i < SPRIME; ++i)
    {
        while(d->queries[i])
        {
            struct query *cur = d->queries[i];
            d->queries[i] = cur->next;
            query_free(cur);
        }
    }

    jdns_free(d);
}

enum { REPLY_QM = 1, REPLY_QU = 2, REPLY_PROBE = 4 };

static int _known_answer(const jdns_response_t *resp, mdnsdr r)
{
    int i;
    // Round up for odd lifetimes (RFC 6762 section 7.1).
    unsigned long half = r->rr.ttl / 2 + r->rr.ttl % 2;
    for(i = 0; i < resp->answerCount; ++i)
    {
        const jdns_rr_t *an = resp->answerRecords[i];
        if(an->ttl > 0 && (unsigned long)an->ttl >= half && _a_match(an, &r->rr))
            return 1;
    }
    return 0;
}

static void _answer_questions(mdnsd d, const jdns_packet_t *m, const jdns_response_t *resp,
                              const jdns_address_t *addr, unsigned short port)
{
    mdnsdr matched = NULL;
    size_t count = 0;
    struct unicast *u = NULL;
    int i, legacy = port != d->port;

    // A name can occur more than once (including overlapping ANY and typed
    // questions). Decide once per record, after considering the whole packet.
    for(i = 0; i < m->questions->count; ++i)
    {
        const jdns_packet_question_t *q = (jdns_packet_question_t *)m->questions->item[i];
        int class = q->qclass & 0x7fff;
        char *name = (char *)q->qname->data;
        mdnsdr r, next;
        if(class != d->class && class != 255)
            continue;

        for(r = _r_next(d, NULL, name, q->qtype); r; r = next)
        {
            int j, probe = 0, conflict = 0;
            next = _r_next(d, r, name, q->qtype);
            if(!r->rr.ttl)
                continue;
            if(!legacy)
            {
                for(j = 0; j < resp->authorityCount; ++j)
                {
                    const jdns_rr_t *ns = resp->authorityRecords[j];
                    if(ns->type != r->rr.type || !jdns_domain_cmp(ns->owner, r->rr.name))
                        continue;
                    probe = 1;
                    if(!_a_match(ns, &r->rr))
                        conflict = 1;
                }
            }
            if(r->unique && r->unique < 5)
            {
                if(conflict)
                    _conflict(d, r);
                continue; // tentative data must never be returned, even to legacy clients
            }
            if(!r->reply)
            {
                if(!legacy && _known_answer(resp, r))
                    continue;
                r->matched = matched;
                matched = r;
                ++count;
            }
            r->reply |= (legacy || (q->qclass & 0x8000)) ? REPLY_QU : REPLY_QM;
            if(probe)
                r->reply |= REPLY_PROBE;
        }
    }

    while(matched)
    {
        mdnsdr r = matched;
        int reply = r->reply;
        uint64_t elapsed = _tv_ms(d->now) - r->multicast_ms;
        int multicast = reply & REPLY_QM;
        int unicast = reply & REPLY_QU;
        matched = r->matched;
        r->matched = NULL;
        r->reply = 0;

        // A normal QU can refresh all peers when the last multicast was
        // at least a quarter TTL ago. A QU probe always needs a direct reply.
        if(!legacy && !(reply & REPLY_PROBE) &&
           (!r->tries || elapsed >= (uint64_t)r->rr.ttl * 250))
            multicast = 1;
        if(multicast && (!r->tries || elapsed >= ((reply & REPLY_PROBE) ? 250u : 1000u)))
        {
            _r_send(d, r);
            if(!(reply & REPLY_PROBE))
                unicast = 0;
        }
        if(!unicast || (!u && d->unicast_count >= MAX_UNICAST))
            continue;
        if(!u)
        {
            u = alloc_type(struct unicast);
            u->id = m->id;
            u->to = jdns_address_copy(addr);
            u->port = port;
            u->questions = legacy ? jdns_list_copy(m->questions) : NULL;
            u->records = (mdnsdr *)jdns_alloc(count * sizeof(mdnsdr));
            u->count = 0;
            u->next = d->uanswers;
            d->uanswers = u;
            ++d->unicast_count;
        }
        u->records[u->count++] = r;
    }
}

void mdnsd_in(mdnsd d, const jdns_packet_t *m, const jdns_response_t *resp, const jdns_address_t *addr, unsigned short int port)
{
    int i;
    mdnsdr r = 0;

    if(d->shutdown) return;

    mdnsd_expire(d);

    if(m->opts.qr == 0)
    {
        _answer_questions(d, m, resp, addr, port);
        return;
    }

    for(i=0;i<resp->answerCount;i++)
    { // process each answer, check for a conflict, and cache
        jdns_rr_t *an = resp->answerRecords[i];
        // A goodbye withdraws data; it does not assert competing ownership.
        if(an->ttl && (r = _r_next(d,0,(char *)an->owner,an->type)) != 0 && r->unique && r->rr.ttl && !_a_match(an,&r->rr)) _conflict(d,r);
        _cache(d,an);
    }

    // cache additional records
    for(i=0;i<resp->additionalCount;i++)
    {
        jdns_rr_t *an = resp->additionalRecords[i];
        _cache(d,an);
    }
}

// Discovery and cache refresh have independent schedules. Only rescan
// records when a matching answer changed or we actually asked the question.
static uint64_t _q_deadline(mdnsd d, struct query *q)
{
    struct cached *c = 0;
    uint64_t refresh = UINT64_MAX;
    int unique = 0;

    if(q->deadline)
        return q->deadline;

    while((c = _c_next(d, c, q->name, q->type)))
    {
        if(c->unique && q->type != QTYPE_ANY)
            unique = 1;
        refresh = earlier(refresh, c->refresh);
    }

    if(unique)
        q->nexttry = UINT64_MAX;
    else if(q->nexttry == UINT64_MAX)
    {
        unsigned int delay = 20 + (unsigned int)d->cb_rand_int(d, d->cb_arg) % 101;
        q->nexttry = _tv_ms(d->now) + delay;
        q->retry_ms = 1000;
    }

    q->deadline = earlier(q->nexttry, refresh);
    if(q->deadline < q->not_before)
        q->deadline = q->not_before;
    return q->deadline;
}

// The Known-Answer TTL is the remaining lifetime, rounded down. Exclude
// answers with less than half their original TTL (RFC 6762 section 7.1).
static unsigned long _c_known_ttl(struct cached *c, uint64_t now)
{
    unsigned long ttl;
    if(c->retiring || c->expires <= now)
        return 0;
    ttl = (unsigned long)((c->expires - now) / 1000);
    return ttl >= (c->rr.ttl + 1) / 2 ? ttl : 0;
}

static void _q_known(mdnsd d, jdns_packet_t *m, int budget)
{
    while(d->known)
    {
        struct cached *c = d->known;
        struct mdnsda_struct rr = c->rr;
        unsigned long ttl = _c_known_ttl(c, _tv_ms(d->now));
        int size = (int)strlen((char *)rr.name) + 1 + 10;
        if(rr.rdname)
        {
            // Compression offsets in the received RDATA belong to a different
            // packet. Re-encode embedded names using the outgoing dictionary.
            rr.rdata = 0;
            size += (int)strlen((char *)rr.rdname) + 1;
            if(rr.type == QTYPE_SRV) size += 6;
            if(rr.type == QTYPE_MX) size += 2;
        }
        else
            size += rr.rdlen;

        if(ttl && size <= d->frame - 12)
        {
            if(size > budget)
            {
                // Section 7.2: continue the list in a questionless query.
                m->opts.tc = 1;
                return;
            }
            _a_copy(m->answerRecords, rr.name, rr.type, (unsigned short)d->class, ttl, &rr);
            budget -= size;
        }
        d->known = c->known_next;
    }
}

static int _q_out(mdnsd d, jdns_packet_t *m)
{
    struct query *q;
    uint64_t now = _tv_ms(d->now);
    int budget = d->frame - 12;
    if(d->known)
    {
        _q_known(d, m, budget);
        return m->answerRecords->count;
    }

    // Budget uncompressed wire lengths. Questions that did not fit are
    // still due on the next call and do not advance their retry timers.
    for(q = d->qlist; q; q = q->list)
    {
        q->sending = 0;
        if(_q_deadline(d, q) <= now)
        {
            // Escaped presentation names can be longer than the 255-byte
            // wire maximum. Never defer such a name forever on an empty frame.
            size_t length = strlen(q->name);
            int size = (length < 255 ? (int)length + 1 : 255) + 4;
            if(size <= budget)
            {
                q->sending = 1;
                budget -= size;
            }
        }
    }

    for(q = d->qlist; q; q = q->list)
    {
        struct cached *c = 0;
        struct query *any;
        if(!q->sending)
            continue;
        if(q->nexttry <= now)
        {
            q->nexttry = now + q->retry_ms;
            q->retry_ms = q->retry_ms * 2 < MAX_RETRY_MS ? q->retry_ms * 2 : MAX_RETRY_MS;
        }
        q->not_before = now + 1000;
        q->deadline = 0;

        // A single ANY question already covers the matching exact type.
        any = _q_next(d, 0, q->name, QTYPE_ANY);
        if(any && any != q && any->sending)
            continue;

        _a_copyq(m->questions, (unsigned char *)q->name, (unsigned short)q->type, (unsigned short)d->class);
        while((c = _c_next(d, c, q->name, q->type)))
        {
            if(c->refresh <= now)
            {
                // Skip missed refresh windows rather than sending a burst
                // when an application resumes after a long pause.
                do {
                    ++c->stage;
                    _c_schedule(d, c);
                } while(c->refresh <= now);
                _q_changed(d, c, 0);
            }
            if(_c_known_ttl(c, now))
            {
                c->known_next = d->known;
                d->known = c;
            }
        }
    }
    _q_known(d, m, budget);
    return m->questions->count;
}

int mdnsd_out(mdnsd d, jdns_packet_t **_m, jdns_address_t **addr, unsigned short int *port)
{
    mdnsdr r;
    int ret = 0;
    jdns_packet_t *m;

    mdnsd_expire(d);
    //memset(m, 0, sizeof(struct message));
    m = jdns_packet_new();

    // defaults, multicast
    *port = 0; //htons(5353);
    *addr = 0;
    // *ip = 0; //inet_addr("224.0.0.251");
    m->opts.qr = 1;
    m->opts.aa = 1;

    while(d->uanswers)
    {
        struct unicast *u = d->uanswers;
        size_t i;
        for(i = 0; i < u->count; ++i)
        {
            unsigned short class = d->class;
            unsigned long ttl;
            r = u->records[i];
            if(!r || !r->rr.ttl)
                continue; // withdrawn since the request
            ttl = r->rr.ttl;
            if(u->questions)
            {
                if(ttl > 10)
                    ttl = 10;
            }
            else if(r->unique)
                class |= 0x8000;
            _a_copy(m->answerRecords, r->rr.name, r->rr.type, class, ttl, &r->rr);
            ++ret;
        }
        if(ret)
        {
            *port = u->port;
            *addr = u->to;
            u->to = NULL;
            if(u->questions)
            {
                m->id = u->id;
                jdns_list_delete(m->questions);
                m->questions = u->questions;
                u->questions = NULL;
            }
        }
        _u_pop(d);
        if(ret)
            goto end;
    }

//printf("OUT: probing %X now %X pause %X publish %X\n",d->probing,d->a_now,d->a_pause,d->a_publish);

    // accumulate any immediate responses
    if(d->a_now) { ret += _r_out(d, m, &d->a_now); }

    if(d->a_publish && _tvdiff(d->now,d->publish) <= 0)
    { // check to see if it's time to send the publish retries (and unlink if done)
        mdnsdr next, cur = d->a_publish, last = 0;
        while(cur /*&& message_packet_len(m) + _rr_len(&cur->rr) < d->frame*/ )
        {
            next = cur->list;
            ret++; cur->tries++;
            _multicast_answer(d, m, cur);

            if(cur->rr.ttl != 0 && cur->tries < 4)
            {
                last = cur;
                cur = next;
                continue;
            }
            if(d->a_publish == cur) d->a_publish = next;
            if(last) last->list = next;
            if(cur->rr.ttl == 0) _r_done(d,cur);
            cur = next;
        }
        if(d->a_publish)
        {
            d->publish.tv_sec = d->now.tv_sec + 2;
            d->publish.tv_usec = d->now.tv_usec;
        }
    }

    // if we're in shutdown, we're done
    if(d->shutdown)
        goto end;

    // check if a_pause is ready
    if(d->a_pause && _tvdiff(d->now, d->pause) <= 0) ret += _r_out(d, m, &d->a_pause);

    // now process questions
    if(ret)
        goto end;
    m->opts.qr = 0;
    m->opts.aa = 0;

    if(d->probing && _tvdiff(d->now,d->probe) <= 0)
    {
        mdnsdr last = 0;
        for(r = d->probing; r != 0;)
        { // scan probe list to ask questions and process published
            if(r->unique == 4)
            { // done probing, publish
                mdnsdr next = r->list;
                if(d->probing == r)
                    d->probing = r->list;
                else
                    last->list = r->list;
                r->list = 0;
                r->unique = 5;
                _r_publish(d,r);
                _published(d,r);
                r = next;
                continue;
            }
            //message_qd(m, r->rr.name, r->rr.type, (unsigned short)d->class);
            _a_copyq(m->questions, r->rr.name, r->rr.type, (unsigned short)d->class);
            last = r;
            r = r->list;
        }
        for(r = d->probing; r != 0; last = r, r = r->list)
        { // scan probe list again to append our to-be answers
            r->unique++;
            _a_copy(m->authorityRecords, r->rr.name, r->rr.type, (unsigned short)d->class, r->rr.ttl, &r->rr);
            ret++;
        }
        if(ret)
        { // process probes again in the future
            d->probe.tv_sec = d->now.tv_sec;
            d->probe.tv_usec = d->now.tv_usec + 250000;
            goto end;
        }
    }

    ret = _q_out(d, m);

end:
    if(ret)
        *_m = m;
    else
        jdns_packet_delete(m);

    return ret;
}

struct mytimeval *mdnsd_sleep(mdnsd d)
{
    struct query *q;
    uint64_t now, wake, delay;

    // Expiry must proceed even if a blocked writer prevented mdnsd_out().
    mdnsd_expire(d);
    now = _tv_ms(d->now);
    wake = earlier(now + MAX_SLEEP_MS, d->next_expiry);
    if(d->uanswers || d->a_now || d->known) wake = now;
    if(d->a_pause) wake = earlier(wake, _tv_ms(d->pause));
    if(d->probing) wake = earlier(wake, _tv_ms(d->probe));
    if(d->a_publish) wake = earlier(wake, _tv_ms(d->publish));
    for(q = d->qlist; q; q = q->list)
        wake = earlier(wake, _q_deadline(d, q));

    delay = wake > now ? wake - now : 0;
    d->sleep.tv_sec = delay / 1000;
    d->sleep.tv_usec = (delay % 1000) * 1000;
    return &d->sleep;
}

void mdnsd_query(mdnsd d, char *host, int type, int (*answer)(mdnsda a, void *arg), void *arg)
{
    struct query *q;
    int i = _namehash_nocase(host) % SPRIME;
    if(!(q = _q_next(d,0,host,type)))
    {
        mdnsda a = 0;
        if(!answer) return;
        q = (struct query *)jdns_alloc(sizeof(struct query));
        memset(q, 0, sizeof(struct query));
        q->name = jdns_strdup(host);
        q->type = type;
        q->next = d->queries[i];
        q->list = d->qlist;
        d->qlist = d->queries[i] = q;
        q->answer = answer;
        q->arg = arg;
        q->nexttry = UINT64_MAX;
        while((a = mdnsd_list(d, host, type, a)))
        {
            if(answer(a, arg) == -1)
            {
                _q_done(d, q);
                return;
            }
        }
        _q_deadline(d, q);
        return;
    }
    if(!answer)
    { // no answer means we don't care anymore
        _q_done(d,q);
        return;
    }
    q->answer = answer;
    q->arg = arg;
}

mdnsda mdnsd_list(mdnsd d, char *host, int type, mdnsda last)
{
    struct cached *c = (struct cached *)last;
    uint64_t now;
    if(!last)
        mygettimeofday(d, &d->now);
    now = _tv_ms(d->now);
    while((c = _c_next(d, c, host, type)))
    {
        if(c->expires > now)
        {
            // Round up so a live entry never looks like a goodbye.
            c->rr.real_ttl = (unsigned long)((c->expires - now + 999) / 1000);
            return &c->rr;
        }
    }
    return 0;
}

mdnsdr mdnsd_shared(mdnsd d, char *host, int type, long int ttl)
{
    int i = _namehash_nocase(host) % SPRIME;
    mdnsdr r;
    r = (mdnsdr)jdns_alloc(sizeof(struct mdnsdr_struct));
    memset(r, 0, sizeof(struct mdnsdr_struct));
    r->rr.name = (unsigned char *)jdns_strdup(host);
    r->rr.type = type;
    r->rr.ttl = ttl;
    r->next = d->published[i];
    d->published[i] = r;
    return r;
}

mdnsdr mdnsd_unique(mdnsd d, char *host, int type, long int ttl, void (*pubresult)(int result, char *host, int type, void *arg), void *arg)
{
    mdnsdr r;
    r = mdnsd_shared(d,host,type,ttl);
    r->pubresult = pubresult;
    r->arg = arg;
    r->unique = 1;
    _r_push(&d->probing,r);
    d->probe.tv_sec = d->now.tv_sec;
    d->probe.tv_usec = d->now.tv_usec;
    return r;
}

void mdnsd_done(mdnsd d, mdnsdr r)
{
    mdnsdr cur;
    if(r->unique && r->unique < 5)
    { // probing yet, zap from that list first!
        if(d->probing == r) d->probing = r->list;
        else {
            for(cur=d->probing;cur->list != r;cur = cur->list);
            cur->list = r->list;
        }
        _r_done(d,r);
        return;
    }
    r->rr.ttl = 0;
    _r_send(d,r);
}

void mdnsd_set_raw(mdnsd d, mdnsdr r, char *data, int len)
{
    jdns_free(r->rr.rdname);
    r->rr.rdname = NULL;
    jdns_free(r->rr.rdata);
    r->rr.rdata = jdns_copy_array((unsigned char*)data, len);
    r->rr.rdlen = len;
    _r_publish(d,r);
}

void mdnsd_set_ttl(mdnsdr r, unsigned long ttl)
{
    r->rr.ttl = ttl;
}

void mdnsd_set_host(mdnsd d, mdnsdr r, char *name)
{
    jdns_free(r->rr.rdata);
    r->rr.rdata = NULL;
    r->rr.rdlen = 0;
    jdns_free(r->rr.rdname);
    r->rr.rdname = (unsigned char *)jdns_strdup(name);
    _r_publish(d,r);
}

void mdnsd_set_ip(mdnsd d, mdnsdr r, unsigned long int ip)
{
    r->rr.ip = ip;
    _r_publish(d,r);
}

void mdnsd_set_srv(mdnsd d, mdnsdr r, int priority, int weight, int port, char *name)
{
    r->rr.srv.priority = priority;
    r->rr.srv.weight = weight;
    r->rr.srv.port = port;
    mdnsd_set_host(d,r,name);
}
