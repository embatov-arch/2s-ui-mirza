//go:build linux && cgo && with_ngtcp2

/* Derived from splify2/steer, src/proto/hysteria2/hy2wire.{c,h},
 * commit 0418206867c5306d9f06cac9c0081d73abc834f2.
 * SPDX-License-Identifier: GPL-3.0-only
 * Original upstream comments retained in the selected sections.
 * Mirza adaptation: only QUIC varints and TCP/UDP wire framing;
 * HTTP/3/QPACK are owned by nghttp3, reassembly by the shared session.
 * See LICENSE.steer. */
/* Провод hysteria2 — см. hy2wire.h. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/random.h>

#include "hy2wire.h"

/* ---- целые QUIC ---------------------------------------------------------------------------- */

size_t hy2_varint_len(uint64_t v) {
    if (v < (1ull << 6)) return 1;
    if (v < (1ull << 14)) return 2;
    if (v < (1ull << 30)) return 4;
    if (v <= HY2_VARINT_MAX) return 8;
    return 0;
}

size_t hy2_varint_put(uint8_t *out, size_t cap, uint64_t v) {
    size_t l = hy2_varint_len(v);
    if (!l || cap < l) return 0;
    switch (l) {
    case 1: out[0] = (uint8_t)v; break;
    case 2: out[0] = (uint8_t)(0x40 | (v >> 8)); out[1] = (uint8_t)v; break;
    case 4:
        out[0] = (uint8_t)(0x80 | (v >> 24)); out[1] = (uint8_t)(v >> 16);
        out[2] = (uint8_t)(v >> 8); out[3] = (uint8_t)v;
        break;
    default:
        out[0] = (uint8_t)(0xc0 | (v >> 56));
        for (int i = 1; i < 8; i++) out[i] = (uint8_t)(v >> (8 * (7 - i)));
    }
    return l;
}

size_t hy2_varint_get(const uint8_t *d, size_t n, uint64_t *v) {
    if (!n) return 0;
    size_t l = (size_t)1 << (d[0] >> 6);
    if (n < l) return 0;
    uint64_t x = d[0] & 0x3f;
    for (size_t i = 1; i < l; i++) x = (x << 8) | d[i];
    *v = x;
    return l;
}

/* Писатель с проверкой предела: первое переполнение помнится, дальше ничего не пишется, и
 * вызывающий проверяет один раз в конце. Иначе каждая строка сборки кадра несла бы свой if. */
struct wr {
    uint8_t *p;
    size_t cap, n;
    int over;
};
static void w_bytes(struct wr *w, const void *d, size_t n) {
    if (w->over || n > w->cap - w->n) { w->over = 1; return; }
    if (n) memcpy(w->p + w->n, d, n);
    w->n += n;
}
static void w_u8(struct wr *w, unsigned v) { uint8_t b = (uint8_t)v; w_bytes(w, &b, 1); }
static void w_vi(struct wr *w, uint64_t v) {
    uint8_t b[8];
    size_t l = hy2_varint_put(b, sizeof b, v);
    if (!l) { w->over = 1; return; }
    w_bytes(w, b, l);
}
static void w_pad(struct wr *w, size_t n) {
    /* Набивка — печатные знаки: сервер её не читает, а в отладочном журнале эталона видно, что это. */
    static const char al[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    if (!n) return;
    if (w->over || n > w->cap - w->n) { w->over = 1; return; }
    uint8_t *r = w->p + w->n;
    if (getrandom(r, n, 0) != (ssize_t)n) memset(r, 0x55, n);
    for (size_t i = 0; i < n; i++) r[i] = (uint8_t)al[r[i] % (sizeof al - 1)];
    w->n += n;
}

/* ---- TCP ------------------------------------------------------------------------------------ */

size_t hy2_tcp_request(uint8_t *out, size_t cap, const char *host, uint16_t port, size_t pad) {
    char addr[300];
    int l = strchr(host, ':') ? snprintf(addr, sizeof addr, "[%s]:%u", host, port)
                              : snprintf(addr, sizeof addr, "%s:%u", host, port);
    if (l <= 0 || (size_t)l >= sizeof addr) return 0;
    struct wr w = { out, cap, 0, 0 };
    w_vi(&w, HY2_TCP_REQ_ID);
    w_vi(&w, (uint64_t)l);
    w_bytes(&w, addr, (size_t)l);
    w_vi(&w, pad);
    w_pad(&w, pad);
    return w.over ? 0 : w.n;
}

int hy2_tcp_response_feed(struct hy2_tcp_response_stream *s,const uint8_t *data,size_t n,
                          size_t *consumed,struct hy2_tcp_resp *response) {
    *consumed=0;
    if(!data&&n) s->result=-1;
    while(*consumed<n&&!s->result) {
        if(s->phase==2||s->phase==4) {
            size_t take=s->remaining<n-*consumed?(size_t)s->remaining:n-*consumed;
            if(s->phase==2) {
                size_t keep=sizeof s->response.msg-1-s->kept;
                if(keep>take) keep=take;
                if(keep) memcpy(s->response.msg+s->kept,data+*consumed,keep);
                s->kept+=keep;s->response.msg[s->kept]=0;
            }
            *consumed+=take;s->remaining-=take;
            if(!s->remaining) { if(s->phase==2) s->phase=3;else s->result=1; }
            continue;
        }
        uint8_t byte=data[(*consumed)++];
        if(!s->phase) { s->response.ok=byte==0;s->phase=1;continue; }
        if(!s->var_have) { s->var_need=1u<<(byte>>6);s->value=byte&63u; }
        else s->value=(s->value<<8)|byte;
        if(++s->var_have<s->var_need) continue;
        s->var_have=0;
        if(s->value>4096) { s->result=-1;break; }
        s->remaining=s->value;
        if(s->phase==1) s->phase=s->remaining?2:3;
        else if(s->remaining) s->phase=4;
        else s->result=1;
    }
    if(s->result==1) *response=s->response;
    return s->result;
}
int hy2_tcp_response(const uint8_t *data,size_t n,struct hy2_tcp_resp *response) {
    struct hy2_tcp_response_stream stream={0};size_t consumed;
    memset(response,0,sizeof *response);
    int result=hy2_tcp_response_feed(&stream,data,n,&consumed,response);
    return result>0?(int)consumed:result;
}

/* ---- UDP ------------------------------------------------------------------------------------ */

size_t hy2_udp_header(uint8_t *out, size_t cap, uint32_t sid, uint16_t pkt, uint8_t frag,
                      uint8_t nfrag, const char *addr) {
    struct wr w = { out, cap, 0, 0 };
    uint8_t h[8] = { (uint8_t)(sid >> 24), (uint8_t)(sid >> 16), (uint8_t)(sid >> 8), (uint8_t)sid,
                     (uint8_t)(pkt >> 8), (uint8_t)pkt, frag, nfrag };
    w_bytes(&w, h, sizeof h);
    size_t al = strlen(addr);
    w_vi(&w, al);
    w_bytes(&w, addr, al);
    return w.over ? 0 : w.n;
}

int hy2_udp_parse(const uint8_t *d, size_t n, struct hy2_udp_msg *m) {
    if (n < 9) return -1;
    m->sid = (uint32_t)d[0] << 24 | (uint32_t)d[1] << 16 | (uint32_t)d[2] << 8 | d[3];
    m->pkt = (uint16_t)(d[4] << 8 | d[5]);
    m->frag = d[6];
    m->nfrag = d[7];
    uint64_t al;
    size_t k = hy2_varint_get(d + 8, n - 8, &al);
    if (!k || !al || al >= sizeof m->addr || n - 8 - k < al || memchr(d+8+k,0,(size_t)al)) return -1;
    memcpy(m->addr, d + 8 + k, (size_t)al);
    m->addr[al] = '\0';
    m->data = d + 8 + k + al;
    m->n = n - 8 - k - (size_t)al;
    if (!m->nfrag || m->frag >= m->nfrag) return -1;
    return 0;
}

