/* Derived from splify2/steer, src/proto/hysteria2/hy2wire.{c,h},
 * commit 0418206867c5306d9f06cac9c0081d73abc834f2.
 * SPDX-License-Identifier: GPL-3.0-only
 * Original upstream comments retained in the selected sections.
 * Mirza adaptation: only QUIC varints and TCP/UDP wire framing;
 * HTTP/3/QPACK are owned by nghttp3, reassembly by the shared session.
 * See LICENSE.steer. */
#ifndef MIRZA_STEER_HY2WIRE_H
#define MIRZA_STEER_HY2WIRE_H
#include <stddef.h>
#include <stdint.h>
/* ---- целые QUIC (RFC 9000, 16) ---- */
#define HY2_VARINT_MAX ((1ull << 62) - 1)
/* Записать; возвращает длину (1, 2, 4, 8) или 0, если значение больше 2^62 - 1 либо out мал. */
size_t hy2_varint_put(uint8_t *out, size_t cap, uint64_t v);
/* Прочитать; возвращает длину или 0, если байтов не хватает. */
size_t hy2_varint_get(const uint8_t *d, size_t n, uint64_t *v);
size_t hy2_varint_len(uint64_t v);

/* ---- TCP ---- */
#define HY2_TCP_REQ_ID 0x401
/* TCPRequest: 0x401, адрес «хост:порт», набивка. Хост IPv6 — в скобках. Возвращает длину или 0. */
size_t hy2_tcp_request(uint8_t *out, size_t cap, const char *host, uint16_t port, size_t pad);
struct hy2_tcp_resp {
    int  ok;                    /* status 0 */
    char msg[128];              /* сообщение сервера при отказе (обрезано) */
};
/* Разобрать TCPResponse с начала потока. Возвращает: >0 — сколько байт заняла (дальше идут данные
 * потока); 0 — данных мало; -1 — негоден. */
int hy2_tcp_response(const uint8_t *d, size_t n, struct hy2_tcp_resp *r);
/* Incremental response header only. Zero-initialize; returns1 complete,0 more,
 * -1 invalid. consumed excludes coalesced payload; no payload buffering. */
struct hy2_tcp_response_stream {
    struct hy2_tcp_resp response;
    uint64_t value,remaining;
    size_t kept;
    unsigned phase,var_have,var_need;
    int result;
};
int hy2_tcp_response_feed(struct hy2_tcp_response_stream *,const uint8_t *,size_t,
                          size_t *consumed,struct hy2_tcp_resp *);

/* ---- UDP ---- */
struct hy2_udp_msg {
    uint32_t sid;
    uint16_t pkt;
    uint8_t  frag, nfrag;
    char     addr[264];         /* «хост:порт» */
    const uint8_t *data;
    size_t   n;
};
/* Заголовок одного сообщения: session id, packet id, frag id/count, адрес. Возвращает длину
 * заголовка (данные пишет вызывающий следом) или 0, если не влезло. */
size_t hy2_udp_header(uint8_t *out, size_t cap, uint32_t sid, uint16_t pkt, uint8_t frag,
                      uint8_t nfrag, const char *addr);

int hy2_udp_parse(const uint8_t *d,size_t n,struct hy2_udp_msg *m);
/* ---- Salamander (extras/obfs эталона) ---- */
#define HY2_SALT 8
/* BLAKE2b с 32-байтным выходом (RFC 7693, без ключа): единственное место, где он нужен. */
void hy2_blake2b256(uint8_t out[32], const uint8_t *in, size_t n);
struct hy2_salamander {
    uint8_t key[128];           /* пароль длиннее обрезается: узел с таким паролем отвергает разбор */
    size_t  keylen;
};
#define HY2_OBFS_PASS_MAX 128
void hy2_salamander_init(struct hy2_salamander *s, const char *password);
/* Датаграмма → в сеть: соль(8) + исходные байты, смешанные с BLAKE2b-256(ключ || соль). dst вмещает
 * n + 8; соль случайная. Возвращает n + 8. */
size_t hy2_salamander_tx(void *user, uint8_t *dst, const uint8_t *src, size_t n);
/* Из сети → датаграмма. dst может совпадать с src. Возвращает n - 8 или 0 (короче соли). */
size_t hy2_salamander_rx(void *user, uint8_t *dst, const uint8_t *src, size_t n);
/* То же с заданной солью — для стенда на векторах. */
size_t hy2_salamander_tx_salt(const struct hy2_salamander *s, const uint8_t salt[HY2_SALT],
                              uint8_t *dst, const uint8_t *src, size_t n);


#endif
