// The standalone C probe runs all ngtcp2 callbacks on its single mq_step thread.
#include <time.h>
#include <stdio.h>
static struct lab_hist {
    unsigned long long bins[4096], ns, bytes, n;
} lab_stats[6];
static int lab_enabled;
static unsigned lab_rng=0x9e3779b9u;
static inline int lab_sample(void) {
    if (!lab_enabled) return 0;
    lab_rng ^= lab_rng << 13;
    lab_rng ^= lab_rng >> 17;
    lab_rng ^= lab_rng << 5;
    return (lab_rng & 127u)==0;
}
static inline uint64_t lab_clock(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC,&t);
    return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;
}
static inline void lab_record(int op,size_t size,uint64_t start) {
    uint64_t ns=lab_clock()-start;
    struct lab_hist *h=&lab_stats[op];
    h->bins[ns<4095?ns:4095]++;
    h->ns+=ns;
    h->bytes+=size;
    h->n++;
}
static int lab_pct(struct lab_hist *h,int pct) {
    unsigned long long count=0;
    for(int i=0;i<4096;i++){
        count+=h->bins[i];
        if(count*100>=h->n*pct)return i;
    }
    return 4095;
}
static void lab_finish(SSL *ssl) {
    lab_enabled=0;
    for(int i=0;i<4096;i++) {
        uint64_t start=lab_clock();
        lab_record(5,0,start);
    }
    printf("CIPHER 0x%04x\n",(unsigned)SSL_CIPHER_get_protocol_id(SSL_get_current_cipher(ssl)));
    const char *names[]={"seal","open","seal_small","open_small","hp_mask","timer"};
    for(int i=0;i<6;i++) {
        struct lab_hist *h=&lab_stats[i];
        if(h->n)printf("METER %s samples=%llu bytes=%.1f mean_ns=%.2f p50_ns=%d p95_ns=%d overflow=%llu\n",
            names[i],h->n,(double)h->bytes/h->n,(double)h->ns/h->n,lab_pct(h,50),lab_pct(h,95),h->bins[4095]);
    }
}
static int lab_encrypt(uint8_t *dst,const ngtcp2_crypto_aead *a,
    const ngtcp2_crypto_aead_ctx *ctx,const uint8_t *src,size_t len,
    const uint8_t *nonce,size_t nl,const uint8_t *ad,size_t al) {
    int take=lab_sample();
    uint64_t start=take?lab_clock():0;
    int rv=ngtcp2_crypto_encrypt_cb(dst,a,ctx,src,len,nonce,nl,ad,al);
    if(take)lab_record(len>=1000?0:2,len,start);
    return rv;
}
static int lab_decrypt(uint8_t *dst,const ngtcp2_crypto_aead *a,
    const ngtcp2_crypto_aead_ctx *ctx,const uint8_t *src,size_t len,
    const uint8_t *nonce,size_t nl,const uint8_t *ad,size_t al) {
    int take=lab_sample();
    uint64_t start=take?lab_clock():0;
    int rv=ngtcp2_crypto_decrypt_cb(dst,a,ctx,src,len,nonce,nl,ad,al);
    if(take)lab_record(len>=1000?1:3,len,start);
    return rv;
}
static int lab_hp_mask(uint8_t *dst,const ngtcp2_crypto_cipher *hp,
    const ngtcp2_crypto_cipher_ctx *ctx,const uint8_t *sample) {
    int take=lab_sample();
    uint64_t start=take?lab_clock():0;
    int rv=ngtcp2_crypto_hp_mask_cb(dst,hp,ctx,sample);
    if(take)lab_record(4,16,start);
    return rv;
}
