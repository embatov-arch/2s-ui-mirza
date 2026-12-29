#include "zeptun.h"
typedef struct { void *token; void *data; uint32_t size; uint16_t segment; uint16_t reserved; } R1Span;
extern int boxOpen(uint8_t,uint8_t,uint8_t*,uint16_t,uint8_t*,uint16_t,uint8_t*);
extern int boxTake(int,int,uint8_t*);
extern int boxPush(int, R1Span*, uint32_t);
extern int boxPull(int, R1Span*, uint32_t, uint32_t, uint32_t*);
extern void boxDetach(int);
typedef int (*open_cb)(uint8_t,uint8_t,const uint8_t*,uint16_t,const uint8_t*,uint16_t,uint8_t*);
extern void zeptun_install_box(open_cb,int (*)(int,int,uint8_t*),int (*)(int,R1Span*,uint32_t),int (*)(int,R1Span*,uint32_t,uint32_t,uint32_t*),void (*)(int));
static int bridge_open(uint8_t p,uint8_t f,const uint8_t *s,uint16_t sp,const uint8_t *d,uint16_t dp,uint8_t *shared) {
    return boxOpen(p,f,(uint8_t *)s,sp,(uint8_t *)d,dp,shared);
}
void bind_box(void) { zeptun_install_box(bridge_open,boxTake,boxPush,boxPull,boxDetach); }
