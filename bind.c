#include "zeptun.h"
extern int boxOpen(uint8_t,uint8_t,uint8_t*,uint16_t,uint8_t*,uint16_t,uint8_t*);
extern int boxTake(int,int);
typedef int (*open_cb)(uint8_t,uint8_t,const uint8_t*,uint16_t,const uint8_t*,uint16_t,uint8_t*);
extern void zeptun_install_box(open_cb,int (*)(int,int));
static int bridge_open(uint8_t p,uint8_t f,const uint8_t *s,uint16_t sp,const uint8_t *d,uint16_t dp,uint8_t *framed) {
    return boxOpen(p,f,(uint8_t *)s,sp,(uint8_t *)d,dp,framed);
}
void bind_box(void) { zeptun_install_box(bridge_open,boxTake); }
