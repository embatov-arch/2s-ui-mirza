#include "hy2wire.h"
#include <assert.h>
#include <string.h>
int main(void) {
    uint8_t b[320];
    static const uint8_t want[]={0x44,1,13,'1','9','2','.','0','.','2','.','1',':','4','4','3',0};
    size_t n=hy2_tcp_request(b,sizeof(b),"192.0.2.1",443,0);
    assert(n==sizeof(want)&&memcmp(b,want,n)==0);
    struct hy2_tcp_response_stream s={0};
    struct hy2_tcp_resp r={0};
    uint8_t response[]={0,0,0,'a','b'};
    size_t used=0;
    assert(hy2_tcp_response_feed(&s,response,1,&used,&r)==0&&used==1);
    assert(hy2_tcp_response_feed(&s,response+1,4,&used,&r)==1&&used==2&&r.ok);
    uint8_t denied[]={1,0,0};
    assert(hy2_tcp_response(denied,sizeof(denied),&r)==3&&!r.ok);
    n=hy2_udp_header(b,sizeof(b),123,42,0,1,"192.0.2.1:443");
    assert(n==22);
    memcpy(b+n,"abc",3);
    struct hy2_udp_msg m;
    assert(hy2_udp_parse(b,n+3,&m)==0&&m.sid==123&&m.pkt==42&&m.n==3&&!memcmp(m.data,"abc",3));
    b[7]=0;assert(hy2_udp_parse(b,n+3,&m)<0);
    struct hy2_salamander sm={0};
    hy2_salamander_init(&sm,"secret");
    const uint8_t salt[8]={'1','2','3','4','5','6','7','8'};
    const uint8_t expected[]={0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x38,0x8e,0x31,0xb3,0x8d,0x68};
    assert(hy2_salamander_tx_salt(&sm,salt,b,(const uint8_t*)"hello",5)==13);
    assert(memcmp(b,expected,13)==0);
    assert(hy2_salamander_rx(&sm,b,b,13)==5&&memcmp(b,"hello",5)==0);
    return 0;
}
