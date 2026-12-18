#include "hy2wire.h"
#include <assert.h>
#include <string.h>
#include <stdlib.h>
struct capture {uint8_t data[8][2700];size_t len[8];unsigned count;};
static void capture_packet(void *ctx,const uint8_t *data,size_t n){
    struct capture *c=ctx;
    assert(c->count<8&&n>0&&n<=sizeof(c->data[0]));
    memcpy(c->data[c->count],data,n);c->len[c->count++]=n;
}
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
    struct hy2_gecko tx,rx;
    assert(hy2_gecko_init(&tx,"secret",512,1200)==0);
    assert(hy2_gecko_init(&rx,"secret",512,1200)==0);
    uint8_t longpkt[1200],decoded[12000];
    memset(longpkt,0x9b,sizeof(longpkt));
    struct capture frames={0};
    assert(hy2_gecko_tx(&tx,longpkt,sizeof(longpkt),capture_packet,&frames)==0);
    assert(frames.count>=2&&frames.count<=8);
    size_t assembled=0;
    for(unsigned i=frames.count;i>0;i--){
        assert(frames.len[i-1]>=512&&frames.len[i-1]<=1200);
        assembled=hy2_gecko_rx(&rx,decoded,frames.data[i-1],frames.len[i-1]);
        if(i>1)assert(!assembled);
    }
    assert(assembled==sizeof(longpkt)&&memcmp(decoded,longpkt,assembled)==0);
    frames.count=0;longpkt[0]=0x40;
    assert(hy2_gecko_tx(&tx,longpkt,sizeof(longpkt),capture_packet,&frames)==0&&frames.count==1);
    assert(hy2_gecko_rx(&rx,decoded,frames.data[0],frames.len[0])==sizeof(longpkt));
    assert(memcmp(decoded,longpkt,sizeof(longpkt))==0);
    hy2_gecko_free(&tx);hy2_gecko_free(&rx);
    // Native Steer reassembly: reordered jumbo fragments and duplicates.
    struct hy2_rasm *ras=NULL;
    uint8_t jumbo[8500];for(size_t i=0;i<sizeof jumbo;i++)jumbo[i]=(uint8_t)i;
    struct hy2_udp_msg frag={.sid=123,.pkt=7,.nfrag=9};
    strcpy(frag.addr,"192.0.2.1:443");
    uint8_t *joined=NULL;size_t total=0;
    for(int i=8;i>=0;i--){
        frag.frag=(uint8_t)i;frag.data=jumbo+i*1000;frag.n=i==8?500:1000;
        assert(hy2_rasm_required(ras,&frag)!=SIZE_MAX);
        joined=hy2_rasm_feed(&ras,&frag,100,0,&total);
        if(i){assert(!joined);assert(hy2_rasm_required(ras,&frag)==0);assert(!hy2_rasm_feed(&ras,&frag,100,0,&total));}
    }
    assert(joined&&total==sizeof jumbo&&!memcmp(joined,jumbo,total));free(joined);
    assert(hy2_rasm_local_bytes(ras)==0);
    frag.frag=0;frag.n=1000;frag.data=jumbo;
    assert(!hy2_rasm_feed(&ras,&frag,100,0,&total));assert(hy2_rasm_local_bytes(ras)>0);
    hy2_rasm_expire(&ras,100+HY2_RASM_TTL_MS);assert(!ras);
    hy2_rasm_free(&ras);
    unsigned entries,used_bytes;hy2_rasm_usage(&entries,&used_bytes);assert(!entries&&!used_bytes);

    /* Native server request parsing, split at every possible byte and
       with the first application payload attached to the last fragment. */
    uint8_t req[512];
    size_t req_len=hy2_tcp_request(req,sizeof req,"2001:db8::1",443,17);
    assert(req_len>0);memcpy(req+req_len,"hello",5);
    for(size_t split=0;split<req_len;split++){
        struct hy2_tcp_request_stream parser={0};struct hy2_tcp_req dest={0};
        size_t used=0;
        assert(hy2_tcp_request_feed(&parser,req,split,&used,&dest)==0&&used==split);
        assert(hy2_tcp_request_feed(&parser,req+split,req_len+5-split,&used,&dest)==1);
        assert(used==req_len-split&&!strcmp(dest.addr,"[2001:db8::1]:443"));
    }
    uint8_t invalid[]={1,1,'x',0};
    struct hy2_tcp_request_stream bad={0};struct hy2_tcp_req dest={0};
    assert(hy2_tcp_request_feed(&bad,invalid,sizeof invalid,&used,&dest)<0);
    n=hy2_tcp_reply(b,sizeof b,1,"",9);
    assert(n==12&&hy2_tcp_response(b,n,&r)==(int)n&&r.ok);
    n=hy2_tcp_reply(b,sizeof b,0,"denied",0);
    assert(n&&hy2_tcp_response(b,n,&r)==(int)n&&!r.ok&&!strcmp(r.msg,"denied"));

    /* Same packet generator for server and client. Reassemble 1200, 4096,
       4097, 8500, and a maximum portable IPv4 UDP payload. */
    size_t sizes[]={1200,4096,4097,8500,HY2_MAX_UDP_PAYLOAD};
    uint8_t *full=malloc(HY2_MAX_UDP_PAYLOAD);assert(full);
    for(size_t j=0;j<HY2_MAX_UDP_PAYLOAD;j++)full[j]=(uint8_t)(j*31);
    for(size_t j=0;j<sizeof sizes/sizeof sizes[0];j++){
        struct hy2_udp_plan plan;
        assert(!hy2_udp_plan_init(&plan,1250,123,17,"192.0.2.1:443",sizes[j]));
        assert(plan.count>=1);
        uint8_t frame[1250];struct hy2_rasm *head=NULL;
        uint8_t *out=NULL;size_t outlen=0;
        for(size_t i=plan.count;i>0;i--){
            size_t flen=hy2_udp_plan_fragment(&plan,i-1,full,frame,sizeof frame);
            assert(flen>0&&flen<=sizeof frame);
            assert(!hy2_udp_parse(frame,flen,&m));
            assert(m.sid==123&&m.nfrag==plan.count&&m.frag==i-1);
            if(plan.count==1){assert(m.pkt==0&&m.n==sizes[j]&&!memcmp(full,m.data,m.n));}
            else {assert(m.pkt==17);out=hy2_rasm_feed(&head,&m,100,0,&outlen);if(i>1)assert(!out);}
        }
        if(plan.count>1){assert(out&&outlen==sizes[j]&&!memcmp(out,full,outlen));free(out);}
        hy2_rasm_free(&head);
    }
    free(full);
    return 0;
}
