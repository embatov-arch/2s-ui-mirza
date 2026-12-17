#include "masque_wire.h"
#include <assert.h>
#include <string.h>
int main(void){
    uint8_t ip[20]={0x45,0,0,20},buf[128];size_t n;
    assert(xqc_h3_ext_masque_validate_ip_packet(ip,sizeof(ip))==XQC_OK);
    assert(xqc_h3_ext_masque_frame_udp(buf,sizeof(buf),&n,256,0,ip,sizeof(ip))==XQC_OK);
    assert(n==23);
    uint64_t id,ctx;const uint8_t *data;size_t len;
    assert(xqc_h3_ext_masque_unframe_udp(buf,n,&id,&ctx,&data,&len)==XQC_OK&&id==64&&ctx==0&&len==sizeof(ip)&&!memcmp(data,ip,len));
    assert(xqc_h3_ext_masque_unframe_udp(buf,1,&id,&ctx,&data,&len)!=XQC_OK);
    uint8_t v4[]={0,0,0,0};
    assert(xqc_h3_ext_connectip_build_address_request(buf,sizeof(buf),&n,1,4,v4,32)==XQC_OK);
    uint8_t ver,prefix,addr[16];uint64_t request;size_t addr_len,used;
    assert(xqc_h3_ext_connectip_parse_address_assign(buf,n,&request,&ver,addr,&addr_len,&prefix,&used)==XQC_OK&&request==1&&ver==4&&prefix==32&&used==n);
    buf[n-1]=33;
    assert(xqc_h3_ext_connectip_parse_address_assign(buf,n,&request,&ver,addr,&addr_len,&prefix,&used)!=XQC_OK);
    assert(xqc_h3_ext_capsule_encode(buf,sizeof(buf),&n,1,ip,sizeof(ip))==XQC_OK);
    assert(xqc_h3_ext_capsule_decode(buf,n,&id,&data,&len,&used)==XQC_OK&&id==1&&len==sizeof(ip)&&used==n);
    assert(xqc_h3_ext_capsule_decode(buf,n-1,&id,&data,&len,&used)!=XQC_OK);
    return 0;
}
