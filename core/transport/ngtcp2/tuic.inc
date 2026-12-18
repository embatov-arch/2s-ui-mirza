/* TUIC v5 uses raw QUIC even when the negotiated ALPN is h3. */
int mq_tuic_configure(mq_server_listener *l,const uint8_t *alpn,size_t n,int cc){
    if(!l||l->count||!n||n>255||cc<0||cc>2)return -1;
    l->tls->tuic=1;
    l->tls->cc=cc;
    l->tls->alpn[0]=n;
    memcpy(l->tls->alpn+1,alpn,n);
    return 0;
}

int mq_tuic_verify(mq_engine *p,const uint8_t *auth,const uint8_t *password,size_t n){
    uint8_t token[32];
    if(!p||!p->server||!p->tuic||p->h3_done||auth[0]!=5||auth[1]!=0)return -1;
    if(mq_export(p,auth+2,16,password,n,token,sizeof(token)))return -1;
    int match=CRYPTO_memcmp(token,auth+18,sizeof(token))==0;
    OPENSSL_cleanse(token,sizeof(token));
    if(!match)return -1;
    p->h3_done=1;
    p->h3_udp=1;
    return 0;
}

/* Return stream credit only when the application consumes the complete
 * command. The negotiated stream count bounds queued commands as well. */
int mq_tuic_receive(mq_engine *p,uint8_t *data,size_t cap){
    if(!p||!p->tuic||p->failed)return -1;
    mq_stream *next=NULL;
    for(mq_stream *s=p->streams;s;s=s->next){
        if((s->id&3)!=(p->server?2:3)||!s->closed||!s->read_fin||!s->rx_len)continue;
        if(p->server&&!p->h3_done&&s->id!=2&&s->rx_len!=50)continue;
        if(!next||s->id<next->id)next=s;
    }
    if(!next)return 0;
    if(next->rx_len>cap)return -1;
    int n=mq_read(p,next->id,data,cap);
    if(n<=0||mq_release(p,next->id)!=1)return -1;
    ngtcp2_conn_extend_max_streams_uni(p->conn,1);
    return n;
}

int mq_tuic_stream(mq_engine *p,uint16_t sid,uint16_t seq,const uint8_t *addr,size_t alen,
                   const uint8_t *data,size_t len){
    if(!p||!p->tuic||!addr||!alen||alen>259||len>65535)return -1;
    uint8_t header[269]={5,2,sid>>8,sid,seq>>8,seq,1,0,len>>8,len};
    memcpy(header+10,addr,alen);
    int64_t id=mq_open(p,1);
    if(id==NGTCP2_ERR_STREAM_ID_BLOCKED)return 0;
    if(id<0)return -1;
    int rv=mq_write(p,id,header,10+alen,!len);
    if(rv==1&&len)rv=mq_write(p,id,data,len,1);
    if(rv!=1){mq_abort(p,id,0);return rv;}
    find_stream(p,id)->detached=1;
    return 1;
}
