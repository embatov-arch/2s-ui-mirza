/* nghttp3 integration for the existing native ngtcp2 client.
 * Included after mq_open/mq_write/mq_read. All operations are serialized
 * by EventConn. HTTP bytes are copied into the existing ACK-owned stream
 * buffers; no second QUIC scheduler or socket.
 */
static int h3_equal(nghttp3_vec v,const char *s) {
    size_t n=strlen(s); return v.len==n && !memcmp(v.base,s,n);
}
static int h3_header(nghttp3_conn *c,int64_t id,int32_t token,
    nghttp3_rcbuf *name,nghttp3_rcbuf *value,uint8_t flags,void *user,void *stream) {
    (void)c;(void)token;(void)flags;(void)stream;
    mq_engine *p=user;
    if(id!=p->h3_auth_id) return NGHTTP3_ERR_CALLBACK_FAILURE;
    nghttp3_vec n=nghttp3_rcbuf_get_buf(name),v=nghttp3_rcbuf_get_buf(value);
    if(h3_equal(n,":status")) {
        if(p->h3_status || v.len!=3 || v.base[0]<'1' || v.base[0]>'5' ||
           v.base[1]<'0' || v.base[1]>'9' || v.base[2]<'0' || v.base[2]>'9')
            return NGHTTP3_ERR_CALLBACK_FAILURE;
        p->h3_status=(v.base[0]-'0')*100+(v.base[1]-'0')*10+v.base[2]-'0';
    } else if(h3_equal(n,"hysteria-udp")) {
        if(p->h3_udp!=-1 || (!h3_equal(v,"true")&&!h3_equal(v,"false"))) return NGHTTP3_ERR_CALLBACK_FAILURE;
        p->h3_udp=h3_equal(v,"true");
    } else if(h3_equal(n,"hysteria-cc-rx")) {
        if(p->h3_cc_seen)return NGHTTP3_ERR_CALLBACK_FAILURE;
        p->h3_cc_seen=1;
        if(h3_equal(v,"auto"))p->h3_cc_auto=1;
        else {
            if(!v.len||v.len>20)return NGHTTP3_ERR_CALLBACK_FAILURE;
            uint64_t n=0;
            for(size_t i=0;i<v.len;i++){
                unsigned digit=(unsigned)(v.base[i]-'0');
                if(digit>9||n>(UINT64_MAX-digit)/10)return NGHTTP3_ERR_CALLBACK_FAILURE;
                n=n*10+digit;
            }
            p->h3_server_rx=n;
        }
    }
    return 0;
}
static int h3_headers_end(nghttp3_conn *c,int64_t id,int fin,void *user,void *stream) {
    (void)c;(void)fin;(void)stream;
    mq_engine *p=user;
    if(id!=p->h3_auth_id) return NGHTTP3_ERR_CALLBACK_FAILURE;
    if(p->h3_status<200){p->h3_status=0;p->h3_udp=-1;p->h3_cc_seen=p->h3_cc_auto=0;p->h3_server_rx=0;return 0;}
    p->h3_done=(p->h3_status==233 && p->h3_done>=0)?1:-1;
    return 0;
}
static int h3_recv_body(nghttp3_conn *c,int64_t id,const uint8_t *data,size_t len,void *user,void *stream) {
    (void)c;(void)data;(void)stream;
    return mq_h3_credit(user,id,len)?NGHTTP3_ERR_CALLBACK_FAILURE:0;
}
static int h3_deferred(nghttp3_conn *c,int64_t id,size_t len,void *user,void *stream) {
    (void)c;(void)stream;
    return mq_h3_credit(user,id,len)?NGHTTP3_ERR_CALLBACK_FAILURE:0;
}
static nghttp3_nv h3_nv(const char *n,const char *v,uint8_t flags) {
    nghttp3_nv nv={.name=(uint8_t*)n,.value=(uint8_t*)v,.namelen=strlen(n),.valuelen=strlen(v),.flags=flags};
    return nv;
}
int mq_h3_start(mq_engine *p,const char *password,uint64_t tx_bps,uint64_t rx_bps,int debug) {
    if(!p||p->h3||mq_ready(p)!=1||!password||!*password) return -1;
    nghttp3_callbacks cb={0};
    cb.recv_header=h3_header;cb.end_headers=h3_headers_end;
    cb.recv_data=h3_recv_body;cb.deferred_consume=h3_deferred;
    nghttp3_settings settings;
    nghttp3_settings_default(&settings);
    settings.qpack_max_dtable_capacity=0;
    settings.qpack_blocked_streams=0;
    settings.h3_datagram=1;
    settings.max_field_section_size=65536;
    p->h3_auth_id=-1;p->h3_udp=-1;
    p->h3_client_tx=tx_bps;p->h3_brutal_debug=debug;
    if(nghttp3_conn_client_new(&p->h3,&cb,&settings,NULL,p)!=0) goto fail;
    int64_t ctrl=mq_open(p,1),enc=mq_open(p,1),dec=mq_open(p,1);
    if(ctrl<0||enc<0||dec<0)goto fail;
    find_stream(p,ctrl)->h3=1;find_stream(p,enc)->h3=1;find_stream(p,dec)->h3=1;
    if(nghttp3_conn_bind_control_stream(p->h3,ctrl)!=0 ||
       nghttp3_conn_bind_qpack_streams(p->h3,enc,dec)!=0)goto fail;
    /* A TUIC session grants no remote uni streams. HTTP/3 needs three.
     * Grant them only after the HTTP/3 parser and local streams exist. */
    ngtcp2_conn_extend_max_streams_uni(p->conn,3);
    int64_t auth=mq_open(p,0);
    if(auth<0)goto fail;
    p->h3_auth_id=auth;find_stream(p,auth)->h3=1;
    char rx[32];snprintf(rx,sizeof(rx),"%llu",(unsigned long long)rx_bps);
    nghttp3_nv fields[]={
        h3_nv(":method","POST",0),h3_nv(":scheme","https",0),
        h3_nv(":authority","hysteria",0),h3_nv(":path","/auth",0),
        h3_nv("hysteria-auth",password,NGHTTP3_NV_FLAG_NEVER_INDEX),
        h3_nv("hysteria-cc-rx",rx,0),h3_nv("content-length","0",0)
    };
    if(nghttp3_conn_submit_request(p->h3,auth,fields,sizeof(fields)/sizeof(fields[0]),NULL,NULL)!=0)goto fail;
    return 0;
fail:
    p->failed=1;return -1;
}
int mq_h3_status(mq_engine *p,int *udp) {
    if(!p||p->failed||!p->h3)return -1;
    if(p->h3_done==1&&!p->h3_cc_applied){
        /* Same negotiation as Steer. No configured upload rate or a
         * server's auto response means BBR, not an arbitrary limit. */
        uint64_t rate=p->h3_cc_auto?0:p->h3_client_tx;
        if(rate&&p->h3_server_rx&&p->h3_server_rx<rate)rate=p->h3_server_rx;
        if(ngtcp2_conn_set_cc_brutal(p->conn,rate,mq_now())!=0)return -1;
        p->h3_cc_applied=1;
        if(p->h3_brutal_debug)fprintf(stderr,"HYSTERIA2_CC=%s TX_BYTES_PER_SEC=%llu\n",rate?"brutal":"bbr",(unsigned long long)rate);
    }
    if(udp)*udp=p->h3_udp==1;
    return p->h3_done;
}
static int mq_h3_pump(mq_engine *p) {
    int progress=0;
    /* Work budget per loop iteration, not a transfer speed limit. */
    for(unsigned i=0;i<64;i++) {
        nghttp3_vec vec[16];
        int64_t id=-1;int fin=0;
        nghttp3_ssize n=nghttp3_conn_writev_stream(p->h3,&id,&fin,vec,16);
        if(n<0)return NGTCP2_ERR_CALLBACK_FAILURE;
        if(id<0)break;
        size_t k=0;
        while(k<(size_t)n&&!vec[k].len)k++;
        if(k==(size_t)n) {
            if(!fin)break;
            int rv=mq_write(p,id,NULL,0,1);
            if(rv<0)return NGTCP2_ERR_CALLBACK_FAILURE;
            if(rv==0)break;
            if(nghttp3_conn_add_write_offset(p->h3,id,0)!=0)return NGTCP2_ERR_CALLBACK_FAILURE;
            progress=1;continue;
        }
        int last=1;
        for(size_t j=k+1;j<(size_t)n;j++)if(vec[j].len){last=0;break;}
        int64_t used=mq_write_some(p,id,vec[k].base,vec[k].len,fin&&last);
        if(used<0)return NGTCP2_ERR_CALLBACK_FAILURE;
        if(!used)break;
        if(nghttp3_conn_add_write_offset(p->h3,id,(size_t)used)!=0)return NGTCP2_ERR_CALLBACK_FAILURE;
        progress=1;
    }
    return progress;
}
