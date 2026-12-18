/* One native UDP listener for multiple QUIC sessions. CID dispatch is
 * hash-based, including CID rotation; no per-client socket or Go UDP relay.
 * Initially supports plain QUIC and fixed peer paths. */
typedef struct mq_cid_entry {
    struct mq_cid_entry *bucket_next,*slot_next;
    mq_server_slot *slot;
    ngtcp2_cid cid;
} mq_cid_entry;
struct mq_server_slot {
    mq_server_slot *next;
    mq_server_listener *owner;
    mq_engine *engine;
    mq_cid_entry *cids;
    uint64_t id;
};
struct mq_server_listener {
    int fd,want_write,immediate;
    size_t max_sessions,count,budget,buckets;
    uint64_t next_id;
    mq_server_tls *tls;
    mq_server_slot *first;
    mq_cid_entry **map;
    struct mq_server_addr local;
};
static size_t mq_cid_hash(mq_server_listener *l,const uint8_t *data,size_t len){
    uint64_t h=UINT64_C(14695981039346656037);
    for(size_t i=0;i<len;i++){h^=data[i];h*=UINT64_C(1099511628211);}
    return (size_t)h&(l->buckets-1);
}
static mq_cid_entry *mq_cid_find(mq_server_listener *l,const uint8_t *d,size_t n){
    if(!n||n>NGTCP2_MAX_CIDLEN)return NULL;
    for(mq_cid_entry *e=l->map[mq_cid_hash(l,d,n)];e;e=e->bucket_next)
        if(e->cid.datalen==n&&!memcmp(e->cid.data,d,n))return e;
    return NULL;
}
static int mq_server_cid_add(mq_server_slot *s,const ngtcp2_cid *cid){
    if(!cid->datalen||cid->datalen>NGTCP2_MAX_CIDLEN)return -1;
    mq_server_listener *l=s->owner;
    mq_cid_entry *old=mq_cid_find(l,cid->data,cid->datalen);
    if(old)return old->slot==s?0:-1;
    mq_cid_entry *e=calloc(1,sizeof(*e));if(!e)return -1;
    size_t k=mq_cid_hash(l,cid->data,cid->datalen);
    e->cid=*cid;e->slot=s;e->bucket_next=l->map[k];l->map[k]=e;
    e->slot_next=s->cids;s->cids=e;return 0;
}
static void mq_server_cid_remove(mq_server_slot *s,const ngtcp2_cid *cid){
    mq_cid_entry **a=&s->cids;
    while(*a&&!ngtcp2_cid_eq(&(*a)->cid,cid))a=&(*a)->slot_next;
    if(!*a)return;
    mq_cid_entry *e=*a;*a=e->slot_next;
    mq_server_listener *l=s->owner;
    mq_cid_entry **b=&l->map[mq_cid_hash(l,cid->data,cid->datalen)];
    while(*b&&*b!=e)b=&(*b)->bucket_next;
    if(*b)*b=e->bucket_next;
    free(e);
}
static void mq_server_slot_free(mq_server_slot *s){
    if(s->engine){s->engine->server_slot=NULL;mq_free(s->engine);}
    while(s->cids){ngtcp2_cid cid=s->cids->cid;mq_server_cid_remove(s,&cid);}
    free(s);
}
static int mq_addr_unpack(struct mq_server_addr *a,const struct sockaddr_storage *s){
    memset(a,0,sizeof(*a));
    if(s->ss_family==AF_INET){const struct sockaddr_in *v=(const void*)s;a->family=4;a->port=ntohs(v->sin_port);memcpy(a->ip,&v->sin_addr,4);return 0;}
    if(s->ss_family==AF_INET6){const struct sockaddr_in6 *v=(const void*)s;a->family=6;a->port=ntohs(v->sin6_port);a->scope=v->sin6_scope_id;memcpy(a->ip,&v->sin6_addr,16);return 0;}
    return -1;
}
mq_server_listener *mq_server_listener_new(int fd,const char *cert,const char *key,size_t max_sessions,size_t budget){
    if(fd<0||!max_sessions||max_sessions>65535||budget<16U*1024U*1024U)return NULL;
    mq_server_listener *l=calloc(1,sizeof(*l));if(!l)return NULL;
    l->fd=fd;l->max_sessions=max_sessions;l->budget=budget;l->buckets=64;
    while(l->buckets<max_sessions*8)l->buckets*=2;
    struct sockaddr_storage addr;socklen_t al=sizeof(addr);
    int typ=0;socklen_t tl=sizeof(typ);
    if(getsockopt(fd,SOL_SOCKET,SO_TYPE,&typ,&tl)!=0||typ!=SOCK_DGRAM||
        getsockname(fd,(void*)&addr,&al)!=0||mq_addr_unpack(&l->local,&addr)!=0||!l->local.port)goto fail;
    al=sizeof(addr);if(getpeername(fd,(void*)&addr,&al)==0||errno!=ENOTCONN)goto fail;
    int one=1;
    if(l->local.family==4){if(setsockopt(fd,IPPROTO_IP,IP_PKTINFO,&one,sizeof(one))!=0)goto fail;}
    else {
        if(setsockopt(fd,IPPROTO_IPV6,IPV6_RECVPKTINFO,&one,sizeof(one))!=0)goto fail;
        (void)setsockopt(fd,IPPROTO_IP,IP_PKTINFO,&one,sizeof(one));
    }
    l->map=calloc(l->buckets,sizeof(*l->map));if(!l->map)goto fail;
    l->tls=mq_server_tls_new(cert,key);if(!l->tls)goto fail;
    return l;
fail:mq_server_listener_free(l);return NULL;
}
void mq_server_listener_free(mq_server_listener *l){
    if(!l)return;
    while(l->first){mq_server_slot *s=l->first;l->first=s->next;mq_server_slot_free(s);}
    mq_server_tls_free(l->tls);free(l->map);free(l);
}
mq_server_slot *mq_server_listener_first(mq_server_listener *l){return l?l->first:NULL;}
mq_server_slot *mq_server_listener_next(mq_server_slot *s){return s?s->next:NULL;}
mq_engine *mq_server_slot_engine(mq_server_slot *s){return s?s->engine:NULL;}
uint64_t mq_server_slot_id(mq_server_slot *s){return s?s->id:0;}
void mq_server_slot_drop(mq_server_slot *s){if(s&&s->engine)s->engine->failed=1;}
static int mq_listener_ingest(mq_server_listener *l,const struct mq_server_addr *local,const struct mq_server_addr *peer,const uint8_t *data,size_t len){
    ngtcp2_version_cid vc;
    if(ngtcp2_pkt_decode_version_cid(&vc,data,len,MQ_SERVER_CID_LEN)!=0)return 0;
    mq_cid_entry *e=mq_cid_find(l,vc.dcid,vc.dcidlen);
    if(e){
        mq_engine *p=e->slot->engine;
        struct sockaddr_storage la;socklen_t ll=mq_server_sockaddr(&la,local);
        if(!ll||ll!=p->path.local.addrlen||memcmp(&p->local,&la,ll))return 0;
        (void)mq_server_input(p,peer,data,len);return 1;
    }
    if(l->count>=l->max_sessions||l->next_id==UINT64_MAX)return 0;
    mq_engine *p=mq_server_accept(l->tls,local,peer,data,len,l->budget);
    if(!p)return 0;
    mq_server_slot *s=calloc(1,sizeof(*s));if(!s){mq_free(p);return 0;}
    s->owner=l;s->engine=p;s->id=++l->next_id;p->server_slot=s;
    if(mq_server_cid_add(s,&p->server_initial_dcid)!=0)goto fail;
    ngtcp2_cid ids[16];size_t n=ngtcp2_conn_get_scid2(p->conn,NULL);
    if(n>sizeof(ids)/sizeof(ids[0]))goto fail;
    ngtcp2_conn_get_scid2(p->conn,ids);
    for(size_t i=0;i<n;i++)if(mq_server_cid_add(s,&ids[i])!=0)goto fail;
    s->next=l->first;l->first=s;l->count++;return 1;
fail:mq_server_slot_free(s);return 0;
}
static int mq_listener_send(mq_server_listener *l,mq_engine *p){
    struct iovec iov={.iov_base=p->packet,.iov_len=p->pending_packet};
    union {struct cmsghdr align;unsigned char data[CMSG_SPACE(sizeof(struct in6_pktinfo))];} ctrl={0};
    struct msghdr m={.msg_name=&p->remote,.msg_namelen=p->path.remote.addrlen,.msg_iov=&iov,.msg_iovlen=1};
    if(p->local.ss_family==AF_INET){
        m.msg_control=ctrl.data;m.msg_controllen=CMSG_SPACE(sizeof(struct in_pktinfo));
        struct cmsghdr *c=CMSG_FIRSTHDR(&m);c->cmsg_level=IPPROTO_IP;c->cmsg_type=IP_PKTINFO;c->cmsg_len=CMSG_LEN(sizeof(struct in_pktinfo));
        struct in_pktinfo pi={0};pi.ipi_spec_dst=((struct sockaddr_in*)&p->local)->sin_addr;memcpy(CMSG_DATA(c),&pi,sizeof(pi));
    }else if(p->local.ss_family==AF_INET6){
        struct sockaddr_in6 *a=(void*)&p->local;
        m.msg_control=ctrl.data;
        if(IN6_IS_ADDR_V4MAPPED(&a->sin6_addr)){
            m.msg_controllen=CMSG_SPACE(sizeof(struct in_pktinfo));struct cmsghdr *c=CMSG_FIRSTHDR(&m);
            c->cmsg_level=IPPROTO_IP;c->cmsg_type=IP_PKTINFO;c->cmsg_len=CMSG_LEN(sizeof(struct in_pktinfo));
            struct in_pktinfo pi={0};memcpy(&pi.ipi_spec_dst,a->sin6_addr.s6_addr+12,4);memcpy(CMSG_DATA(c),&pi,sizeof(pi));
        }else{
            m.msg_controllen=CMSG_SPACE(sizeof(struct in6_pktinfo));struct cmsghdr *c=CMSG_FIRSTHDR(&m);
            c->cmsg_level=IPPROTO_IPV6;c->cmsg_type=IPV6_PKTINFO;c->cmsg_len=CMSG_LEN(sizeof(struct in6_pktinfo));
            struct in6_pktinfo pi={.ipi6_addr=a->sin6_addr,.ipi6_ifindex=a->sin6_scope_id};memcpy(CMSG_DATA(c),&pi,sizeof(pi));
        }
    }
    ssize_t n=sendmsg(l->fd,&m,MSG_DONTWAIT);
    if(n<0&&would_block()){l->want_write=1;return 0;}
    if(n<0||(size_t)n!=p->pending_packet)return -1;
    p->pending_packet=p->pending_offset=p->segment=0;p->tx_packets++;
    ngtcp2_conn_update_pkt_tx_time(p->conn,mq_now());return 1;
}
int mq_server_listener_step(mq_server_listener *l){
    if(!l)return -1;
    l->immediate=l->want_write=0;
    int work=0;
    for(unsigned i=0;i<64;i++){
        uint8_t data[65536];struct sockaddr_storage peer;
        union {struct cmsghdr align;unsigned char data[CMSG_SPACE(sizeof(struct in6_pktinfo))+CMSG_SPACE(sizeof(struct in_pktinfo))+CMSG_SPACE(sizeof(int))];} ctrl={0};
        struct iovec iov={.iov_base=data,.iov_len=sizeof(data)};
        struct msghdr m={.msg_name=&peer,.msg_namelen=sizeof(peer),.msg_iov=&iov,.msg_iovlen=1,.msg_control=ctrl.data,.msg_controllen=sizeof(ctrl.data)};
        ssize_t n=recvmsg(l->fd,&m,MSG_DONTWAIT);
        if(n<0){if(errno==EINTR)continue;if(errno==EAGAIN||errno==EWOULDBLOCK)break;return -1;}
        if(!n||m.msg_flags&(MSG_TRUNC|MSG_CTRUNC))continue;
        struct mq_server_addr pa,la=l->local;
        if(mq_addr_unpack(&pa,&peer)!=0)continue;
        size_t seg=(size_t)n;
        for(struct cmsghdr *c=CMSG_FIRSTHDR(&m);c;c=CMSG_NXTHDR(&m,c)){
            if(c->cmsg_level==IPPROTO_IP&&c->cmsg_type==IP_PKTINFO&&c->cmsg_len>=CMSG_LEN(sizeof(struct in_pktinfo))){
                struct in_pktinfo pi;memcpy(&pi,CMSG_DATA(c),sizeof(pi));
                if(la.family==4)memcpy(la.ip,&pi.ipi_addr,4);
                else {memset(la.ip,0,10);la.ip[10]=la.ip[11]=255;memcpy(la.ip+12,&pi.ipi_addr,4);la.scope=0;}
            }else if(c->cmsg_level==IPPROTO_IPV6&&c->cmsg_type==IPV6_PKTINFO&&c->cmsg_len>=CMSG_LEN(sizeof(struct in6_pktinfo))){
                struct in6_pktinfo pi;memcpy(&pi,CMSG_DATA(c),sizeof(pi));memcpy(la.ip,&pi.ipi6_addr,16);
                la.scope=IN6_IS_ADDR_LINKLOCAL(&pi.ipi6_addr)?pi.ipi6_ifindex:0;
            }else if(c->cmsg_level==IPPROTO_UDP&&c->cmsg_type==UDP_GRO&&c->cmsg_len>=CMSG_LEN(sizeof(int))){
                int v;memcpy(&v,CMSG_DATA(c),sizeof(v));if(v>0&&v<=n)seg=(size_t)v;
            }
        }
        for(size_t off=0;off<(size_t)n;off+=seg){size_t len=(size_t)n-off;if(len>seg)len=seg;work+=mq_listener_ingest(l,&la,&pa,data+off,len);}
        if(i==63)l->immediate=1;
    }
    mq_server_slot **link=&l->first;
    while(*link){
        mq_server_slot *s=*link;mq_engine *p=s->engine;
        if(mq_server_tick(p)!=0)p->failed=1;
        if(!p->failed)for(unsigned j=0;j<64;j++){
            if(!p->pending_packet){int rv=build_packet(p);if(rv<0){p->failed=1;break;}if(!rv)break;}
            int rv=mq_listener_send(l,p);if(rv<0){p->failed=1;break;}if(!rv)break;
            work++;if(j==63)l->immediate=1;
        }
        if(p->failed){*link=s->next;l->count--;mq_server_slot_free(s);}else link=&s->next;
    }
    return work;
}
int mq_server_listener_wait(mq_server_listener *l,int *want_write){
    if(!l||!want_write)return -1;
    *want_write=l->want_write;if(l->immediate)return 0;
    int timeout=-1;
    for(mq_server_slot *s=l->first;s;s=s->next){
        int ignored,ms=mq_wait_state(s->engine,&ignored);
        if(ms>=0&&(timeout<0||ms<timeout))timeout=ms;
    }
    return timeout;
}
