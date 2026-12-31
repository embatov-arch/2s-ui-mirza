from pathlib import Path
root=Path("native/modules/mirzaquic/transport")
p=root/"init.inc"
s=p.read_text()
for a,b in [["TLS_client_method()","TLS_method()"],["if (ngtcp2_crypto_boringssl_configure_client_context(ctx) != 0)","if (lab_server) {\n        if (ngtcp2_crypto_boringssl_configure_server_context(ctx) ||\n            SSL_CTX_use_certificate_chain_file(ctx, ca_file)!=1 ||\n            SSL_CTX_use_PrivateKey_file(ctx,lab_key,SSL_FILETYPE_PEM)!=1 ||\n            SSL_CTX_check_private_key(ctx)!=1) goto done;\n        SSL_CTX_set_alpn_select_cb(ctx, lab_alpn, NULL);\n    } else if (ngtcp2_crypto_boringssl_configure_client_context(ctx) != 0)"],["SSL_CTX_set_verify(ctx,","if (!lab_server) SSL_CTX_set_verify(ctx,"],["SSL_set_connect_state(ssl);","if (lab_server) SSL_set_accept_state(ssl); else SSL_set_connect_state(ssl);"],["SSL_set_hostflags","if (!lab_server) {\n SSL_set_hostflags"],["stage = \"QUIC connection\";","}\n stage = \"QUIC connection\";"],["cb.client_initial =","if(lab_server){cb.recv_client_initial=ngtcp2_crypto_recv_client_initial_cb;cb.stream_open=lab_open;}else cb.client_initial ="],["cb.recv_retry =","if(!lab_server) cb.recv_retry ="],["params.initial_max_streams_bidi = 0;","params.initial_max_streams_bidi = 1;"],["rv = ngtcp2_conn_client_new(","if(lab_server){\n    params.original_dcid=lab_original;params.original_dcid_present=1;\n    rv=ngtcp2_conn_server_new(&p->conn,&lab_peer,&scid,&path,NGTCP2_PROTO_VER_V1,&cb,&settings,&params,NULL,p);\n    } else rv = ngtcp2_conn_client_new("]]:
    assert s.count(a)==1,a
    s=s.replace(a,b)
p.write_text(s)
p=root/"engine.c"
s=p.read_text().replace('NGTCP2_WRITE_DATAGRAM_FLAG_NONE','NGTCP2_WRITE_DATAGRAM_FLAG_PADDING')
insert=r"""
static int lab_server;
static const char *lab_key;
static ngtcp2_cid lab_peer,lab_original;
static int lab_alpn(SSL* ssl,const uint8_t**out,uint8_t*len,const uint8_t*in,unsigned n,void*arg){
 if(n!=3 || memcmp(in,"\x02h3",3))return SSL_TLSEXT_ERR_ALERT_FATAL;
 *out=in+1;*len=2;return SSL_TLSEXT_ERR_OK;
}
static int lab_open(ngtcp2_conn *conn,int64_t id,void *user){
 mq_engine *p=user;
 if(id!=0 || p->streams)return NGTCP2_ERR_CALLBACK_FAILURE;
 mq_stream *s=calloc(1,sizeof(*s));if(!s)return NGTCP2_ERR_CALLBACK_FAILURE;
 s->id=id;p->streams=p->cursor=s;p->tx_mem+=sizeof(*s);p->stream_count++;
 return ngtcp2_conn_set_stream_user_data(conn,id,s);
}
"""
assert s.count("mq_engine *mq_new(")==1
p.write_text(s.replace("mq_engine *mq_new(",insert+"\nmq_engine *mq_new("))
