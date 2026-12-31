#include "engine.c"
#include <arpa/inet.h>
#include <inttypes.h>
#define REQUIRE(x) do { if(!(x)){fprintf(stderr,"ngtcp2 lab failed line %d: %s\n",__LINE__,#x);exit(1);} }while(0)
static double cpu_time(void){
 struct timespec t;clock_gettime(CLOCK_PROCESS_CPUTIME_ID,&t);
 return t.tv_sec+t.tv_nsec/1e9;
}
static void initial(int fd){
 uint8_t b[2048];
 ssize_t n=recv(fd,b,sizeof(b),MSG_PEEK);
 REQUIRE(n>=1200 && b[5]==8 && b[14]==8);
 lab_original.datalen=lab_peer.datalen=8;
 memcpy(lab_original.data,b+6,8);memcpy(lab_peer.data,b+15,8);
}
int main(int argc,char **argv){
 REQUIRE(argc==8);
 alarm(9);
 lab_server=!strcmp(argv[2],"server");lab_key=argv[7];
 int stream=!strcmp(argv[3],"stream"),tx=lab_server==(!strcmp(argv[4],"DN"));
 uint64_t start=strtoull(argv[5],NULL,10),end=start+3000000000ULL;
 int fd=socket(AF_INET,SOCK_DGRAM,0);REQUIRE(fd>=0);
 struct sockaddr_in local={.sin_family=AF_INET,.sin_port=htons(47811)},peer=local;
 local.sin_addr.s_addr=inet_addr(lab_server?"10.202.0.2":"10.202.0.1");
 peer.sin_addr.s_addr=inet_addr(lab_server?"10.202.0.1":"10.202.0.2");
 int size=8<<20;
 setsockopt(fd,SOL_SOCKET,SO_RCVBUF,&size,sizeof(size));
 setsockopt(fd,SOL_SOCKET,SO_SNDBUF,&size,sizeof(size));
 REQUIRE(!bind(fd,(void*)&local,sizeof(local)));
 REQUIRE(!connect(fd,(void*)&peer,sizeof(peer)));
 if(lab_server){puts("READY");fflush(stdout);initial(fd);}
 mq_engine *p=mq_new(fd,argv[6],"lab.test","h3",1);
 REQUIRE(p && p->gro && p->gso);
 while(!mq_ready(p))REQUIRE(mq_step(p,1)>=0);
 REQUIRE(mq_ready(p)==1);
 uint8_t data[65536]={0};
 if(stream){
   if(!lab_server){REQUIRE(mq_open(p,0)==0);REQUIRE(mq_write(p,0,data,1,0)==1);}
   else{while(!p->streams || !p->streams->rx_len)REQUIRE(mq_step(p,1)>=0);
        REQUIRE(mq_read(p,0,data,1)==1);}
 }
 REQUIRE(mq_now()<start);
 while(mq_now()<start)REQUIRE(mq_step(p,1)>=0);
 uint64_t bytes=0,queued=p->dgram_id,gs=p->gso_calls,gr=p->gro_batches;
 uint64_t out=p->tx_packets-p->gso_packets+gs,in=p->rx_packets-p->gro_packets+gr;
 const char *rate=getenv("R1_LAB_GBPS");
 const int paced=tx && rate && !strcmp(rate,"15");
 double cpu=cpu_time();
 while(mq_now()<end+(tx?0:150000000ULL)){
   uint64_t budget=UINT64_MAX;
   if(paced){
     uint64_t now=mq_now();
     if(now>=end)break;
     budget=(now-start)*15/8;
     if(budget<bytes+(stream?32768:1100) && !p->pending_packet &&
        (stream ? p->streams->tx_len==p->streams->tx_sent : !p->tx_dhead)){
       struct timespec pause={0,15000};
       nanosleep(&pause,NULL);
     }
   }
   if(tx && stream){
    mq_stream *s=p->streams;
    while(bytes+32768<=budget && s->tx_len-s->tx_sent<262144){
      int64_t n=mq_write_some(p,0,data,32768,0);REQUIRE(n>=0);if(!n)break;bytes+=n;
    }
   }else if(tx){
    while(bytes+1100<=budget && queued-p->dgram_id<32){int ok=mq_send_datagram(p,data,1100);REQUIRE(ok==1);queued++;bytes+=1100;}
   }
   REQUIRE(mq_step(p,tx?0:1)>=0);
   if(!tx){
     int n;
     while((n=stream?mq_read(p,0,data,sizeof(data)):mq_recv_datagram_out(p,data,sizeof(data)))>0){
       REQUIRE(stream || n==1100);bytes+=n;
     }
     REQUIRE(n==0);
   }
 }
 cpu=cpu_time()-cpu;
 printf("GROUPS %"PRIu64" %"PRIu64" %"PRIu64" %"PRIu64"\n",p->gso_calls-gs,p->gro_batches-gr,p->tx_packets-p->gso_packets+p->gso_calls-out,p->rx_packets-p->gro_packets+p->gro_batches-in);
 printf("RESULT %"PRIu64" %.6f 0\n",bytes,cpu);
 fflush(stdout);
 if(!tx)usleep(120000);
 if(tx)while(mq_now()<end+155000000ULL)REQUIRE(mq_step(p,1)>=0);
 return 0;
}