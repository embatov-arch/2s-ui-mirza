"""Adjust disposable probes only, never the NQ or ngtcp2 source in the repo."""
from pathlib import Path

def edit(path, old, new):
    p=Path(path); s=p.read_text()
    if s.count(old)!=1:
        raise ValueError(f"{path}: expected exactly one {old!r}, got {s.count(old)}")
    p.write_text(s.replace(old,new))

go=Path("out/meter-main.go")
edit(go, 'address = "10.202.0.2:47811"\n\t', '')
edit(go, 'end := start.Add(3*time.Second)', '''seconds,err:=strconv.Atoi(os.Getenv("NQ_LAB_SECONDS"))
    check(err)
    rate,err:=strconv.ParseInt(os.Getenv("NQ_LAB_MBPS"),10,64)
    check(err)
    if seconds<1 || seconds>20 || rate<1 || rate>100000 {panic("invalid lab rate/duration")}
    end:=start.Add(time.Duration(seconds)*time.Second)
    address,network:="10.202.0.2:47811","udp4"
    if os.Getenv("NQ_LAB_FAMILY")=="6" {address,network="[fd00:202::2]:47811","udp6"}''')
edit(go,'net.ListenPacket("udp4",address)','net.ListenPacket(network,address)')
# Drop profilers, not protocol behavior. The CPU metric is process user+sys.
edit(go,' "runtime/pprof"','')
edit(go,'''profile,e:=os.Create("NQ-"+os.Args[4]+"-"+os.Args[2]+".pprof")
    check(e)
    check(pprof.StartCPUProfile(profile))
    var before,after syscall.Rusage''','var before,after syscall.Rusage')
edit(go,'pprof.StopCPUProfile();check(profile.Close());time.Sleep(time.Second)','time.Sleep(time.Second)')
# A bounded nonblocking producer. If packet credit is exhausted, detach
# from the connection loop and sleep until the next datagram is due.
s=go.read_text()
a=s.index('var payload [size]byte')
b=s.index('\n\t} else {',a)
edit(go,s[a:b],'''var payload [size]byte
        budget:=func() int64 {
            elapsed:=time.Since(start)
            if elapsed<0 {return 0}
            if elapsed>end.Sub(start) {elapsed=end.Sub(start)}
            return elapsed.Nanoseconds()*rate/8000
        }
        for time.Now().Before(end) {
            if budget()<count+size {
                ns:=(int64(count+size)*8000+rate-1)/rate
                time.Sleep(time.Until(start.Add(time.Duration(ns))))
                continue
            }
            check(c.R1ProduceDatagrams(ctx,func(limit int)(q.R1DatagramBatch,error){
                if !time.Now().Before(end) {return q.R1DatagramBatch{},nil}
                n:=min(int((budget()-count)/size),batch)
                if n<=0 {return q.R1DatagramBatch{},nil}
                if size>limit {return q.R1DatagramBatch{},fmt.Errorf("path too small: %d",limit)}
                b:=q.NewR1PackedBatch(n,size*n)
                id:=uint64(count/size)
                for range n {
                    binary.LittleEndian.PutUint64(payload[:],id)
                    binary.LittleEndian.PutUint64(payload[size-8:],^id)
                    b.AppendParts(nil,payload[:])
                    id++
                }
                count+=int64(size*n)
                return b,nil
            }))
        }
        time.Sleep(time.Until(end.Add(150*time.Millisecond)))''')
# Disable diagnostic clocks during the interval; retain counters and
# independently verified packet identifiers. Do not require a multi-packet
# vector call at a deliberately low rate (one packet can be correct).
q=Path('after/box/.r1-deps/quic-go')
edit(q/'lab_meter.go','labstage.Enabled.Store(true)','labstage.Enabled.Store(false)')
edit(q/'internal/handshake/lab_meter.go','return labEnabled.Load() && rand.Uint32()&127 == 0','return false && labEnabled.Load() && rand.Uint32()&127 == 0')
# vaes.py is copied into its own directory only for this build; keep
# relative imports by running a disposable copy beside the original.
edit('ci/nq/vaes.py','suite != 0x1301 || labVAESSamples.Load()==0','suite != 0x1301')

c=Path("out/meter-peer.c")
edit(c,'alarm(9);','alarm(25);')
edit(c,'uint64_t start=strtoull(argv[5],NULL,10),end=start+3000000000ULL;', '''uint64_t seconds=strtoull(getenv("NQ_LAB_SECONDS"),NULL,10);
 uint64_t rate_mbps=strtoull(getenv("NQ_LAB_MBPS"),NULL,10);
 REQUIRE(seconds>=1 && seconds<=20 && rate_mbps>=1 && rate_mbps<=100000);
 uint64_t start=strtoull(argv[5],NULL,10),end=start+seconds*1000000000ULL;''')
edit(c,'''int fd=socket(AF_INET,SOCK_DGRAM,0);REQUIRE(fd>=0);
 struct sockaddr_in local={.sin_family=AF_INET,.sin_port=htons(47811)},peer=local;
 local.sin_addr.s_addr=inet_addr(lab_server?"10.202.0.2":"10.202.0.1");
 peer.sin_addr.s_addr=inet_addr(lab_server?"10.202.0.1":"10.202.0.2");''','''int v6=!strcmp(getenv("NQ_LAB_FAMILY"),"6");
 int fd=socket(v6?AF_INET6:AF_INET,SOCK_DGRAM,0);REQUIRE(fd>=0);
 struct sockaddr_storage local={0},peer={0};
 socklen_t addrlen;
 if(v6){
   struct sockaddr_in6 *l=(void*)&local,*r=(void*)&peer;
   l->sin6_family=r->sin6_family=AF_INET6;
   l->sin6_port=r->sin6_port=htons(47811);
   REQUIRE(inet_pton(AF_INET6,lab_server?"fd00:202::2":"fd00:202::1",&l->sin6_addr)==1);
   REQUIRE(inet_pton(AF_INET6,lab_server?"fd00:202::1":"fd00:202::2",&r->sin6_addr)==1);
   addrlen=sizeof(*l);
 }else{
   struct sockaddr_in *l=(void*)&local,*r=(void*)&peer;
   l->sin_family=r->sin_family=AF_INET;
   l->sin_port=r->sin_port=htons(47811);
   l->sin_addr.s_addr=inet_addr(lab_server?"10.202.0.2":"10.202.0.1");
   r->sin_addr.s_addr=inet_addr(lab_server?"10.202.0.1":"10.202.0.2");
   addrlen=sizeof(*l);
 }''')
edit(c,'(void*)&local,sizeof(local)','(void*)&local,addrlen')
edit(c,'(void*)&peer,sizeof(peer)','(void*)&peer,addrlen')
edit(c,'mq_new(fd,argv[6],"lab.test","h3",1)','mq_new(fd,argv[6],"lab.test","h3",0)')
edit(c,'''const char *rate=getenv("R1_LAB_GBPS");
 const int paced=tx && rate && !strcmp(rate,"15");
 nq_begin(); double cpu=cpu_time(); lab_enabled=1;''','double cpu=cpu_time();')
edit(c,'''uint64_t budget=UINT64_MAX;
   if(paced){
     uint64_t now=mq_now();
     if(now>=end)break;
     budget=(now-start)*15/8;
     if(budget<bytes+(stream?32768:1100) && !p->pending_packet &&
        (stream ? p->streams->tx_len==p->streams->tx_sent : !p->tx_dhead)){
       struct timespec pause={0,15000};
       nanosleep(&pause,NULL);
     }
   }''','''uint64_t now=mq_now();
   uint64_t budget=((now<end?now:end)-start)*rate_mbps/8000;''')
edit(c,'REQUIRE(mq_step(p,tx?0:1)>=0);','''int wait=1;
   if(tx && budget>=bytes+1100)wait=0;
   REQUIRE(mq_step(p,wait)>=0);''')
edit(c,'cpu=cpu_time()-cpu; nq_end(argv[4],argv[2]); lab_finish(p->ssl);','''if(tx)while(mq_now()<end+150000000ULL)REQUIRE(mq_step(p,1)>=0);
 cpu=cpu_time()-cpu;
 printf("CIPHER 0x%04x\\n",(unsigned)SSL_CIPHER_get_protocol_id(SSL_get_current_cipher(p->ssl)));''')
# Trace must not sample CPU PCs or per-stage timers in these probes.
