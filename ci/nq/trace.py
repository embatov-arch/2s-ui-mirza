"""Instrument only the two disposable DATAGRAM probes on the runner."""
import os
from pathlib import Path

q = Path('after/box/.r1-deps/quic-go')
native = Path('native/modules/mirzaquic/transport')
out = Path('out')


def edit(path, old, new):
    s = path.read_text()
    if s.count(old) != 1:
        raise ValueError(f'{path}: expected one occurrence of {old!r}')
    path.write_text(s.replace(old, new))


def stage_import(path):
    edit(path, 'import (', 'import (\n "github.com/sagernet/quic-go/internal/labstage"')


def around(path, stmt, stage, units='1', mask=127):
    edit(path, stmt, f'tick{stage}:=labstage.Start({mask})\n{stmt}\nlabstage.End(labstage.{stage},tick{stage},{units})')


stage = q/'internal/labstage'
stage.mkdir()
template = Path('ci/nq/stage.go.in').read_text()
names = dict(Pack='pack_single', Aggregate='pack_aggregate', Sent='sent_record',
             Ack='ack_process', Track='ack_track', Dispatch='datagram_dispatch',
             Large='handle_large', Small='handle_small', Unpack='unpack_inclusive',
             Submit='enqueue', Wait='queue_full_wait', Write='udp_write',
             Read='readbatch_wait', Push='rx_push', Take='rx_take_including_poll', Verify='verify_delivery', Poll='recvmmsg_ready',
             SealVector='seal_vector', OpenVector='open_vector', PrepareRX='prepare_rx_inclusive', Produce='produce_batch')
# Reuse the same sampling and atomic counters, without cgo-specific fields.
code = template[:template.index('var Native=')].replace('"os"', '')
code += 'var Enabled atomic.Bool\nconst (\n'+ '\n'.join(names).replace('Pack','Pack=iota') + '\nStageCount\n)\n'
code += 'var names=[StageCount]string{' + ','.join('"'+v+'"' for v in names.values()) + '}\n'
code += template[template.index('type sample '):template.index('var groups')]
code += template[template.index('func Start('):template.index('    fmt.Printf("BATCH')]+'}\n'
(stage/'lab_stage.go').write_text(code)
bridge = q/'lab_meter.go'
edit(bridge, 'package quic', '''package quic
import "time"
import "github.com/sagernet/quic-go/internal/labstage"''')
edit(bridge,'handshake.LabStart()', 'handshake.LabStart();labstage.Enabled.Store(true)')
edit(bridge,'handshake.LabFinish(s)', '''labstage.Report();handshake.LabFinish(s) }
func LabVerifyStart() time.Time {return labstage.Start(15)}
func LabVerifyEnd(t time.Time,n int){labstage.End(labstage.Verify,t,n)''')

c = q/'connection.go'
stage_import(c)
around(c, 'size, err := c.appendOneShortHeaderPacket(buf, maxSize, ecn, now)', 'Pack')
fill = 'nextECN, dontSendMore, err = c.nqFill(buf, &series, maxSize, extra, ecn, now)'
edit(c, fill, 'nqBefore:=series.count\n'+fill)
around(c, fill, 'Aggregate', 'series.count-nqBefore', 15)
s = c.read_text()
a = s.index('c.sentPacketHandler.SentPacket(', s.index('largestAcked :=', s.index('func (c *Conn) registerPackedShortHeaderPacket(')))
b = s.index('c.connIDManager.SentPacket()', a)
around(c, s[a:b].rstrip(), 'Sent')
around(c, 'acked1RTTPacket, err := c.sentPacketHandler.ReceivedAck(frame, encLevel, c.lastPacketReceivedTime)', 'Ack')
received = 'c.receivedPacketHandler.ReceivedPacket(pn, ecn, protocol.Encryption1RTT, rcvTime, isAckEliciting)'
edit(c, 'if err := '+received+'; err != nil {', 'trackErr:='+received+'\nif err:=trackErr; err!=nil {')
around(c, 'trackErr:='+received, 'Track')
around(c, 'handleErr = c.handleDatagramFrame(datagramFrame)', 'Dispatch')
around(c, 'pn, pnLen, keyPhase, data, err := c.unpacker.UnpackShortHeader(p.rcvTime, p.data)', 'Unpack')
around(c, 'count = c.receivedPackets.r1Take(items[:width])', 'Take','count',15)
handle = 'processed, err := c.handleOnePacket(p, datagramPayloadChecksum, path)'
edit(c,handle,'''stageID:=labstage.Small
if len(p.data)>=1000 {stageID=labstage.Large}
handleStart:=labstage.Start(127)
'''+handle+'''
labstage.End(stageID,handleStart,1)''')

ingress = q/'r1_ingress.go'
stage_import(ingress)
around(ingress,'h.r1QueueGroup(group[:n])','Push','n',15)
queue = q/'r1_queue.go'
stage_import(queue)
# Count ownership handoffs only in the instrumented build.
edit(queue,'type r1SendWindow struct {','''var labLists,labBatches,labWaits atomic.Uint64
var labSeparate,labHeld,labRearmed atomic.Uint64
var labPull,labYield atomic.Uint64
func LabProducerCounts()(uint64,uint64){return labPull.Load(),labYield.Load()}
func LabTXCounts()(uint64,uint64,uint64) {
    return labLists.Load(),labBatches.Load(),labWaits.Load()
}
func LabSourceCounts()(uint64,uint64,uint64) {
    return labSeparate.Load(),labHeld.Load(),labRearmed.Load()
}
type r1SendWindow struct {
    labSources uint64
''')
producer=q/'nq_producer.go'
stage_import(producer)
around(producer,'b, err := p.batch()', 'Produce','b.Len()',15)
edit(producer,'q.resume = true','if !q.resume {labYield.Add(1)}\nq.resume = true')
edit(producer,'if b.block != nil {','labPull.Add(uint64(b.Len()))\nif b.block != nil {')
edit(q/'nq_aggregate.go','return b.data[off:end:end]','''q.labSources++
    return b.data[off:end:end]''')
edit(queue,'q.packing = false','''q.packing = false
    if q.labSources>0 {labSeparate.Add(q.labSources);q.labSources=0}''')
edit(queue,'notify = !q.pulling','''notify = !q.pulling
    if !notify {labHeld.Add(1)}''')
edit(queue,'if pending {','if pending {\n labRearmed.Add(1)')
edit(queue,'q.active = q.ready','''labLists.Add(1)
    labBatches.Add((q.written-q.released)/maxDatagramSendQueueLen)
    q.active = q.ready''')
ret = 'return c.datagramQueue.addR1(ctx, batch, c.R1DatagramLimit)'
edit(queue,ret,'''tick:=labstage.Start(15)
    smaller,err:=c.datagramQueue.addR1(ctx,batch,c.R1DatagramLimit)
    labstage.End(labstage.Submit,tick,len(batch.frames))
    return smaller,err''')
wait = '// Commit signals under sendMx.'
edit(queue,wait,'waitTick:=labstage.Start(15)\n'+wait)
edit(queue,'waited = true','waited = true\n labWaits.Add(1)\n labstage.End(labstage.Wait,waitTick,1)')
sock = q/'internal/udp/conn_oob.go'
stage_import(sock)
around(sock,'n, err := c.batchConn.ReadBatch(c.messages, 0)','Read','n',15)
edit(sock,'type oobConn struct {','''var LabPoll,LabPollHits atomic.Uint64
type oobConn struct {''')
with (q/'r1_codec.go').open('a') as f:
    f.write('\nfunc LabPollCounts()(uint64,uint64){return udp.LabPoll.Load(),udp.LabPollHits.Load()}\n')
edit(sock,'return c.batchConn.ReadBatch(c.messages, unix.MSG_DONTWAIT)','''tick:=labstage.Start(15)
    n,err:=c.batchConn.ReadBatch(c.messages,unix.MSG_DONTWAIT)
    LabPoll.Add(1)
    if n>0 {LabPollHits.Add(1)}
    labstage.End(labstage.Poll,tick,n)
    return n,err''')
edit(sock,'var sendErr error\n\t\tif direct {','''var sendErr error
    tickWrite:=labstage.Start(15)
    if !tickWrite.IsZero() {
        segments:=1
        if segmentSize>0 {segments=(len(b)+segmentSize-1)/segmentSize}
        defer labstage.End(labstage.Write,tickWrite,segments)
    }
    if direct {''')

main = out/'meter-main.go'
# Supply a complete initialized payload like the native probe. Both engines
# take one owned copy of each submitted datagram.
driver=main.read_text()
a=driver.index('for time.Now().Before(end) {')
b=driver.index('\n\t} else {',a)
edit(main,driver[a:b],'''var payload [size]byte
        check(c.R1ProduceDatagrams(ctx,func(limit int)(q.R1DatagramBatch,error){
            if !time.Now().Before(end) {return q.R1DatagramBatch{},nil}
            if size>limit {return q.R1DatagramBatch{},fmt.Errorf("path too small: %d",limit)}
            b:=q.NewR1PackedBatch(batch,size*batch)
            id:=uint64(count/size)
            for range batch {
                binary.LittleEndian.PutUint64(payload[:],id)
                binary.LittleEndian.PutUint64(payload[size-8:],^id)
                b.AppendParts(nil,payload[:])
                id++
            }
            count+=size*batch
            return b,nil
        }))''')
# One client and one server per namespace pair in this lab. Normal
# multi-peer listeners retain the transport dispatcher.
edit(main,'l,e := q.Listen(pc,t,config)','''tr:=&q.Transport{Conn:pc,NQDedicated:true}
        l,e := tr.Listen(t,config)''')
edit(main, 'g0,r0,o0,i0 := q.LabCounts()', '''g0,r0,o0,i0 := q.LabCounts()
    pull0,yield0:=q.LabProducerCounts()
    src0,held0,rearmed0:=q.LabSourceCounts()
    lists0,batches0,waits0:=q.LabTXCounts()
    writes0:=q.LabDirectCounts()
    poll0,hit0:=q.LabPollCounts()
    turn0,loop0,miss0,redirect0:=q.NQSocketCounts()
    cid0,backlog0,extra0:=q.NQReceiveCounts()
    direct0,single0:=q.NQGROPackets(),q.NQDirectSingles()''')
edit(main, 'gs,gr,out,in:=q.LabCounts()', r'''gs,gr,out,in:=q.LabCounts()
    pulled,yields:=q.LabProducerCounts()
    sources,held,rearmed:=q.LabSourceCounts()
    lists,batches,waits:=q.LabTXCounts()
    polls,hits:=q.LabPollCounts()
    turns,packets,misses,redirects:=q.NQSocketCounts()
    cidBatches,behind,extraRX:=q.NQReceiveCounts()
    fmt.Printf("SOCKET turns=%d loop_packets=%d empty_or_error=%d redirects=%d polls=%d hits=%d lists=%d batches=%d waits=%d inline_gso=%d cid_batches=%d backlog_handoffs=%d extra_rx=%d ingress_drops=%d separate_src=%d held_wakes=%d rearmed=%d loop_tx=%d tx_yields=%d\n",turns-turn0,packets-loop0,misses-miss0,redirects-redirect0,polls-poll0,hits-hit0,lists-lists0,batches-batches0,waits-waits0,q.LabDirectCounts()-writes0,cidBatches-cid0,behind-backlog0,extraRX-extra0,q.R1IngressDrops()-iDrops,sources-src0,held-held0,rearmed-rearmed0,pulled-pull0,yields-yield0)
    direct,singles:=q.NQGROPackets()-direct0,q.NQDirectSingles()-single0
    if !tx {
        fmt.Printf("NQPATH gro_packets=%d direct_singles=%d received_unique=%d\n",direct,singles,count/size)
    }''')
edit(main, '"runtime"', '"runtime"\n "runtime/pprof"')
edit(main, 'frames:=v.Frames','frames:=v.Frames\n verifyStart:=q.LabVerifyStart()')
edit(main, 'deliveries.Add(1)','deliveries.Add(1)\n q.LabVerifyEnd(verifyStart,len(frames))')
edit(main, 'time.Sleep(time.Until(start))', '''profile,e:=os.Create("NQ-"+os.Args[4]+"-"+os.Args[2]+".pprof")
    check(e)
    check(pprof.StartCPUProfile(profile))
    var before,after syscall.Rusage
    time.Sleep(time.Until(start))
    check(syscall.Getrusage(syscall.RUSAGE_SELF,&before))''')
finish = 'cpuEnd,allocEnd,objectsEnd:=usage()'
edit(main, finish, finish+r'''
    check(syscall.Getrusage(syscall.RUSAGE_SELF,&after))
    fmt.Printf("USAGE user_us=%d system_us=%d voluntary=%d involuntary=%d\n",
        (after.Utime.Nano()-before.Utime.Nano())/1000,(after.Stime.Nano()-before.Stime.Nano())/1000,
        after.Nvcsw-before.Nvcsw,after.Nivcsw-before.Nivcsw)''')
edit(main, 'time.Sleep(time.Second)', 'pprof.StopCPUProfile();check(profile.Close());time.Sleep(time.Second)')

engine = native/'engine.c'
edit(engine,'#include "lab_meter.h"', '#include "lab_meter.h"\n'+Path('ci/nq/trace.h').read_text())


def measure(path, stmt, index, units='1'):
    edit(path, stmt, f'unsigned long long nq_t{index}=nq_tick();\n{stmt}\nnq_tock({index},nq_t{index},{units});')


measure(engine, '''n=ngtcp2_conn_write_aggregate_pkt2(p->conn,&ps.path,&pi,
            p->packet,cap,&segment,write_one,MQ_BATCH,now);''',4,'n>0 ? (segment ? (int)((n+segment-1)/segment) : 1) : 0')
measure(engine,'ssize_t n=sendmsg(p->fd,&m,MSG_DONTWAIT);',5,'n>0 ? (int)((remain+seg-1)/seg) : 0')
recv = 'ssize_t n=recvmsg(p->fd,&m,MSG_DONTWAIT);'
edit(engine, recv, 'unsigned long long nq_read=nq_tick();\n'+recv+'\nnq_tock(n>0?6:7,nq_read,1);')
measure(engine,'if(poll(&fd,1,wait_ms)<0 && errno!=EINTR)goto fail;',8)
read = 'rv=ngtcp2_conn_read_pkt(p->conn,&p->path,&pi,p->input+off,len,mq_now());'
edit(engine,read,'unsigned long long nq_handle=nq_tick();\n'+read+'\nnq_tock(len>=1000?9:10,nq_handle,1);')
peer = out/'meter-peer.c'
measure(peer,'int ok=mq_send_datagram(p,data,1100);',11)
edit(peer,'uint64_t id,tail;', 'unsigned long long verify_start=nq_tick(); uint64_t id,tail;')
edit(peer,'deliveries++;', 'deliveries++; nq_tock(12,verify_start,1);')
edit(peer,'double cpu=cpu_time(); lab_enabled=1;', 'nq_begin(); double cpu=cpu_time(); lab_enabled=1;')
edit(peer,'cpu=cpu_time()-cpu; lab_finish(p->ssl);','cpu=cpu_time()-cpu; nq_end(argv[4],argv[2]); lab_finish(p->ssl);')
edit(out/'run.py','if line.startswith(("CIPHER ","METER ")):','''if line.startswith(("STAGE ","USAGE ","NQPATH ","SOCKET ")):
                        print(prefix,line,flush=True)
                    if line.startswith(("CIPHER ","METER ")):''')

# The rate-limited lab disables the sampling profilers. Take two rusage
# snapshots like the Go endpoint and count registrations independently of
# how many callbacks or DATAGRAMs were handled in a single send turn.
if os.getenv('NQ_LOW')=='1':
    edit(peer,'#include <inttypes.h>', '#include <inttypes.h>\n#include <sys/resource.h>')
    anchor='const char *rate=getenv("R1_LAB_GBPS");'
    edit(peer,anchor,'''struct rusage low0,low1;
 REQUIRE(getrusage(RUSAGE_SELF,&low0)==0);
 '''+anchor)
    edit(peer,'if(seen) {',r'''REQUIRE(getrusage(RUSAGE_SELF,&low1)==0);
 printf("USAGE user_us=%lld system_us=%lld voluntary=%lld involuntary=%lld\n",
    (long long)(low1.ru_utime.tv_sec-low0.ru_utime.tv_sec)*1000000+low1.ru_utime.tv_usec-low0.ru_utime.tv_usec,
    (long long)(low1.ru_stime.tv_sec-low0.ru_stime.tv_sec)*1000000+low1.ru_stime.tv_usec-low0.ru_stime.tv_usec,
    (long long)(low1.ru_nvcsw-low0.ru_nvcsw),(long long)(low1.ru_nivcsw-low0.ru_nivcsw));
 if(seen) {''')
    edit(queue,'type r1SendWindow struct {','''var labRegistrations atomic.Uint64
func LabRegistrations() uint64 {return labRegistrations.Load()}
type r1SendWindow struct {''')
    edit(producer,'q.source.Store(p)','labRegistrations.Add(1)\nq.source.Store(p)')
    edit(main,'g0,r0,o0,i0 := q.LabCounts()', 'reg0:=q.LabRegistrations()\n    g0,r0,o0,i0 := q.LabCounts()')
    edit(main,'gs,gr,out,in:=q.LabCounts()',r'''fmt.Printf("REGISTRATIONS %d\n",q.LabRegistrations()-reg0)
    gs,gr,out,in:=q.LabCounts()''')
