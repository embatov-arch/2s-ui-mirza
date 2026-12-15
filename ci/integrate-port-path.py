#!/usr/bin/env python3
"""Experimental explicit same-IP QUIC port validation; no automatic hopping."""
from pathlib import Path
import subprocess as sp
import sys
T=Path(sys.argv[1]).resolve()/'modules/mirzaquic-purego/transport'
ci=Path(__file__).resolve().parent
F={}
def get(p):return F[p] if p in F else p.read_text()
def replace(p,a,b,n=1):
 s=get(p);assert s.count(a)==n,(str(p),a,s.count(a),n);F[p]=s.replace(a,b)
# Existing control-frame queue. A PATH_RESPONSE is sent once, on its exact
# receive path; unlike MAX_DATA it is not retransmitted on ACK loss.
p=T/'control_linux.go'
replace(p,'import (\n','import (\n "net/netip"\n')
replace(p,'type controlFrame struct {','type controlFrame struct {\n pathPeer netip.AddrPort\n pathSize int')
replace(p,'controlFrame{f, s.controlGen, true}','controlFrame{frame:f,generation:s.controlGen,pending:true}')
replace(p,'func (s *Sender) flushControl(now time.Duration, key controlKey, c controlFrame, probe bool) (SendResult, error) {','''func (s *Sender) flushControl(now time.Duration, key controlKey, c controlFrame, probe bool) (SendResult, error) {
 if c.frame.Type==wire.FramePathResponse {
  out,e:=s.sendPortFrameWithPing(now,c.pathPeer,c.frame,c.pathSize,false,probe)
  if out.Accepted==1{delete(s.controls,key)}
  return out,e
 }
''')
F[p]=get(p)+'''
func(s *Sender) queuePortResponseAt(peer netip.AddrPort,token []byte,size int)error{
 if len(token)!=8||!peer.IsValid()||size<s.plannedSize(recovery.Application,9)||size>basePayload{return wire.ErrInvalid}
 if s.controlGen==wire.MaxVarint{return wire.ErrInvalid}
 if s.controls==nil{s.controls=make(map[controlKey]controlFrame)}
 s.controlGen++
 // Only the eight-byte borrowed challenge must survive the receive slab.
 // A unique key prevents a later challenge from overwriting an earlier one.
 key:=controlKey{wire.FramePathResponse,s.controlGen}
 s.controls[key]=controlFrame{pathPeer:peer,pathSize:size,frame:wire.Frame{Type:wire.FramePathResponse,Data:append([]byte(nil),token...)},generation:s.controlGen,pending:true}
 return nil
}
'''
# No frame effects on a new path until AEAD authentication and matching path
# response. Probe-only packets can be processed without moving the path.
p=T/'receive_linux.go'
a='func (r *Receiver) datagramECN(data []byte, ecn uint8, now time.Duration, confirmed, validated bool, notify recovery.Notify, handle FrameHandler) (int, error) {'
replace(p,a,a+'''
 return r.datagramECNPort(data,ecn,now,confirmed,validated,notify,handle,nil,nil,nil,nil)
}
func (r *Receiver) datagramECNPort(data []byte, ecn uint8, now time.Duration, confirmed, validated bool, notify recovery.Notify, handle FrameHandler, path *portPathState, aliasACK *portAliasACKProof, observe func(recovery.Space,uint64,int64)bool, after func(recovery.Space,uint64,bool)) (int,error) {''')
replace(p,'\t\tif r.onAuthenticated != nil {','''  if observe!=nil&&!observe(sp,pn,a.Largest()){continue}
  if path!=nil {
   if sp!=recovery.Application{continue}
   onlyProbe,matched,valid:=true,false,true
   for p:=plain;len(p)>0;{
    f,n,e:=wire.ParseFrame(p)
    if e!=nil||n<=0||!r.legal(sp,f,n){valid=false;break}
    switch f.Type{
    case wire.FramePadding,wire.FramePathChallenge:
     case wire.FrameAck,wire.FrameAckECN:
      if aliasACK!=nil&&aliasACK.covers(f.Ack){matched=true}
    case wire.FramePathResponse:
     if _,ok:=path.matchProbe(f.Data);ok{matched=true}
    default:onlyProbe=false
    }
    p=p[n:]
   }
   if !valid||(!onlyProbe&&!matched){continue}
  }
\t\tif r.onAuthenticated != nil {''')
# Notify the same-IP server path state only after the entire packet was
# authenticated, parsed, dispatched and recorded by the existing ACK tracker.
replace(p,'\t\teliciting := false','\t\teliciting := false\n nonProbing:=false')
replace(p,'\t\t\teliciting = eliciting || f.AckEliciting()','''  if after!=nil&&sp==recovery.Application{
   switch f.Type{case wire.FramePadding,wire.FramePathChallenge,wire.FramePathResponse,wire.FrameNewConnectionID:default:nonProbing=true}
  }
\t\t\teliciting = eliciting || f.AckEliciting()''')
replace(p,'\t\tcount++','\t\tif after!=nil{after(sp,pn,nonProbing)}\n\t\tcount++')
# Mark the ACK proof only AFTER the normal authenticated ACK/recovery check.
replace(p,'\t\t\tcase f.Type == wire.FrameCrypto && r.driver != nil:', '''    if e==nil&&aliasACK!=nil&&sp==recovery.Application&&aliasACK.covers(f.Ack){aliasACK.matched=true}
\t\t\tcase f.Type == wire.FrameCrypto && r.driver != nil:''')
# Preserve the old single-peer fast path, extend only when an explicit
# candidate or a recently validated previous port exists.
p=T/'session_linux.go'
replace(p,'type Session struct {','type Session struct {\n portPath portPathState')
replace(p,'case f.Type == wire.FrameNewToken && !q.server:','''case f.Type==wire.FramePathChallenge||f.Type==wire.FramePathResponse:
  return q.handlePortFrame(q.s.peer,f,q.lastActivity)
 case f.Type == wire.FrameNewToken && !q.server:''')
replace(p,'\tn, e := q.s.r.Receive(now, true, true, func(p netbatch.Packet) bool { return p.Peer == q.s.peer }, q.s.Notify, q.Handle)',''' if q.serverPortRebind||q.portPath.candidate.IsValid()||q.portPath.previous.IsValid() {
  total:=0;var fatal error
  _,ioErr:=q.s.e.Receive(func(p netbatch.Packet){if fatal==nil{var n int;n,fatal=q.receivePacket(p,now);total+=n}})
  if fatal!=nil{return total,fatal};return total,ioErr
 }
\tn, e := q.s.r.Receive(now, true, true, func(p netbatch.Packet) bool { return p.Peer == q.s.peer }, q.s.Notify, q.Handle)''')
replace(p,'''\tif p.Peer != q.s.peer {
\t\treturn 0, nil
\t}
\tn, e := q.s.r.datagramECN(p.Data, p.ECN, now, true, true, q.s.Notify, q.Handle)''',''' if !q.acceptPortPeer(p.Peer,now){return 0,nil}
 var path *portPathState
 var observe func(recovery.Space,uint64,int64)bool
 var after func(recovery.Space,uint64,bool)
 if q.serverPortRebind{after=func(sp recovery.Space,pn uint64,nonProbing bool){q.observePortPacket(p.Peer,sp,pn,nonProbing,now)}}
 if q.serverPortRebind&&p.Peer!=q.s.peer&&p.Peer!=q.portPath.previous{
  observe=func(sp recovery.Space,pn uint64,largest int64)bool{return q.observeRebind(p.Peer,now,uint64(len(p.Data)),sp,pn,largest)}
 }
 var aliasACK *portAliasACKProof
 var proof portAliasACKProof
 if !q.serverPortRebind&&q.portPath.sent&&p.Peer==q.portPath.candidate{
  if !q.portPath.immediate{path=&q.portPath}
  if q.portHop.settings!=nil&&q.portHop.settings.has(p.Peer.Port()){
   proof.path=&q.portPath;aliasACK=&proof
  }
 }
 n,e:=q.s.r.datagramECNPort(p.Data,p.ECN,now,true,true,q.s.Notify,func(sp recovery.Space,f wire.Frame)error{
  if sp==recovery.Application&&(f.Type==wire.FramePathChallenge||f.Type==wire.FramePathResponse){return q.handlePortFrame(p.Peer,f,now)}
  return q.Handle(sp,f)
 },path,aliasACK,observe,after)
 if e==nil&&n>0&&aliasACK!=nil&&aliasACK.matched&&q.portPath.sent&&q.portPath.candidate==p.Peer&&now<q.portPath.expires{q.commitPortPath(now)}''')
a='func (q *Session) Flush(now time.Duration) (SendResult, error) {'
replace(p,a,a+'''
 if q.portPath.candidate.IsValid()&&now>=q.portPath.expires{q.clearPortCandidate()}
 if q.portPath.previous.IsValid()&&now>=q.portPath.previousUntil{q.portPath.previous=netip.AddrPort{}}
''')
# No additional timeout worker. Expiry/retry uses existing session deadline.
replace(p,'import (\n','import (\n "net/netip"\n' if '"net/netip"' not in get(p) else 'import (\n')
# Use the existing ACK and PTO scheduling rather than waiting on the old
# socket. A blocked candidate probe must not starve ordinary ACKs.
replace(p,'\ttm := q.s.e.Timer(true)',''' if q.s.e.rec.PTOCount==0{q.portHop.lastEmergencyPTO=0;q.portHop.activePTOs=0}
 if out,e:=q.flushCandidateACK(now);e!=nil||out.Accepted>0||out.Blocked==SocketBackpressure{q.observeSend();return out,e}
\ttm := q.s.e.Timer(true)''')
replace(p,'\t\t\tout, e = q.s.Probe(now, true)','''   if e:=q.advanceEmergencyPortHop(now,tm);e!=nil{return SendResult{},e}
   out,e=q.flushPortMigration(now,true)
   if out.Accepted>0{q.s.e.ProbeScheduled()}
   if e!=nil||out.Accepted>0||out.Blocked==SocketBackpressure{q.observeSend();return out,e}
\t\t\tout, e = q.s.Probe(now, true)
   if out.Accepted>0&&q.portHop.settings!=nil&&!q.portPath.immediate{q.portHop.activePTOs++}''')
replace(p,'\t\t// No extra packet queue: submit a discovery probe through the same Engine.','''  out,e=q.flushPortMigration(now,false)
  if e!=nil||out.Accepted>0||out.Blocked==SocketBackpressure{q.observeSend();return out,e}
\t\t// No extra packet queue: submit a discovery probe through the same Engine.''')
replace(p,'\tat := q.idleDeadline()',''' at:=q.idleDeadline()
 if q.portPath.candidate.IsValid(){
  at=min(at,q.portPath.expires)
  if !q.portPath.rebindMTUVerified&&blocked!=SocketBackpressure&&blocked!=CongestionWindow&&q.s.e.rec.Controller().Available(q.s.e.Flight())>=uint64(q.portProbeSize()) {
   next:=q.portPath.next
   if pace,ok:=q.s.e.pacer.Deadline();ok{next=max(next,pace)}
   at=min(at,next)
  }
 }
 if q.portPath.announce&&blocked!=SocketBackpressure&&blocked!=CongestionWindow&&q.s.e.rec.Controller().Available(q.s.e.Flight())>=basePayload{
  next:=now;if pace,ok:=q.s.e.pacer.Deadline();ok{next=max(next,pace)};at=min(at,next)
 }
''')
# CID routing must admit only the explicitly selected or previous peer;
# handshake and every other source check remain strict.
p=T/'shared_loop_linux.go'
replace(p,'if m != nil && m.peer() != p.Peer {','if m != nil && m.peer() != p.Peer && (m.q==nil||!m.q.acceptPortPeer(p.Peer,now)) {')
replace(p,'\t\t\t\t\t\tn, e := m.q.receivePacket(p, now)','\t\t\t\t\t\tcreditBefore:=m.q.portPath.rebindCredit\n\t\t\t\t\t\tn, e := m.q.receivePacket(p, now)')
replace(p,'\t\t\t\t\t\tif n > 0 {','\t\t\t\t\t\tif n > 0 || creditBefore!=m.q.portPath.rebindCredit {')
for name,src in [('port_path_linux.go','port-path.go.src'),('port_path_test.go','port-path-test.go.src')]:
 p=T/name;assert not p.exists(),p;F[p]=(ci/src).read_text()
for p,s in F.items():p.write_text(s)
sp.check_call(['gofmt','-w',*map(str,F)])
print('MIRZA_PORT_PATH_EXPERIMENT=APPLIED',len(F),flush=True)
