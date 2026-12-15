#!/usr/bin/env python3
"""Chrome Initial layout, original split/chaos rules, existing owner and ledger."""
from pathlib import Path
import subprocess as sp
import sys
root=Path(sys.argv[1]).resolve();M=root/'modules/mirzaquic-purego';T=M/'transport';ci=Path(__file__).resolve().parent
F={}
def get(p):return F[p] if p in F else p.read_text()
def replace(p,a,b,n=1):
 s=get(p);assert s.count(a)==n,(str(p),a,s.count(a),n);F[p]=s.replace(a,b)
# The ordinary recovery and BBR feedback remain unchanged. Set only the first
# Initial number on an unused client recovery object. Reject ACK of unsent PN 0.
p=M/'recovery/recovery.go'
replace(p,'type Recovery struct {','type Recovery struct {\n chromeInitialStartsOne bool')
a='''\tit := a.Iterator()
\tfor {
\t\t_, ok, e := it.Next()
\t\tif e != nil {
\t\t\treturn out, e
\t\t}
\t\tif !ok {
\t\t\tbreak
\t\t}
\t}'''
replace(p,a,a.replace('_, ok, e :=','rg, ok, e :=').replace('\t\t\tbreak\n\t\t}', '\t\t\tbreak\n\t\t}\n if sp==Initial&&r.chromeInitialStartsOne&&rg.Smallest==0{return out,ErrState}'))
F[p]=get(p)+'''
// InitChromeInitial is called once before any packet is sent by this owner.
func(r *Recovery) InitChromeInitial()error{
 if r.chromeInitialStartsOne||r.Flight!=0{return ErrState}
 for i:=range r.spaces{s:=&r.spaces[i];if s.next!=0||s.discarded||len(s.entries)!=0{return ErrState}}
 r.chromeInitialStartsOne=true;r.spaces[Initial].next=1;return nil
}
// Original Chrome width rule for Initial only; no new congestion policy.
func(r *Recovery) ChromeInitialPNWidth(cwnd,payload uint64)int{
 s:=&r.spaces[Initial];delta:=s.next+1
 if s.hasAck&&s.next>s.largestAck{delta=s.next-s.largestAck}
 if payload>0{delta=max(delta,cwnd/payload)}
 if delta<64{return 1};if delta<16384{return 2};return 4
}
'''
p=T/'establish_linux.go'
replace(p,'\th.s = s',''' if h.cfg.ChromeParrot {
  if err=e.rec.InitChromeInitial();err!=nil{return err}
  s.chromeInitial=true
 }
\th.s = s''')
p=T/'send_linux.go'
replace(p,'type Sender struct {','''type Sender struct {
 chromeInitial bool
 chromeTailStart,chromeHelloEnd uint64''')
replace(p,'\ts.pmtu.event(s.mtu, ev)\n\tf := ev.Packet.Frame','''\ts.pmtu.event(s.mtu, ev)
 if ev.Space==recovery.Initial&&ev.Packet.Frame.Kind==refChromeCrypto{s.notifyChromeFirst(ev);return}
\tf := ev.Packet.Frame''')
# Width uses the same next-number snapshot for planning and sealing the batch.
replace(p,'wire.AppendHeader(buf[:0], kind, s.remote, scid, nil, 0, 4, mtu)','wire.AppendHeader(buf[:0], kind, s.remote, scid, nil, 0, s.initialPNWidth(sp), mtu)')
replace(p,'wire.AppendHeader(buf[:0], kind, s.remote, scid, nil, 0, 4, n)','wire.AppendHeader(buf[:0], kind, s.remote, scid, nil, 0, s.initialPNWidth(sp), n)')
replace(p,'wire.AppendHeader(buf[:0], kind, s.remote, scid, nil, 0, 4, plain)','wire.AppendHeader(buf[:0], kind, s.remote, scid, nil, 0, s.initialPNWidth(sp), plain)')
replace(p,'func (s *Sender) packetAtRange(sp recovery.Space, pn uint64, b []byte, frame wire.Frame, ack, prefix []byte, mtu int, pad bool, tx *stream.TX, length int) (Datagram, error) {','func (s *Sender) packetAtRange(sp recovery.Space, pn uint64, b []byte, frame wire.Frame, ack, prefix []byte, mtu int, pad bool, tx *stream.TX, length int, tailFrames ...wire.Frame) (Datagram, error) {')
replace(p,'\tplain := n\n\tif pad {',''' var tail wire.Frame
 if len(tailFrames)!=0{
  if tx!=nil||len(tailFrames)!=1||!s.chromeInitial||sp!=recovery.Initial||frame.Type!=wire.FrameCrypto||tailFrames[0].Type!=wire.FrameCrypto||len(ack)!=0||len(prefix)!=0||!pad{return d,wire.ErrInvalid}
  tail=tailFrames[0];n+=framePlainLen(tail)
 }
\tplain := n
\tif pad {''')
replace(p,'wire.AppendHeader(b[:0], kind, s.remote, scid, nil, pn, 4, plain)','wire.AppendHeader(b[:0], kind, s.remote, scid, nil, pn, s.initialPNWidth(sp), plain)')
replace(p,'\tb, off, err := wire.AppendHeader(b[:0], kind, s.remote, scid, nil, pn, s.initialPNWidth(sp), plain)',''' chaos:=tx==nil&&sp==recovery.Initial&&s.chromeInitial&&frame.Type==wire.FrameCrypto&&len(ack)==0&&len(prefix)==0&&(plain>n||len(tailFrames)>0)
\tb, off, err := wire.AppendHeader(b[:0], kind, s.remote, scid, nil, pn, s.initialPNWidth(sp), plain)''')
replace(p,'\t} else if len(ack) > 0 {\n\t\tb = append(b, ack...)',''' }else if chaos{
  b,err=appendChromeChaos(b,frame,tail,plain-n)
  if err!=nil{return d,err}
 }else if len(ack)>0{
  b=append(b,ack...)''')
replace(p,'\tif padding > 0 {\n\t\tb = b[:len(b)+padding]','\tif padding > 0 && !chaos {\n\t\tb = b[:len(b)+padding]')
a='''\tretry := len(t.retry) > 0
\tstart, end, fin := t.fresh, t.tx.Sent(), t.tx.FINPending() && !t.finSent'''
replace(p,a,''' if sp==recovery.Initial&&kind==refCrypto&&s.chromeInitial{
  if handled,out,e:=s.flushChromeFirst(now,t,pn);handled{return out,e}
  s.skipChromeTail(sp,t)
 }
'''+a)
replace(p,'\t\tstart, end, fin = r.start, r.end, r.fin && t.tx.FINPending()\n\t}','''\t\tstart, end, fin = r.start, r.end, r.fin && t.tx.FINPending()
 }else if sp==recovery.Initial&&s.chromeHelloEnd!=0&&start<s.chromeTailStart{
  end=min(end,s.chromeTailStart)
 }''')
replace(p,'\t\t\ts.advanceFresh(t, end, kind)\n\t\t}\n\t\treturn SendResult{}, nil','\t\t\ts.advanceFresh(t, end, kind)\n s.skipChromeTail(sp,t)\n\t\t}\n\t\treturn SendResult{}, nil')
replace(p,'\t\t\ts.advanceFresh(t, next, kind)\n\t\t\tif f.FIN {','\t\t\ts.advanceFresh(t, next, kind)\n s.skipChromeTail(sp,t)\n\t\t\tif f.FIN {')
replace(p,'\t\tr := p.Frame\n\t\tif r.Kind == refControl {','''\t\tr := p.Frame
 if sp==recovery.Initial&&r.Kind==refChromeCrypto{
  var err error;r,err=s.chromeProbeRef(r);if err!=nil{return SendResult{},err}
 }
\t\tif r.Kind == refControl {''')
# New code has upstream attribution and license. No extra module dependency.
p=T/'chrome_initial_linux.go';assert not p.exists()
s=(ci/'chrome-initial.go.src').read_text();license=(ci/'chrome-parrot-LICENSE').read_text();F[p]=s.replace('package transport\n','package transport\n\n/*\n'+license+'\n*/\n',1)
p=T/'chrome_initial_test.go';assert not p.exists();F[p]=(ci/'chrome-initial-test.go.src').read_text()
for p,s in F.items():p.write_text(s)
sp.check_call(['gofmt','-w',*map(str,F)])
print('MIRZA_CHROME_INITIAL_LAYOUT=APPLIED',len(F),flush=True)
