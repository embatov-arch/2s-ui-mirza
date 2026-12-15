#!/usr/bin/env python3
"""Consolidate native candidates after the exact pinned J3 overlays.
No alternate QUIC engine, second congestion controller or packet scheduler.
"""
from pathlib import Path
import re, subprocess as sp, sys
panel=Path.cwd().resolve(); root=Path(sys.argv[1]).resolve(); core=root/'sing-box'; mod=root/'modules/mirzaquic-purego'; quic=root/'trace-deps/sing-quic'
F={}
def get(p):return F[p] if p in F else p.read_text()
def replace(p,a,b,n=1):
 s=get(p);assert s.count(a)==n,(str(p),a,s.count(a),n);F[p]=s.replace(a,b)
def regex(p,a,b,n=1,flags=re.M):
 s,k=re.subn(a,b,get(p),flags=flags);assert k==n,(str(p),a,k,n);F[p]=s
def new(p,s):
 assert not p.exists(),p;F[p]=s
def cut(p,a,b,s):
 t=get(p);i=t.index(a);j=t.index(b,i+len(a));F[p]=t[:i]+s+t[j:]
def imp(p,line):
 if line not in get(p):replace(p,'import (\n','import (\n '+line+'\n')
def drop(p,path,name):
 s=get(p)
 if not re.search(r'\b'+re.escape(name)+r'\.',s):
  F[p]=re.sub(r'^\s*(?:\w+ )?"'+re.escape(path)+r'"\n','\n',s,flags=re.M)
T=mod/'transport'; H=core/'common/mirzaquic/h3'; MQ=core/'common/mirzaquic'; HY=core/'protocol/hysteria2'; D=core/'dns/transport/quic'; HC=core/'common/httpclient'; TU=core/'protocol/tuic'
new(T/'application_settings_linux.go',(panel/'ci/unified-application-settings.go.src').read_text())
new(T/'application_settings_test.go',(panel/'ci/unified-application-settings-test.go.src').read_text())
# Fix actual compressed-DNS corruption in the shared original TCP/DoQ helper.
p=core/'dns/transport/tcp.go'
replace(p,'buffer := buf.NewSize(3 + exMessage.Len())','''// PackBuffer needs UNCOMPRESSED capacity even when compression is enabled.
 exMessage.Compress=false
 buffer:=buf.NewSize(3+exMessage.Len())
 exMessage.Compress=true''')
replace(p,'binary.BigEndian.PutUint16(lengthBuffer, uint16(len(rawMessage)))','''if len(rawMessage)>65535{return mDNS.ErrBuf}
 // PackBuffer is allowed to return different storage. Normally the original
 // buffer is large enough; copy only when the library actually relocated it.
 if len(rawMessage)>len(buffer.FreeBytes()){return io.ErrShortBuffer}
 if len(rawMessage)>0 && &rawMessage[0]!=&buffer.FreeBytes()[0]{
  copy(buffer.FreeBytes(),rawMessage)
 }
 binary.BigEndian.PutUint16(lengthBuffer, uint16(len(rawMessage)))''')
new(core/'dns/transport/mirza_framing_test.go',(panel/'ci/unified-dns-framing-test.go.src').read_text())
# HTTP/3, DNS and Hysteria2 use a single native parameter builder.
p=H/'native_settings_linux.go'
cut(p,'func Settings(', '\n}', '''func Settings(tc *tls.Config, server bool, algo congestion.Algorithm, timeout, idle time.Duration, sw, cw, maxStreams uint64, disablePMTU bool) (transport.EstablishSettings, error) {
 if server{if maxStreams==0{maxStreams=1<<60}}else{maxStreams=0}
 return transport.NewApplicationSettings(transport.ApplicationOptions{TLS:tc,ALPN:[]string{"h3"},Algorithm:algo,Timeout:timeout,Idle:idle,StreamWindow:sw,ConnectionWindow:cw,IncomingBidi:maxStreams,IncomingUni:256,DisablePMTU:disablePMTU})''')
for path,name in [('math/rand/v2','rand'),('mirzaquic/purego/handshake','handshake'),('mirzaquic/purego/stream','stream')]:drop(p,path,name)
p=HY/'mirza_native_linux.go'
cut(p,'func nativeSettings(', '\ntype NativeService[', '''func nativeSettings(tc *tls.Config,q qtls.QUICOptions,timeout time.Duration,salamander,udpDisabled bool)(transport.EstablishSettings,error){
 idle:=q.IdleTimeout;if idle<=0{idle=hy.DefaultMaxIdleTimeout}
 sw:=q.StreamReceiveWindow;if sw==0{sw=hy.DefaultStreamReceiveWindow}
 cw:=q.ConnectionReceiveWindow;if cw==0{cw=hy.DefaultConnReceiveWindow}
 maxStreams:=uint64(1<<60);if q.MaxConcurrentStreams>0{maxStreams=uint64(q.MaxConcurrentStreams)}
 overhead:=0;if salamander{overhead=8}
 return transport.NewApplicationSettings(transport.ApplicationOptions{TLS:tc,ALPN:[]string{"h3"},Algorithm:congestion.BBRAlgorithm,Timeout:timeout,Idle:idle,StreamWindow:sw,ConnectionWindow:cw,IncomingBidi:maxStreams,IncomingUni:256,Datagram:!udpDisabled,DisablePMTU:q.DisablePathMTUDiscovery,ObfsOverhead:overhead})
}
''')
for path,name in [('math/rand/v2','rand'),('mirzaquic/purego/handshake','handshake'),('mirzaquic/purego/stream','stream')]:drop(p,path,name)
replace(p,'MaxConnections: 256,','MaxConnections: transport.ApplicationServerConnections,')
p=H/'native_server_linux.go';replace(p,'MaxConnections: 256,','MaxConnections: transport.ApplicationServerConnections,')
p=D/'native_dns_linux.go'
cut(p,'\tconst mtu = 1452','\traw, e := n.dialer.DialContext', ''' var uni uint64;if n.alpn=="h3"{uni=256}
 cfg,e:=mq.NewApplicationSettings(mq.ApplicationOptions{TLS:tc,ALPN:[]string{n.alpn},Algorithm:congestion.BBRAlgorithm,Timeout:timeout,IncomingUni:uni})
 if e!=nil{return nil,e}
''')
for path,name in [('math/rand/v2','rand'),('mirzaquic/purego/handshake','handshake'),('mirzaquic/purego/stream','stream')]:drop(p,path,name)
# Restore TUIC panel and standalone inbound settings rather than discarding
# the original option fields. Keepalive/initial packet size are rejected if
# requested and unsupported; never silently ignore a requested option.
p=TU/'mirza_native_server.go'
imp(p,'"github.com/sagernet/sing-box/option"');imp(p,'"github.com/sagernet/sing/common/canceler"')
regex(p,r'(type MirzaNativeService\[U comparable\] struct \{)',r'\1\n options option.TUICInboundOptions')
regex(p,r'(timeout time.Duration, early bool)(\) \(\*MirzaNativeService\[U\], error\) \{)',r'\1, options option.TUICInboundOptions\2\n if options.KeepAlivePeriod.Build()>0{return nil,errors.New("native TUIC explicit QUIC keep_alive_period is not supported")}\n if options.InitialPacketSize!=0&&options.InitialPacketSize!=1200{return nil,errors.New("native TUIC non-default initial_packet_size is not supported")}')
replace(p,'&MirzaNativeService[U]{','&MirzaNativeService[U]{options:options,')
cut(p,'\tconst budget = 384 * 1024 * 1024','\torigin := time.Now()', ''' o:=s.options
 maxStreams:=uint64(1<<60);if o.MaxConcurrentStreams>0{maxStreams=uint64(o.MaxConcurrentStreams)}
 cfg,e:=transport.NewApplicationSettings(transport.ApplicationOptions{TLS:tc,ALPN:tc.NextProtos,Algorithm:s.cc,Timeout:s.tlsConfig.HandshakeTimeout(),Idle:o.IdleTimeout.Build(),StreamWindow:o.StreamReceiveWindow.Value(),ConnectionWindow:o.ConnectionReceiveWindow.Value(),IncomingBidi:maxStreams,IncomingUni:256,Datagram:true,DisablePMTU:o.DisablePathMTUDiscovery})
 if e!=nil{return e}
''')
for path,name in [('math/rand/v2','rand'),('mirzaquic/purego/handshake','handshake'),('mirzaquic/purego/stream','stream')]:drop(p,path,name)
replace(p,'MaxConnections: 256,','MaxConnections: transport.ApplicationServerConnections,')
# Only explicit positive heartbeat starts a timer. It borrows the same writer
# and gate already used by native TUIC; zero remains truly disabled.
regex(p,r'timeout\.Stop\(\)\s*fmt\.Fprintln\(os\.Stderr, "MIRZAQUIC_NATIVE_AUTH=OK"\)','''timeout.Stop()
 if interval:=time.Duration(s.options.Heartbeat);interval>0{go func(){
 ticker:=time.NewTicker(interval);defer ticker.Stop()
 for{select{case <-ctx.Done():return;case <-ticker.C:
 select{case session.serverGate<-struct{}{}:case <-ctx.Done():return}
 e:=writer.WriteRaw(ctx,[]byte{5,4});<-session.serverGate
 if e!=nil{return}
 }}
 }()}
 fmt.Fprintln(os.Stderr, "MIRZAQUIC_NATIVE_AUTH=OK")''')
replace(p,'go s.inbound.NewPacketConnectionEx(auth.ContextWithUser(p.ctx, user), p, peer, destination, func(error) { _ = p.Close() })','''routeCtx:=auth.ContextWithUser(p.ctx,user)
 var routed N.PacketConn=p
 if duration:=time.Duration(s.options.UDPTimeout);duration>0{routeCtx,routed=canceler.NewPacketConn(routeCtx,p,duration)}
 go s.inbound.NewPacketConnectionEx(routeCtx,routed,peer,destination,func(error){_ = p.Close()})''')
for p in (TU/'inbound.go',panel/'core/protocol/tuic/inbound.go'):
 replace(p,'options.ZeroRTTHandshake)','options.ZeroRTTHandshake, options)')
# TUIC outbound keeps its proven ownership/direct-path implementation, but
# the common transport policy now creates its transport parameters as well.
p=TU/'mirza_session.go'
s=get(p);i=s.index('\tcfg := transport.EstablishSettings{');j=s.index('\n\tconn, e := mq.DialConnected',i)
# retain its existing selected RX/TX budget, negotiated stream windows and callbacks
assert 'InitialMaxData, window' in s[i:j],s[i:j]
callback=re.search(r'Callbacks:\s*(transport.SessionCallbacks\{[^}]*\})',s[i:j]);assert callback,s[i:j]
F[p]=s[:i]+''' cfg,e:=transport.NewApplicationSettings(transport.ApplicationOptions{TLS:tc,ALPN:tc.NextProtos,Algorithm:c.cc,StreamWindow:perStream,ConnectionWindow:window,IncomingBidi:256,IncomingUni:256,MemoryBudget:budget,Datagram:true})
 if e!=nil{return nil,e}
 cfg.Callbacks='''+callback.group(1)+'''
'''+s[j:]
for path,name in [('math/rand/v2','rand'),('mirzaquic/purego/handshake','handshake'),('mirzaquic/purego/stream','stream')]:drop(p,path,name)
# Shared dial and H3 request implementation. Reuse existing H3 framing and
# existing pool; no new socket/session for each request.
p=H/'h3_linux.go'
F[p]=get(p)+'''
// DialClient sets up the mandatory control stream on the same NativePeer.
func DialClient(setup,life context.Context,raw net.Conn,cfg transport.EstablishSettings,salamander []byte,init func(*mirzaquic.NativePeer),datagram func([]byte),closed func(error))(*mirzaquic.NativePeer,error){
 var peer *mirzaquic.NativePeer;var control *Control
 p,e:=mirzaquic.DialNativePeer(setup,life,raw,cfg,salamander,func(p *mirzaquic.NativePeer){peer=p;control=NewControl(p);if init!=nil{init(p)}},func(id uint64){if id&3==3{control.Incoming(id)}else{_ = peer.Close()}},datagram,closed)
 if e!=nil{return nil,e};if e=control.Start(setup);e==nil{e=control.Wait(setup)};if e!=nil{_ = p.Close();return nil,e};return p,nil
}
'''
imp(p,'"net"');imp(p,'"mirzaquic/purego/transport"')
p=HC/'native_http3_linux.go';s=get(p)
a=s.index('\tvar peer *mirzaquic.NativePeer');b=s.index('\n}\nfunc (t *nativeHTTP3Transport) RoundTrip',a)
F[p]=s[:a]+''' return h3.DialClient(setup,context.WithoutCancel(ctx),raw,cfg,nil,nil,nil,nil)'''+s[b:]
s=get(p);a=s.index('\ts, e := p.Open(r.Context(), false, nil)');b=s.index('\nfunc (t *nativeHTTP3Transport) CloseIdleConnections()',a)
# Extract the exact existing request/response implementation instead of copying
# a second implementation. The release callback returns the caller's pool lease.
part=s[a:b];i=part.index('\tbody := r.Body')
part='''func RoundTripOnPeer(p *mirzaquic.NativePeer,r *http.Request,release func())(resp *http.Response,err error){
 if release==nil{release=func(){}}
 s,e:=p.Open(r.Context(),false,nil)
 if e!=nil{release();if r.Body!=nil{_ = r.Body.Close()};return nil,e}
'''+part[i:]
part=part.replace('pool.Release(p, p.Context.Err() == nil)','release()').replace('h3.','')
new(H/'roundtrip_linux.go','''//go:build with_mirzaquic_purego && linux && (amd64 || arm64)

package h3
import (
 "context";"errors";"fmt";"io";"net/http";"strconv";"sync";"time";"github.com/sagernet/sing-box/common/mirzaquic"
)
'''+part)
F[p]=s[:a]+''' resp,err=h3.RoundTripOnPeer(p,r,func(){pool.Release(p,p.Context.Err()==nil)})
 if errors.Is(err,mq.ErrStreamLimit){err=oldh3.ErrNoMoreStreams}
 return resp,err
}
'''+s[b:]
for path,name in [('fmt','fmt'),('io','io'),('strconv','strconv')]:drop(p,path,name)
# DNS DoH3 uses that exact HTTP/3 request implementation; only DNS encoding
# and validation remain in DNS. Its fixed remote address/dialer stay unchanged.
p=D/'native_dns_linux.go';s=get(p);a=s.index('\tvar peer *mirzaquic.NativePeer');b=s.index('\n}\n\nfunc (n *nativeDNS) exchange(',a)
F[p]=s[:a]+''' if n.alpn=="h3"{return h3.DialClient(ctx,n.life,raw,cfg,nil,nil,nil,nil)}
 var peer *mirzaquic.NativePeer
 return mirzaquic.DialNativePeer(ctx,n.life,raw,cfg,nil,func(p *mirzaquic.NativePeer){peer=p},func(uint64){_ = peer.Close()},nil,nil)'''+s[b:]
s=get(p);a=s.index('\ts, e := p.Open(ctx, false, nil)');b=s.index('\n\t// Same request and wire-format',a)
F[p]=s[:a]+''' if n.alpn=="doq"{
 s,e:=p.Open(ctx,false,nil);if e!=nil{return nil,e};defer s.Close()
 if deadline,ok:=ctx.Deadline();ok{_ = s.SetDeadline(deadline)}
 stop:=context.AfterFunc(ctx,func(){_ = s.SetDeadline(time.Now())});defer stop()
 if e=dnsTransport.WriteMessage(s,0,message);e!=nil{return nil,e}
 if e=s.CloseWrite();e!=nil{return nil,e}
 response,e:=dnsTransport.ReadMessage(s);if e!=nil{return nil,e}
 if response.Id!=0{return nil,errors.New("DoQ response ID must be zero")};return response,nil
 }
'''+s[b:]
imp(p,'"bytes"')
s=get(p);a=s.index('\tif e = h3.WriteRequest(');b=s.index('\n\tif status != http.StatusOK',a)
F[p]=s[:a]+''' req,e:=http.NewRequestWithContext(ctx,http.MethodPost,destination.String(),bytes.NewReader(raw));if e!=nil{return nil,e}
 req.Header=h
 responseHTTP,e:=h3.RoundTripOnPeer(p,req,nil);if e!=nil{return nil,e};defer responseHTTP.Body.Close()
 status,rh:=responseHTTP.StatusCode,responseHTTP.Header'''+s[b:]
replace(p,'io.LimitReader(&h3.BodyReader{R: s}, 65536)','io.LimitReader(responseHTTP.Body, 65536)')
# Reuse the common pool for Hysteria2, retaining the native auth and UDP map.
p=HY/'mirza_native_linux.go';imp(p,'"github.com/sagernet/sing-box/common/connpool"')
cut(p,'type NativeClient struct {','type nativeClientSession struct {','''type NativeClient struct {
 opts hy2.ClientOptions
 pool *connpool.ConnPool[*nativeClientSession]
 closeIdle atomic.Bool
}
''')
replace(p,'\trefs    int\n','');replace(p,'\tcontrol *h3.Control\n','')
replace(p,'return &NativeClient{opts: o}, nil','''c:=&NativeClient{opts:o}
 c.pool=connpool.NewConnPool(connpool.ConnPoolOptions[*nativeClientSession]{Mode:connpool.ConnPoolSingle,IsAlive:func(s *nativeClientSession)bool{return s!=nil&&s.p.Context.Err()==nil},Close:func(s *nativeClientSession,_ error){_ = s.p.Close()}})
 return c,nil''')
# Replace client control startup with the common H3 dial. Keep UDP cleanup.
s=get(p);a=s.index('\tp, e := mirzaquic.DialNativePeer(ctx, o.Context');b=s.index('\n\tif e != nil {',a)
# find the exact close handler block from original, no duplicate cleanup.
old=s[a:b];start=old.index('func(error) {');cleanup=old[start:];assert cleanup.endswith('})'),cleanup
F[p]=s[:a]+''' p,e:=h3.DialClient(ctx,o.Context,raw,cfg,[]byte(o.SalamanderPassword),func(p *mirzaquic.NativePeer){s.p=p},s.receive,'''+cleanup+s[b:]
cut(p,'\tif e = s.control.Start(ctx);','\treq, e := p.Open', '')
cut(p,'func (c *NativeClient) acquire(','func (c *NativeClient) DialConn(','''func(c *NativeClient) acquire(ctx context.Context)(*nativeClientSession,error){s,_,e:=c.pool.Acquire(ctx,c.open);return s,e}
func(c *NativeClient) release(s *nativeClientSession,keep bool){c.pool.Release(s,s.p.Context.Err()==nil);if c.closeIdle.Load()&&!keep{c.pool.CloseIdle()}}
func(c *NativeClient) CloseWithError(error)error{c.pool.Reset();return nil}
func(c *NativeClient) SetKeepIdleConnections(keep bool){c.closeIdle.Store(!keep);if !keep{c.CloseIdleConnections()}}
func(c *NativeClient) CloseIdleConnections(){c.pool.CloseIdle()}
''')
replace(p,'c.release(s)','c.release(s,false)',get(p).count('c.release(s)'))
replace(p,'func() { c.release(s,false) }','func() { c.release(s,qtls.KeepSessionFromContext(ctx)) }')
# Keep direct buffer ownership in Hysteria2 STREAM wrappers, after the
# application handshake. All payload storage is handed to existing J3 TX.
imp(p,'"github.com/sagernet/sing/common/buf"')
F[p]=get(p)+'''
func(c *nativeServerConn) WriteBuffer(b *buf.Buffer)error{
 if e:=c.HandshakeSuccess();e!=nil{b.Release();return e}
 return c.Conn.(interface{WriteBuffer(*buf.Buffer)error}).WriteBuffer(b)
}
func(c *nativeServerConn) ReadBuffer(b *buf.Buffer)error{return c.Conn.(interface{ReadBuffer(*buf.Buffer)error}).ReadBuffer(b)}
func(c *nativeClientConn) WriteBuffer(b *buf.Buffer)error{
 c.writeMu.Lock();defer c.writeMu.Unlock()
 if c.request{return c.Conn.(interface{WriteBuffer(*buf.Buffer)error}).WriteBuffer(b)}
 header:=hy2.NativeWriteTCPRequest(c.dst.String(),nil);defer header.Release();expected:=header.Len()+b.Len()
 n,e:=c.Conn.(interface{WriteOwnedParts([]byte,*buf.Buffer)(int,error)}).WriteOwnedParts(header.Bytes(),b)
 if e==nil&&n!=expected{e=io.ErrShortWrite};if e==nil{c.request=true};return e
}
func(c *nativeClientConn) ReadBuffer(b *buf.Buffer)error{
 c.readMu.Lock();defer c.readMu.Unlock()
 if !c.response{ok,msg,e:=hy2.NativeReadTCPResponse(c.Conn);if e!=nil{return e};if !ok{return fmt.Errorf("Hysteria2 remote error: %s",msg)};c.response=true}
 return c.Conn.(interface{ReadBuffer(*buf.Buffer)error}).ReadBuffer(b)
}
'''
# The raw rendezvous can borrow multiple header/payload pairs directly; use
# the existing Sender.SendDatagramParts and its grant/partial-send logic.
p=mod/'tuicbridge/writer_linux.go'
regex(p,r'(type BatchWriter struct \{)',r'\1\n rawParts []transport.DatagramParts\n rawIndex int')
replace(p,'w.err = err\n\tw.packets = nil','''if w.rawParts!=nil{w.result=WriteResult{Completed:w.rawIndex}}
 w.rawParts=nil;w.rawIndex=0
 w.err = err
 w.packets = nil''')
replace(p,'func (w *BatchWriter) write(ctx context.Context, p []Packet, raw []byte) (WriteResult, error) {','''func(w *BatchWriter) WriteRawParts(ctx context.Context,p []transport.DatagramParts)error{
 if len(p)==0{return nil};_,e:=w.write(ctx,nil,nil,p);return e
}
func (w *BatchWriter) write(ctx context.Context, p []Packet, raw []byte, parts ...[]transport.DatagramParts) (WriteResult, error) {
 var rawParts []transport.DatagramParts;if len(parts)>0{rawParts=parts[0]}''')
replace(p,'if len(p) == 0 && raw == nil {','if len(p) == 0 && raw == nil && len(rawParts)==0 {')
replace(p,'w.packets, w.cursor, w.raw = p, Cursor{}, raw','w.packets, w.cursor, w.raw = p, Cursor{}, raw\n w.rawParts=rawParts;w.rawIndex=0')
replace(p,'if w.raw != nil {','''if w.rawParts!=nil{
 suffix:=w.rawParts[w.rawIndex:]
 for _,part:=range suffix{if len(part.Header)+len(part.Payload)>q.MaxDatagramSize(){w.finishLocked(syscall.EMSGSIZE);return false,transport.SendResult{},nil}}
 out,e:=q.SendDatagramParts(now,suffix);w.rawIndex+=out.Accepted
 if w.rawIndex==len(w.rawParts){w.finishLocked(e);return false,out,e}
 if e!=nil&&!errors.Is(e,syscall.EAGAIN){w.finishLocked(e);if errors.Is(e,syscall.EMSGSIZE){return false,out,nil};return false,out,e}
 return true,out,e
 }
 if w.raw != nil {''')
new(mod/'tuicbridge/raw_parts_test.go',(panel/'ci/unified-raw-parts-test.go.src').read_text())
p=MQ/'native_peer_linux.go'
F[p]=get(p)+'''
func(p *NativePeer) SendDatagramParts(headers,payloads [][]byte)error{
 if len(headers)!=len(payloads){return errors.New("native DATAGRAM parts mismatch")}
 p.writeMu.Lock();defer p.writeMu.Unlock();if e:=p.Context.Err();e!=nil{return e}
 parts:=make([]transport.DatagramParts,len(headers));for i:=range headers{parts[i]=transport.DatagramParts{Header:headers[i],Payload:payloads[i]}}
 return p.writer.WriteRawParts(p.Context,parts)
}
'''
# Hysteria2 uses the existing native packetizer to add the header and encrypt
# directly, without allocating a contiguous application packet per fragment.
p=quic/'hysteria2/packet.go'
# Native-only TX bypasses the legacy message pack/fragment/copy path.
# Both WritePacket and WriteTo have this anchor; patch by function range.
s=get(p);a=s.index('func (c *udpPacketConn) WritePacket(');b=s.index('func (c *udpPacketConn) WriteTo(',a);x=s[a:b]
if 'c.writeNativeParts(' not in x:
 anchor='packetId := uint16(c.packetId.Add(1) % math.MaxUint16)';assert x.count(anchor)==1;x=x.replace(anchor,anchor+'\n if c.nativeMTU!=nil{return c.writeNativeParts(packetId,destination.String(),buffer.Bytes())}')
F[p]=s[:a]+x+s[b:]
s=get(p);a=s.index('func (c *udpPacketConn) WriteTo(');b=s.index('func (c *udpPacketConn) inputPacket(',a);x=s[a:b];anchor='packetId := uint16(c.packetId.Add(1) % math.MaxUint16)';assert x.count(anchor)==1
x=x.replace(anchor,anchor+'\n if c.nativeMTU!=nil{if e:=c.writeNativeParts(packetId,destination.String(),p);e!=nil{return 0,e};return len(p),nil}')
F[p]=s[:a]+x+s[b:]
F[p]=get(p)+'''
// The only native fragmentation boundary: metadata plus borrowed payload.
// Header slices remain live until the native owner's accepted prefix returns.
func(c *udpPacketConn) writeNativeParts(packetID uint16,dst string,data []byte)error{
 sender,ok:=c.quicConn.(interface{SendDatagramParts([][]byte,[][]byte)error});if !ok{return E.New("native Hysteria2 datagram sender has no parts path")}
 mtu,e:=c.nativePayloadLimit();if e!=nil{return e}
 headerLen:=8+int(quicvarint.Len(uint64(len(dst))))+len(dst)
 payloadMTU:=mtu-headerLen;if payloadMTU<=0{return E.New("native Hysteria2 payload limit")}
 count:=max(1,(len(data)+payloadMTU-1)/payloadMTU);if count>255{return E.New("native Hysteria2 too many fragments")}
 storage:=make([]byte,count*headerLen);headers:=make([][]byte,count);payloads:=make([][]byte,count)
 for i:=range headers{
  h:=storage[i*headerLen:i*headerLen:(i+1)*headerLen];h=binary.BigEndian.AppendUint32(h,c.sessionID);h=binary.BigEndian.AppendUint16(h,packetID);h=append(h,byte(i),byte(count));h=quicvarint.Append(h,uint64(len(dst)));h=append(h,dst...);headers[i]=h
  lo:=i*payloadMTU;hi:=min(len(data),lo+payloadMTU);payloads[i]=data[lo:hi]
 }
 return sender.SendDatagramParts(headers,payloads)
}
'''
# The RX slab is borrowed. Retain only the UDP payload, once, in the existing
# buffer pool, not a second copy of the complete encoded datagram.
replace(p,'decodeUDPMessage(m, append([]byte(nil), data...))','decodeUDPMessage(m, data)')
F[p]=get(p).replace('// The native RX slab is borrowed. The original UDP queue/defragger may\n\t// retain a datagram, so transfer owned bytes exactly at this boundary.','// Decode the borrowed header in place; only retained UDP payload is copied.')
replace(p,'return m, nil\n}\nfunc (m *udpMessage) NativeSessionID()', '''owned:=buf.NewSize(m.data.Len());_,_ = owned.Write(m.data.Bytes());m.data.Release();m.data=owned
 return m,nil
}
func (m *udpMessage) NativeSessionID()''')
# The raw transport memory policy is centralized for Hysteria1 too, pending
# removal of that deprecated protocol. Preserve its tested wire behavior.
p=core/'protocol/hysteria/mirza_native.go'
if p.exists():
 s=get(p)
 # Only centralize the listener resource limit here; Hysteria1 is slated for deletion.
 replace(p,'MaxConnections: 256,','MaxConnections: transport.ApplicationServerConnections,')
# Existing HTTP/3 DATA framing can transfer owned payloads, just as TUIC.
# The standard io.Writer API remains available for borrowed caller slices.
p=H/'roundtrip_linux.go'
imp(p,'"github.com/sagernet/sing/common/buf"')
F[p]=get(p)+"""
func WriteDataBuffer(s *mirzaquic.StreamConn,b *buf.Buffer)error{
 var storage [16]byte
 prefix,e:=appendVarints(storage[:0],DataFrame,uint64(b.Len()));if e!=nil{b.Release();return e}
 expected:=len(prefix)+b.Len();n,e:=s.WriteOwnedParts(prefix,b);if e==nil&&n!=expected{e=io.ErrShortWrite};return e
}
// io.Copy can hand over reader-owned buffers instead of copying an entire
// additional staging slice. Each accepted range remains in the same J3 store.
func(w *h3UploadWriter) ReadFrom(r io.Reader)(int64,error){
 var total int64;empty:=0
 for{
  b:=buf.New();n,e:=b.ReadOnceFrom(r)
  if n>0{empty=0;if we:=WriteDataBuffer(w.stream,b);we!=nil{return total,we};total+=int64(n)}else{b.Release();empty++}
  if e==io.EOF{return total,nil};if e!=nil{return total,e};if empty>=100{return total,io.ErrNoProgress}
 }
}
"""
p=H/'native_server_linux.go';imp(p,'"github.com/sagernet/sing/common/buf"')
F[p]=get(p)+"""
func(w *responseWriter) WriteBuffer(b *buf.Buffer)error{
 w.mu.Lock();defer w.mu.Unlock()
 if w.closed{b.Release();return net.ErrClosed};w.writeHeader(http.StatusOK)
 if w.err!=nil{b.Release();return w.err};if b.Len()==0{b.Release();return nil}
 w.err=WriteDataBuffer(w.stream,b);return w.err
}
"""
# Both Naive copies are the original panel/upstream copies. Preserve their
# original padding format and H2 path; only H3's owned response writer takes
# ownership. The padded prefix and suffix are written into existing headroom.
for p in (core/'protocol/naive/inbound_conn.go',panel/'core/protocol/naive/inbound_conn.go'):
 cut(p,'func (p *paddingConn) writeBufferWithPadding(', 'func (p *paddingConn) writeChunked(', """func (p *paddingConn) padOwnedBuffer(buffer *buf.Buffer){
 if p.writePadding<paddingCount{
  bufferLen:=buffer.Len();paddingSize:=rand.Intn(256);header:=buffer.ExtendHeader(3)
  binary.BigEndian.PutUint16(header,uint16(bufferLen));header[2]=byte(paddingSize)
  common.Must(buffer.WriteZeroN(paddingSize));p.writePadding++
 }
}
func (p *paddingConn) writeBufferWithPadding(writer io.Writer, buffer *buf.Buffer)error{
 if p.writePadding<paddingCount&&buffer.Len()>65535{_,e:=p.writeChunked(writer,buffer.Bytes());return e}
 p.padOwnedBuffer(buffer);return common.Error(writer.Write(buffer.Bytes()))
}

""")
 replace(p,'func (c *naiveH2Conn) WriteBuffer(buffer *buf.Buffer) error {\n\tdefer buffer.Release()',"""func (c *naiveH2Conn) WriteBuffer(buffer *buf.Buffer) error {
 if w,ok:=c.writer.(interface{WriteBuffer(*buf.Buffer)error});ok&&(c.writePadding>=paddingCount||buffer.Len()<=65535){
  c.padOwnedBuffer(buffer);e:=w.WriteBuffer(buffer);if e==nil{c.flusher.Flush()};return wrapError(e)
 }
 defer buffer.Release()""")
for p,s in F.items():p.parent.mkdir(parents=True,exist_ok=True);p.write_text(s)
sp.check_call(['gofmt','-w',*map(str,F)])
print('MIRZA_UNIFIED_TRANSPORT=APPLIED',len(F),flush=True)
