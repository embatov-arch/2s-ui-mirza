#!/usr/bin/env python3
from pathlib import Path
import subprocess as sp
import shutil
import stat
import json
import sys

panel=Path.cwd().resolve()
root=Path(sys.argv[1]).resolve()
core=root/'sing-box'
T=root/'modules/mirzaquic-purego/transport'

module='github.com/sagernet/sing-cloudflared'
version='v0.1.4-0.20261130041832-2a193a6e353e'

info=json.loads(sp.check_output(
    ['go','mod','download','-json',module+'@'+version],
    text=True
))

dst=root/'trace-deps/sing-cloudflared'
assert not dst.exists(),dst
shutil.copytree(info['Dir'],dst)

for p in [dst,*dst.rglob('*')]:
    p.chmod(p.stat().st_mode | stat.S_IWUSR)

F={}

def get(p):
    return F[p] if p in F else p.read_text()

def replace(p,a,b):
    s=get(p)
    assert s.count(a)==1,(p,a,s.count(a))
    F[p]=s.replace(a,b,1)

# Existing owner-call mechanism: retain original nonblocking
# OpenStream semantics and exact stream cancellation codes.
p=T/'stream_port_linux.go'
F[p]=get(p)+'''
func(c *StreamPort) TryOpenBidi(ctx context.Context)(uint64,error){
 var id uint64
 var openErr error
 e:=c.call(ctx,func(q *Session)error{
  id,openErr=q.Open(false)
  return nil
 })
 if e!=nil{return 0,e}
 return id,openErr
}

func(c *StreamPort) CancelReadCode(id int64,code uint64)error{
 return c.call(context.Background(),func(q *Session)error{
  return q.StopReading(uint64(id),code)
 })
}

func(c *StreamPort) CancelWriteCode(id int64,code uint64)error{
 return c.call(context.Background(),func(q *Session)error{
  return q.Reset(uint64(id),code)
 })
}
'''

# Application close is provided once by the common V7 transport owner.
# Cloudflared uses the same NativePeer.CloseApplication API.

# Keep the original constructor and business logic.
# Native selection is explicit; no silent legacy fallback.
p=dst/'internal/transport/connection_quic.go'

replace(p,'"net"','"net"\n "os"')

replace(p,
    'func QuicInitialPacketSize(',
    '''var nativeDialQUIC func(
 context.Context,net.Conn,*tls.Config,*quic.Config,
)(quicConn,error)

func QuicInitialPacketSize(''')

s=get(p)
a=s.index('\tdialCtx, cancel := context.WithTimeout(ctx, EdgeDialTimeout)')
b=s.index('\n\treturn &QUICConnection{',a)

F[p]=s[:a]+''' var conn quicConn
 dialCtx,cancel:=context.WithTimeout(ctx,EdgeDialTimeout)

 if os.Getenv("MQ_CLOUDFLARED_NATIVE")=="1"{
  if nativeDialQUIC==nil{
   cancel()
   return nil,E.New("native Cloudflared transport not built")
  }

  raw,e:=tunnelDialer.DialContext(
   dialCtx,N.NetworkUDP,
   M.SocksaddrFrom(
    edgeAddr.UDP.AddrPort().Addr(),
    edgeAddr.UDP.AddrPort().Port(),
   ),
  )
  cancel()

  if e!=nil{return nil,E.Cause(e,"dial native UDP edge")}

  conn,e=nativeDialQUIC(ctx,raw,tlsConfig,quicConfig)
  if e!=nil{return nil,E.Cause(e,"dial native QUIC edge")}
 }else{
  packetConn,e:=createPacketConnForConnIndex(
   dialCtx,edgeAddr,tunnelDialer,
  )
  cancel()
  if e!=nil{return nil,E.Cause(e,"dial UDP for QUIC edge")}

  legacy,e:=DialQUIC(ctx,packetConn,edgeAddr.UDP,tlsConfig,quicConfig)
  if e!=nil{
   _=packetConn.Close()
   return nil,E.Cause(e,"dial QUIC edge")
  }
  conn=&closeableQUICConn{Conn:legacy,packetConn:packetConn}
 }
'''+s[b:]

replace(p,
    'conn:                &closeableQUICConn{Conn: conn, packetConn: packetConn},',
    'conn: conn,')

replace(p,
    'return E.Cause(err, "open control stream")',
    'q.Close()\n return E.Cause(err, "open control stream")')

p=dst/'internal/transport/mirza_native_linux.go'
assert not p.exists()
F[p]=(panel/'ci/native-cloudflared.go.src').read_text()

p=dst/'internal/transport/mirza_native_test.go'
assert not p.exists()
F[p]=(panel/'ci/native-cloudflared-test.go.src').read_text()

for p,s in F.items():
    p.write_text(s)

sp.check_call(['gofmt','-w',*map(str,F)])

for directory in (panel,core):
    sp.check_call([
        'go','mod','edit',
        '-replace='+module+'='+str(dst)
    ],cwd=directory)

print('MIRZA_CLOUDFLARED_NATIVE=APPLIED',flush=True)
