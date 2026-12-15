#!/usr/bin/env python3
"""Share Mirza QUIC wire integers; isolate transport-neutral sing-quic settings."""
from pathlib import Path
import subprocess as sp
import sys
root=Path(sys.argv[1]).resolve(); q=root/'trace-deps/sing-quic'
hy=q/'hysteria2'; proto=hy/'internal/protocol'
F={}
def get(p): return F[p] if p in F else p.read_text()
def replace(p,a,b,n=1):
 s=get(p); assert s.count(a)==n,(str(p),a,s.count(a),n); F[p]=s.replace(a,b)
def new(p,s):
 assert not p.exists(),p; F[p]=s

# The configuration and keep-session marker are transport-neutral. A type
# alias and delegation preserve legacy API identity and the context key.
p=q/'quic.go'; s=get(p)
a=s.index('type QUICOptions struct {'); b=s.index('\n}\n',a)+3
options=s[a:b]
a2=s.index('type keepSessionKey struct{}'); helpers=s[a2:]; assert helpers.count('func ContextWithKeepSession(')==1 and helpers.count('func KeepSessionFromContext(')==1
assert helpers.rstrip().endswith('}')
new(q/'quiccommon/options.go','package quiccommon\n\nimport ("context";"time")\n\n'+options+'\n'+helpers)
F[p]=s[:a]+'type QUICOptions = quiccommon.QUICOptions\n'+s[b:a2]+'''func ContextWithKeepSession(ctx context.Context) context.Context {
 return quiccommon.ContextWithKeepSession(ctx)
}
func KeepSessionFromContext(ctx context.Context) bool {
 return quiccommon.KeepSessionFromContext(ctx)
}
'''
replace(p,'"github.com/sagernet/quic-go/http3"','"github.com/sagernet/quic-go/http3"\n "github.com/sagernet/sing-quic/quiccommon"')
# Native Hysteria2 only needs options and the context marker from qtls.
p=root/'sing-box/protocol/hysteria2/mirza_native_linux.go'
import re
assert set(re.findall(r'\bqtls\.(\w+)',get(p))) <= {'QUICOptions','KeepSessionFromContext','ContextWithKeepSession'}
replace(p,'qtls "github.com/sagernet/sing-quic"','qtls "github.com/sagernet/sing-quic/quiccommon"')

# One QUIC variable-length integer codec. The stream adapter reads precisely
# one value, never consumes the following payload and preserves EOF semantics.
new(proto/'native_varint.go','''package protocol

import (
 "fmt"
 "io"
 "mirzaquic/purego/wire"
)

func AppendUVariant(dst []byte,v uint64)[]byte{
 out,e:=wire.AppendVarint(dst,v)
 if e!=nil{panic(e)}
 return out
}

func UVariantLen(v uint64) int {
 n:=wire.VarintLen(v)
 if n==0{panic(fmt.Sprintf("%#x doesn't fit into 62 bits",v))}
 return n
}

func ReadUVariant(r io.Reader)(uint64,error){
 var b [8]byte
 if br,ok:=r.(io.ByteReader);ok{
  first,e:=br.ReadByte();if e!=nil{return 0,e};b[0]=first
  n:=1<<(first>>6)
  for i:=1;i<n;i++{b[i],e=br.ReadByte();if e!=nil{return 0,e}}
  v,_,e:=wire.ReadVarint(b[:n]);return v,e
 }
 if _,e:=io.ReadFull(r,b[:1]);e!=nil{return 0,e}
 n:=1<<(b[0]>>6)
 if _,e:=io.ReadFull(r,b[1:n]);e!=nil{
  if e==io.ErrUnexpectedEOF{return 0,io.EOF};return 0,e
 }
 v,_,e:=wire.ReadVarint(b[:n]);return v,e
}

// Encode into caller-owned storage, with no second encoding implementation.
func varintPut(b []byte,v uint64)int{
 n:=UVariantLen(v)
 _=b[n-1]
 out,e:=wire.AppendVarint(b[:0:n],v)
 if e!=nil{panic(e)}
 return len(out)
}
''')
p=proto/'proxy.go'
replace(p,'\t"fmt"\n','')
replace(p,'\t"github.com/sagernet/quic-go/quicvarint"\n','')
replace(p,'\tmaxVarInt1 = 63\n\tmaxVarInt2 = 16383\n\tmaxVarInt4 = 1073741823\n\tmaxVarInt8 = 4611686018427387903\n','')
replace(p,'\tbReader := quicvarint.NewReader(r)\n','',2)
replace(p,'quicvarint.Read(bReader)','ReadUVariant(r)',4)
replace(p,'quicvarint.Read(quicvarint.NewReader(reader))','ReadUVariant(reader)')
replace(p,'quicvarint.Len(','UVariantLen(',5)
s=get(p);a=s.index('// varintPut is like quicvarint.Append,');assert s[a:].count('func varintPut(')==1;F[p]=s[:a]
p=hy/'packet.go';replace(p,'\t"github.com/sagernet/quic-go/quicvarint"\n','');replace(p,'quicvarint.Len(','protocol.UVariantLen(',2);replace(p,'quicvarint.Append(','protocol.AppendUVariant(')
p=hy/'service.go';replace(p,'\t"github.com/sagernet/quic-go/quicvarint"\n','');replace(p,'quicvarint.Read(quicvarint.NewReader(stream))','protocol.ReadUVariant(stream)')
# Fail if a production Hysteria2 source retains the old integer dependency.
for p in hy.rglob('*.go'):
 if p.name.endswith('_test.go'):continue
 assert '"github.com/sagernet/quic-go/quicvarint"' not in get(p),p
 assert 'quicvarint.' not in get(p),p

new(proto/'native_varint_test.go','''package protocol
import (
 "bytes"
 "errors"
 "io"
 "testing"
 "github.com/sagernet/quic-go/quicvarint"
)
// The pinned quic-go codec is an independent test reference only.
func TestMirzaSingQUICVarint(t *testing.T){
 values:=[]uint64{0,1,63,64,127,16383,16384,1073741823,1073741824,(1<<62)-1}
 for _,v:=range values{
  want:=quicvarint.Append(nil,v);var b [8]byte
  n:=varintPut(b[:],v)
  if n!=len(want)||UVariantLen(v)!=n||!bytes.Equal(b[:n],want){t.Fatalf("encode %d: %x != %x",v,b[:n],want)}
  for _,size:=range []int{1,2,4,8}{
   if size<n{continue}
   encoded:=quicvarint.AppendWithLen(nil,v,size)
   encoded=append(encoded,0xaa,0xbb)
   for _,byteReader:=range []bool{false,true}{
    r:=bytes.NewReader(encoded);var input io.Reader=r;if !byteReader{input=struct{io.Reader}{r}}
    got,e:=ReadUVariant(input);if e!=nil||got!=v||r.Len()!=2{t.Fatalf("decode %d/%d: got=%d err=%v remaining=%d",v,size,got,e,r.Len())}
   }
   for cut:=0;cut<size;cut++{
    r:=bytes.NewReader(encoded[:cut]);_,wantErr:=quicvarint.Read(r)
    for _,byteReader:=range []bool{false,true}{
     r:=bytes.NewReader(encoded[:cut]);var input io.Reader=r;if !byteReader{input=struct{io.Reader}{r}}
     _,e:=ReadUVariant(input);if !errors.Is(e,wantErr)||e==nil{t.Fatalf("truncated %d/%d/%d: %v vs %v",v,size,cut,e,wantErr)}
    }
   }
  }
 }
 t.Log("MIRZA_SING_QUIC_VARINT=PASS")
}
''')
new(q/'quiccommon/options_test.go','''package quiccommon
import("context";"testing")
func TestMirzaSingQUICCommon(t *testing.T){
 ctx:=context.Background();if KeepSessionFromContext(ctx){t.Fatal("default keep")}
 ctx=ContextWithKeepSession(ctx);if !KeepSessionFromContext(ctx){t.Fatal("lost keep marker")}
 child,cancel:=context.WithCancel(ctx);defer cancel();if !KeepSessionFromContext(child){t.Fatal("lost child marker")}
 t.Log("MIRZA_SING_QUIC_COMMON=PASS")
}
''')
new(q/'native_common_test.go','''package qtls
import("context";"testing";"github.com/sagernet/sing-quic/quiccommon")
func TestMirzaSingQUICLegacyAlias(t *testing.T){
 var x QUICOptions=quiccommon.QUICOptions{InitialPacketSize:1232};var y quiccommon.QUICOptions=x
 if y.InitialPacketSize!=1232||!KeepSessionFromContext(quiccommon.ContextWithKeepSession(context.Background()))||!quiccommon.KeepSessionFromContext(ContextWithKeepSession(context.Background())){t.Fatal("legacy common API changed")}
 t.Log("MIRZA_SING_QUIC_ALIAS=PASS")
}
''')
for p,s in F.items():p.parent.mkdir(parents=True,exist_ok=True);p.write_text(s)
sp.check_call(['gofmt','-w',*map(str,F)])
print('MIRZA_SING_QUIC_COMMON=APPLIED',len(F),flush=True)
