#!/usr/bin/env python3
"""Native DoQ/DoH3 candidate. Keep legacy default for configurations not yet validated."""
from pathlib import Path
import subprocess as sp
import sys
panel=Path.cwd().resolve()
core=Path(sys.argv[1]).resolve()/'sing-box'
files={}
def get(p): return files[p] if p in files else p.read_text()
def replace(p,a,b):
 s=get(p);assert s.count(a)==1,(str(p),a,s.count(a));files[p]=s.replace(a,b)
def new(p,s):
 assert not p.exists(),p;files[p]=s

p=core/'common/mirzaquic/native_peer_linux.go'
replace(p,'var p *NativePeer\n\tready := make(chan struct{})','''expectedALPN := "h3"
 if len(cfg.TLS.NextProtos)==1 && cfg.TLS.NextProtos[0]=="doq" {expectedALPN="doq"}
 var p *NativePeer
 ready := make(chan struct{})''')
replace(p,'if info.TLS.NegotiatedProtocol != "h3" {\n\t\t\treturn errors.New("native HTTP/3 ALPN mismatch")','if info.TLS.NegotiatedProtocol != expectedALPN {\n return errors.New("native QUIC ALPN mismatch")')
base=core/'dns/transport/quic'
new(base/'native_dns_linux.go',(panel/'ci/native-dns.go.src').read_text())
new(base/'native_dns_test.go',(panel/'ci/native-dns-test.go.src').read_text())
p=base/'quic.go'
replace(p,'connection *transport.ConnPool[*quic.Conn]','connection *transport.ConnPool[*quic.Conn]\n native *nativeDNS')
replace(p,'return &Transport{','t := &Transport{')
replace(p,'\t\tconnection: transport.NewConnPool(transport.ConnPoolOptions[*quic.Conn]{',''' }
 if os.Getenv("MQ_DNS_NATIVE")=="1"{
  t.native=newNativeDNS(ctx,transportDialer,serverAddr,tlsConfig,"doq")
  return t,nil
 }
 t.connection=transport.NewConnPool(transport.ConnPoolOptions[*quic.Conn]{''')
replace(p,'\t\t}),\n\t}, nil','\t\t})\n return t,nil')
replace(p,'scope.Add(t.connection.Close)','if t.native!=nil{scope.Add(t.native.pool.Close)}else{scope.Add(t.connection.Close)}')
replace(p,'t.connection.Reset()','if t.native!=nil{t.native.pool.Reset();return};t.connection.Reset()')
replace(p,'func (t *Transport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {','func (t *Transport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {\n if t.native!=nil{return t.native.exchange(ctx,message,nil,nil)}')
p=base/'http3.go'
replace(p,'"net/url"','"net/url"\n "os"')
replace(p,'transport       *http3.Transport','transport       *http3.Transport\n native *nativeDNS')
replace(p,'t.transport = t.newTransport()\n\treturn t, nil','if os.Getenv("MQ_DNS_NATIVE")=="1"{t.native=newNativeDNS(ctx,transportDialer,serverAddr,tlsConfig,"h3")}else{t.transport=t.newTransport()}\n return t,nil')
replace(p,'scope.Add(func() error {','if t.native!=nil{scope.Add(t.native.pool.Close);return dialer.InitializeDetour(t.dialer)}\n scope.Add(func() error {')
replace(p,'func (t *HTTP3Transport) Reset() {','func (t *HTTP3Transport) Reset() {\n if t.native!=nil{t.native.pool.Reset();return}')
replace(p,'func (t *HTTP3Transport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {','func (t *HTTP3Transport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {\n if t.native!=nil{return t.native.exchange(ctx,message,t.destination,t.headers)}')
for p,s in files.items():p.write_text(s)
sp.check_call(['gofmt','-w',*map(str,files)])
print('MIRZA_DNS_NATIVE_CANDIDATE=APPLIED',flush=True)
