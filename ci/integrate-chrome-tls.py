#!/usr/bin/env python3
"""Import the original QUIC Chrome TLS profile; no transport defaults change yet."""
from pathlib import Path
import subprocess as sp
import sys
root=Path(sys.argv[1]).resolve()
module=root/'modules/mirzaquic-purego'
h=module/'handshake'
ci=Path(__file__).resolve().parent
F={}
def get(p):return F[p] if p in F else p.read_text()
def replace(p,a,b,n=1):
    s=get(p);assert s.count(a)==n,(str(p),a,s.count(a),n);F[p]=s.replace(a,b)
# Preserve source attribution and the upstream certificate verification policy.
license=(ci/'chrome-parrot-LICENSE').read_text()
prefix='/*\nUpstream: SagerNet/quic-go 086ba0c42a41c694af784a4a4fb3780485d4a572\n'+license+'\n*/\n'
p=h/'chrome_client_hello.go';assert not p.exists()
F[p]=prefix+(ci/'chrome-upstream-chrome_client_hello.go.src').read_text()
p=h/'tls_conn_utls.go';assert not p.exists()
s=(ci/'chrome-upstream-tls_conn_utls.go.src').read_text()
a='"github.com/sagernet/quic-go/quicvarint"';assert s.count(a)==1
s=s.replace(a,'"mirzaquic/purego/wire"')
assert s.count('quicvarint.Parse(')==2
s=s.replace('quicvarint.Parse(','wire.ReadVarint(')
F[p]=prefix+s
# The owner still drains the very same standard-library QUIC event types.
# Only an explicitly requested client may use uTLS; server/TUIC paths retain Go TLS.
p=h/'tls.go'
replace(p,'type Driver struct {\n\tconn          *tls.QUICConn','''type tlsQUICConn interface {
    Start(context.Context) error
    Close() error
    HandleData(tls.QUICEncryptionLevel, []byte) error
    SetTransportParameters([]byte)
    NextEvent() tls.QUICEvent
    ConnectionState() tls.ConnectionState
}

type Driver struct {
    conn tlsQUICConn''')
a='func NewDriver(config *tls.Config, server bool, local Parameters, peerIDs PeerIDs, cryptoWindow uint64, emit EmitCrypto) (*Driver, error) {'
replace(p,a,a+'''
    return newDriver(config,server,local,peerIDs,cryptoWindow,emit,false)
}

// NewChromeDriver uses the original upstream QUIC ClientHello, not a TLS-over-TCP preset.
// This entry point deliberately does not enable the Hysteria2 option yet:
// transport parameters, CID routing and Initial packet shape must also match.
func NewChromeDriver(config *tls.Config, local Parameters, peerIDs PeerIDs, cryptoWindow uint64, emit EmitCrypto) (*Driver,error) {
    if config==nil || config.InsecureSkipVerify { return nil,wire.ErrInvalid }
    return newDriver(config,false,local,peerIDs,cryptoWindow,emit,true)
}
func newDriver(config *tls.Config, server bool, local Parameters, peerIDs PeerIDs, cryptoWindow uint64, emit EmitCrypto, chrome bool) (*Driver,error) {''')
replace(p,'\t} else {\n\t\td.conn = tls.QUICClient(qc)\n\t}', '''    } else if chrome {
        c,e:=newUTLSQUICClient(cfg)
        if e!=nil{return nil,e}
        d.conn=c
    } else {
        d.conn=tls.QUICClient(qc)
    }''')
# Keep the original module independent from quic-go. Use the uTLS version
# already selected by both pinned sing-box and the panel (no downgrade).
p=module/'go.mod'
s=get(p);assert 'github.com/metacubex/utls' not in s
F[p]=s.rstrip()+'\n\nrequire github.com/metacubex/utls v1.9.0-alpha.1\n'
p=h/'chrome_tls_test.go';assert not p.exists()
F[p]=(ci/'chrome-tls-test.go.src').read_text()
for p,s in F.items():p.write_text(s)
sp.check_call(['gofmt','-w',*[str(p) for p in F if p.suffix=='.go']])
print('MIRZA_CHROME_TLS_SOURCE=APPLIED',flush=True)
