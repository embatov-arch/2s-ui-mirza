#!/usr/bin/env python3
"""Apply after all V4 integration overlays. Only alter Naive QUIC, not TCP."""
from pathlib import Path
import subprocess,sys
panel=Path.cwd(); core=Path(sys.argv[1]).resolve()/'sing-box'
naive=core/'protocol/naive'; out=naive/'outbound.go'; h3=core/'common/mirzaquic/h3'
f={}
def edit(p,a,b):
 s=f[p] if p in f else p.read_text(); assert s.count(a)==1,(str(p),a,s.count(a));f[p]=s.replace(a,b,1)
# Existing CONNECT implementation; no DATAGRAM negotiation for Naive.
p=h3/'h3_linux.go'
a='func DialTunnelClient('
s=p.read_text(); assert s.count(a)==1
f[p]=s.replace(a,'''// DialConnectClient is ordinary HTTP/3 CONNECT, not MASQUE.
func DialConnectClient(setup,life context.Context,raw net.Conn,cfg transport.EstablishSettings)(*Control,error){
 return dialH3Control(setup,life,raw,cfg,nil,nil,nil,nil,false)
}
func DialTunnelClient(''',1)
p=h3/'tunnel_linux.go'
edit(p,'if c.tunnels == nil || id&3 != 0 || c.tunnels[id] != nil {','if id&3 != 0 || (datagrams && (c.tunnels == nil || c.tunnels[id] != nil)) {')
# Route QUIC before constructing Cronet. Preserve the existing TCP path and
# option validation, including authentication and UoT routing.
edit(out,'client       *cronet.NaiveClient','client       *cronet.NaiveClient\n native *nativeNaiveClient')
edit(out,'\tvar trustedRootCertificates string',''' if options.QUIC {
  native,err:=newNativeNaiveClient(ctx,logger,outboundDialer,options);if err!=nil{return nil,err}
  uotOptions:=common.PtrValueOrDefault(options.UDPOverTCP)
  networks:=[]string{N.NetworkTCP};if uotOptions.Enabled{networks=append(networks,N.NetworkUDP)}
  h:=&Outbound{Adapter:outbound.NewAdapterWithDialerOptions(C.TypeNaive,tag,networks,options.DialerOptions),ctx:ctx,logger:logger,native:native}
  if uotOptions.Enabled{h.uotClient=&uot.Client{Dialer:(*naiveDialer)(h),Version:uotOptions.Version}}
  return h,nil
 }
 var trustedRootCertificates string''')
# Explicit false also makes accidental future QUIC fallback impossible.
edit(out,'QUIC:                     options.QUIC,','QUIC:                     false,')
# Cronet handles TCP only. Keep option validation without configuring
# a second QUIC congestion controller on the disabled path.
start=f[out].index('var quicCongestionControl cronet.QUICCongestionControl')
end=f[out].index('client, err := cronet.NewNaiveClient(',start)
edit(out,f[out][start:end],"""switch options.QUICCongestionControl {
 case "", "bbr", "bbr2", "cubic", "reno":
 default:
  return nil, E.New("unknown quic congestion control: ", options.QUICCongestionControl)
 }
 """)
edit(out,'QUICCongestionControl:    quicCongestionControl,','')
edit(out,'QUICSessionReceiveWindow: options.QUICSessionReceiveWindow.Value(),','')
edit(out,'\terr := h.client.Start()',''' if h.native!=nil{scope.Add(h.native.pool.Close);h.logger.Info("MIRZA_NAIVE_QUIC_OUTBOUND=OK");return nil}
 err := h.client.Start()''')
edit(out,'func (h *Outbound) InterfaceUpdated(ctx context.Context) {\n\th.client.CloseAllConnections()','func (h *Outbound) InterfaceUpdated(ctx context.Context) {\n if h.native!=nil{h.native.pool.Reset();return}\n h.client.CloseAllConnections()')
edit(out,'func (h *Outbound) CloseIdleConnections() {\n\th.streamAccess.Lock()','func (h *Outbound) CloseIdleConnections() {\n if h.native!=nil{h.native.pool.CloseIdle();return}\n h.streamAccess.Lock()')
edit(out,'func (h *Outbound) dialStream(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {\n\th.streamAccess.Lock()','''func (h *Outbound) dialStream(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
 if h.native!=nil{return h.native.open(ctx,destination,func()bool{h.streamAccess.Lock();defer h.streamAccess.Unlock();return h.closeIdle})}
 h.streamAccess.Lock()''')
new=naive/'mirza_naive_outbound_linux.go';assert not new.exists();f[new]=(panel/'ci/native-naive-client.go.src').read_text()
for p,s in f.items():p.write_text(s)
subprocess.check_call(['gofmt','-w',*map(str,f)])
print('MIRZA_NAIVE_QUIC_NATIVE_CANDIDATE=APPLIED',flush=True)
