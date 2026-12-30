"""Disposable sing-box with the upstream sing-tun system stack, no R1 patches."""
import json,sys,os,re,time,subprocess as sp
from pathlib import Path

if sys.argv[1]=='prepare':
    def replace(name,src,dst):
        path=Path('box',name)
        code=path.read_text()
        assert code.count(src)==1,src
        path.write_text(code.replace(src,dst))
    replace('protocol/tun/inbound.go','tunInterface, err = tun.New(tunOptions)','t.tunOptions.GSO=false\n        tunOptions.GSO=false\n        tunInterface, err = tun.New(tunOptions)')
    replace('route/conn.go','udpTimeout := packetTimeout(&metadata)', '''if outbound,ok:=this.(adapter.Outbound);ok && outbound.Type()=="direct" && metadata.Destination.String()=="10.88.0.1:5201" {
        stockRelay(ctx,conn,remotePacketConn,metadata.Destination,onClose)
        return
    }
    udpTimeout := packetTimeout(&metadata)''')
    replace('box.go','func (s *Box) Close() error {','func (s *Box) Close() error {\n defer route.StockReport()')
    Path('box/route/stock_lab_linux.go').write_text(Path('ci/stock_lab.go').read_text())
    sys.exit()

sys.path.insert(0,str(Path.cwd()))
import bench as b
from bench import C,S,ip,run,server
def snapshot():
    counters={}
    for ns,side in [(C,'client'),(S,'server')]:
        for dev in json.loads(ip(ns,'-j','-s','link','show')):
            if dev['ifname'] not in ('eth0','tun0'):continue
            stats=dev.get('stats64') or dev['stats']
            for d in ('tx','rx'):
                for k in ('packets','dropped','errors'):
                    counters[f"{side}.{dev['ifname']}.{d}.{k}"]=stats[d].get(k,0)
        lines=[l.split()[1:] for l in run('ip','netns','exec',ns,'cat','/proc/net/snmp').splitlines() if l.startswith('Udp:')]
        if len(lines)==2:
            for k,v in zip(*lines):counters[side+'.udp.'+k]=int(v)
    return counters

cfg=dict(log=dict(level='info'),inbounds=[dict(type='tun',tag='stock',stack='system',interface_name='tun0',address=['172.19.0.1/30'],mtu=1500,auto_route=False)],outbounds=[dict(type='direct',tag='native',bind_interface='eth0')],route=dict(final='native'))
Path('stock.json').write_text(json.dumps(cfg))
Path('summary').write_text('Stock sing-tun system / experimental two-buffer Direct relay / UDP -b 0, 1350 bytes, 3s each way\npath mode dir TX RX Gbit/s loss% clientCPU proxyCPU iperfCPU tun cEth sEth sLo\n')
Path('rows.jsonl').write_text('')
created=[]
children=[]
try:
    for ns in [C,S]:
        run('ip','netns','add',ns)
        created.append(ns)
    ip(C,'link','add','eth0','type','veth','peer','name','other','netns',S)
    ip(S,'link','set','other','name','eth0')
    for ns,addr in [(C,'10.88.0.2'),(S,server)]:
        ip(ns,'link','set','lo','up')
        ip(ns,'addr','add',addr+'/24','dev','eth0')
        ip(ns,'link','set','eth0','up')
        run('ip','netns','exec',ns,'ethtool','-K','eth0','gro','off','gso','off')
    ip(C,'route','add','default','via',server)
    ip(C,'rule','add','pref','100','uidrange','65534-65534','lookup','200')
    peer=b.proc(S,'stock-iperf.log',b.I,'-s','-B',server,'-p','5201')
    children.append(peer)
    engine=b.proc(C,'stock-engine.log','./sing-box','run','-c','stock.json')
    children.append(engine)
    time.sleep(1)
    if any(p.poll()!=None for p in children):raise RuntimeError('stock startup')
    ip(C,'route','replace',server+'/32','dev','tun0','src','172.19.0.1','table','200')
    for uid,dev in [('65534','tun0'),('0','eth0')]:
        assert 'dev '+dev in ip(C,'route','get',server,'uid',uid)
    for down in (False,True):
        before=snapshot()
        row=b.test(engine,peer,'stock','UDP',down,seconds=3)
        b.record(row)
        with open('summary','a') as f:print('Kernel deltas',row['direction'],{k:v-before[k] for k,v in snapshot().items() if v!=before[k]},file=f)
finally:
    for p in reversed(children):b.stop(p)
    for ns in reversed(created):sp.run(['ip','netns','del',ns])
    if Path('stock-engine.log').exists():print(Path('stock-engine.log').read_text()[-2200:])
line=next(l for l in Path('stock-engine.log').read_text().splitlines() if l.startswith('STOCK_DIM '))
stats={k:int(v) for k,v in re.findall(r'(\w+)=(\d+)',line)}
assert stats['tx']>0 and stats['rx']>0
with open('summary','a') as f:
    print(line,file=f)
    print('Mean batch %.2f, mean age %.2f us, sender busy excess %.2f ms total'%(stats['tx']/stats['batches'],stats['age_ns']/stats['batches']/1000,stats['blocked_ns']/1e6),file=f)
print(Path('summary').read_text())
