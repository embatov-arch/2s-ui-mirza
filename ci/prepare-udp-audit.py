from pathlib import Path
import re
import textwrap
import sys

root=Path(sys.argv[1]).resolve()
source=root/"ci/bench-native-only.py"
original=source.read_text()

def replace(s,a,b,n=1):
    assert s.count(a)==n,(a,s.count(a),n)
    return s.replace(a,b)

for mode in ("default","previous"):
    s=original

    s=replace(
        s,
        'OUT=ROOT/("bench-results-"+PROXY)',
        f'OUT=ROOT/("bench-results-"+PROXY+"-{mode}")'
    )

    s=replace(
        s,
        'RATES=(100,500,1000,1500)',
        'RATES=(100,1000,1500,3000)'
    )

    s=replace(
        s,
        "for proto in ('tcp','udp'):",
        "for proto in ('udp',):",
        2
    )

    s=replace(
        s,
        "len(allrows)!=36",
        "len(allrows)!=16"
    )

    s=replace(
        s,
        "{len(allrows)}/36",
        "{len(allrows)}/16"
    )

    if mode=="default":
        s,n=re.subn(
            r"^ENV\.update\(.*\)\n",
            "",
            s,
            flags=re.M
        )
        assert n==1,n

    s=replace(
        s,
        "HZ=os.sysconf",
        'ENV["MQ_HY2_RX_STATS"]="1"\nHZ=os.sysconf'
    )

    marker="def one(variant,proto,rate,direction,rep,sc,cc):"

    helper='''def udp_counters():
 out={}
 for role,ns in (("client",A),("server",B),("endpoint",C)):
  lines=cmd("cat","/proc/net/snmp",ns=ns).stdout.splitlines()
  for i,line in enumerate(lines[:-1]):
   if line.startswith("Udp:") and lines[i+1].startswith("Udp:"):
    keys=line.split()[1:]
    values=lines[i+1].split()[1:]
    out[role]=dict(zip(keys,map(int,values)))
    break
 return out

'''

    s=replace(s,marker,helper+marker)

    s=replace(
        s,
        "before=link(); h0=host();start=time.monotonic()",
        "before=link(); h0=host(); udp0=udp_counters();start=time.monotonic()"
    )

    s=replace(
        s,
        "h1=host();after=link();",
        "h1=host();after=link();udp1=udp_counters();"
    )

    marker="  (folder/'metrics.json').write_text"

    addition=f''' out["mode"]="{mode}"
 out["udp_kernel_delta"]={{
  role:{{k:v-udp0.get(role,{{}}).get(k,0) for k,v in values.items()}}
  for role,values in udp1.items()
 }}
 for role,ns in (("client",A),("server",B),("endpoint",C)):
  (folder/(role+"-udp-sockets.txt")).write_text(
   cmd("ss","-u","-a","-m","-n",ns=ns).stdout
  )
'''

    s=replace(s,marker,textwrap.indent(addition," ")+marker)

    s=replace(
        s,
        'meta=dict(proxy=PROXY,',
        f'meta=dict(mode="{mode}",proxy=PROXY,'
    )

    dst=root/"ci"/f"bench-udp-{mode}.py"

    compile(s,str(dst),"exec")
    dst.write_text(s)

print("MIRZA_UDP_DIAGNOSTICS_PREPARED=PASS")
