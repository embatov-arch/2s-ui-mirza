from pathlib import Path
import sys

root=Path(sys.argv[1]).resolve()

for mode in ("default","previous"):
    original=(root/"ci"/f"bench-udp-{mode}.py").read_text()

    for phase in ("baseline","profile"):
        s=original

        def edit(a,b,n=1):
            global s
            assert s.count(a)==n,(a,s.count(a),n)
            s=s.replace(a,b)

        rates="(10,50,100,1000)" if phase=="baseline" else "(100,1000)"
        expected=8 if phase=="baseline" else 4

        edit(
            "RATES=(100,1000,1500,3000); SECONDS=10; REPS=2",
            f"RATES={rates}; SECONDS=10; REPS=1"
        )

        edit(
            f'OUT=ROOT/("bench-results-"+PROXY+"-{mode}")',
            f'OUT=ROOT/("cpu-results-"+PROXY+"-{mode}-{phase}")'
        )

        edit("len(allrows)!=16",f"len(allrows)!={expected}")
        edit("{len(allrows)}/16",f"{{len(allrows)}}/{expected}")

        edit(
            "threads=int(d['Threads']),allowed=",
            "threads=int(d['Threads']),"
            "voluntary_cs=int(d.get('voluntary_ctxt_switches',0)),"
            "involuntary_cs=int(d.get('nonvoluntary_ctxt_switches',0)),"
            "allowed="
        )

        if phase=="profile":
            edit(
                "def launch(ns,args,path):",
                '''def launch(ns,args,path):
 env=ENV.copy()
 if path.name in ("server.log","client.log"):
  env["MQ_CPU_PROFILE"]=str(path.with_suffix(".cpu"))
  env["MQ_GRANT_SUMMARY"]="1"'''
            )

            edit(
                "stdout=f,stderr=sp.STDOUT,env=ENV)",
                "stdout=f,stderr=sp.STDOUT,env=env)"
            )

        marker="  (folder/'metrics.json').write_text"

        addition=f'''  out["phase"]="{phase}"
  for role in roles:
   for key in ("voluntary_cs","involuntary_cs"):
    out[role][key]=last[role][key]-first[role][key]
'''

        if phase=="baseline":
            addition+='''
  if rate==100 and direction=="up":
   idle_start={k:proc(p) for k,p in roles.items()}
   idle_time=time.monotonic()
   time.sleep(20)
   idle_elapsed=time.monotonic()-idle_time
   idle_end={k:proc(p) for k,p in roles.items()}
   out["idle_after_traffic"]={}
   for role in roles:
    a=idle_start[role]
    b=idle_end[role]
    if a is None or b is None:
     raise RuntimeError("proxy exited during idle measurement")
    out["idle_after_traffic"][role]={
     "cpu_core_pct":round(
      100*(b["cpu_s"]-a["cpu_s"])/idle_elapsed,4
     ),
     "rss_mib":b["rss_mib"],
     "threads":b["threads"],
     "voluntary_cs":b["voluntary_cs"]-a["voluntary_cs"],
     "involuntary_cs":b["involuntary_cs"]-a["involuntary_cs"]
    }
'''

        edit(marker,addition+marker)

        dst=root/"ci"/f"cpu-{mode}-{phase}.py"
        compile(s,str(dst),"exec")
        dst.write_text(s)

print("MIRZA_CPU_DIAGNOSTICS_PREPARED=PASS")
