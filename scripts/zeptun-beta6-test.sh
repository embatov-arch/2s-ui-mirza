#!/usr/bin/env bash
set -eu
cd "$1"
c=zbc$$; s=zbs$$; p=; server=
cleanup(){
 for id in "$p" "$server"; do
  if [[ -n "$id" ]]; then kill "$id" 2>/dev/null || true; wait "$id" 2>/dev/null || true; fi
 done
 if [[ ${made_s:-} == yes ]]; then ip netns del "$s"; fi
 if [[ ${made_c:-} == yes ]]; then ip netns del "$c"; fi
}
trap cleanup EXIT
ip netns add "$c"; made_c=yes
ip netns add "$s"; made_s=yes
ip -n "$c" link add eth0 type veth peer name eth0s netns "$s"
ip -n "$s" link set eth0s name eth0
for n in "$c" "$s"; do ip -n "$n" link set lo up; ip -n "$n" link set eth0 up; done
ip -n "$c" addr add 10.88.0.2/24 dev eth0
ip -n "$s" addr add 10.88.0.1/24 dev eth0
ip -n "$c" route add default via 10.88.0.1
ip netns exec "$s" timeout 28 python3 -u - >echo.log 2>&1 <<'PY' &
import socket,select
t=socket.socket()
u=socket.socket(type=socket.SOCK_DGRAM)
for x in [t,u]:x.bind(('10.88.0.1',55121))
t.listen()
while True:
 for x in select.select([t,u],[],[])[0]:
  if x==t:
   conn,a=t.accept()
   with conn:conn.sendall(conn.recv(1024))
  else:
   data,a=u.recvfrom(65535)
   u.sendto(data,a)
PY
server=$!
ip netns exec "$c" timeout -k 2 25 ./sing-box-zeptun run -c lab.json >engine.log 2>&1 &
p=$!
sleep 2
tail -10 engine.log
kill -0 "$p"
grep -i "native Zeptun TUN started" engine.log
ip -n "$c" route add 10.88.0.1/32 dev tun0 src 172.19.0.1 table 200
ip -n "$c" rule add pref 100 uidrange 65534-65534 lookup 200
ip -n "$c" route get 10.88.0.1 uid 65534 | grep 'dev tun0'
ip -n "$c" route get 10.88.0.1 uid 0 | grep 'dev eth0'
ip netns exec "$c" setpriv --reuid=65534 --regid=65534 --clear-groups python3 - <<'PY'
import os,socket
for kind in [socket.SOCK_STREAM,socket.SOCK_DGRAM]:
 with socket.socket(type=kind) as x:
  x.settimeout(4)
  x.connect(('10.88.0.1',55121))
  b=os.urandom(48)
  x.sendall(b)
  r=x.recv(1024)
  if r!=b:raise RuntimeError('echo mismatch')
  print(kind.name,'echo OK')
PY
ip -n "$c" -s link show tun0
echo "LAB PASS"
