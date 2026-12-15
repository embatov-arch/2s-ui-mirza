#!/usr/bin/env python3
from pathlib import Path
import subprocess as sp
import sys

root = Path(sys.argv[1]).resolve()
T = root / "modules/mirzaquic-purego/transport"
F = {}

def get(p):
    return F[p] if p in F else p.read_text()

def replace(p, a, b):
    s = get(p)
    assert s.count(a) == 1, (p, a, s.count(a))
    F[p] = s.replace(a, b, 1)

# Explicit per-connection settings. Defaults remain identical to J3.
p = T / "establish_linux.go"

replace(p, "type EstablishSettings struct {", """type EstablishSettings struct {
 KeepAlive time.Duration
 InitialPacketSize int""")

replace(p,
    "func (c EstablishSettings) validate(server bool) error {",
    """func (c EstablishSettings) validate(server bool) error {
 if c.KeepAlive < 0 || (c.InitialPacketSize != 0 &&
 (c.InitialPacketSize < basePayload || c.InitialPacketSize > c.MTU)) {
  return wire.ErrInvalid
 }""")

replace(p, "cc.Payload = basePayload", """initial := basePayload
 if !h.server && h.cfg.InitialPacketSize != 0 {
  initial = h.cfg.InitialPacketSize
 }
 cc.Payload = uint64(initial)""")

replace(p,
    "s.setPathMTU(basePayload)",
    "s.setPathMTU(initial)")

replace(p,
    "SessionSettings{Local: h.params,",
    "SessionSettings{KeepAlive: h.cfg.KeepAlive, Local: h.params,")

# PING uses the existing packet encoder, congestion controller and pacing.
# No additional packet queue, goroutine or recovery mechanism.
p = T / "send_linux.go"

F[p] = get(p) + """
func (s *Sender) sendKeepAlive(now time.Duration) (SendResult,error) {
 if s.failed != nil {
  return SendResult{},s.failed
 }
 pn,ok := s.e.NextNumber(recovery.Application)
 if !ok || s.keys(recovery.Application)==nil {
  return SendResult{},wire.ErrInvalid
 }
 frame := wire.Frame{Type:wire.FramePing}
 size := uint64(s.plannedSize(recovery.Application,framePlainLen(frame)))
 if blocked := s.batchBlocked(now,0,size); blocked != NotBlocked {
  return SendResult{Blocked:blocked},nil
 }
 d,e := s.packet(recovery.Application,pn,s.slab[:s.mtu:s.mtu],frame,nil)
 if e != nil {return SendResult{},e}
 return s.e.Send(now,[]Datagram{d})
}
"""

p = T / "session_linux.go"

replace(p, "type SessionSettings struct {", """type SessionSettings struct {
 KeepAlive time.Duration""")

replace(p, "type Session struct {", """type Session struct {
 keepAlive time.Duration""")

replace(p,
    "lastActivity: c.Now,",
    "keepAlive: c.KeepAlive, lastActivity: c.Now,")

replace(p,
    "func (q *Session) idleDeadline() time.Duration {",
    """func (q *Session) keepAliveDeadline() time.Duration {
 if q.keepAlive <= 0 || q.s.e.Flight() != 0 {
  return recovery.NoTime
 }
 period := q.keepAlive
 if q.idle > 0 {
  period = min(period,max(time.Millisecond,q.idle/2))
 }
 return addTime(max(q.lastActivity,q.s.e.lastEliciting),period)
}

func (q *Session) idleDeadline() time.Duration {""")

replace(p,
    "out, e = q.s.Flush(now)",
    """out, e = q.s.Flush(now)
   if e == nil && out.Accepted == 0 &&
      out.Blocked == NotBlocked &&
      now >= q.keepAliveDeadline() {
    out,e = q.s.sendKeepAlive(now)
   }""")

replace(p,
    "at = min(at, q.s.e.Timer(true).At)",
    """at = min(at, q.s.e.Timer(true).At)
 if blocked != CongestionWindow {
  keep := q.keepAliveDeadline()
  if keep != recovery.NoTime {
   if pace,ok := q.s.e.pacer.Deadline();ok && pace > now {
    keep = max(keep,pace)
   }
   at = min(at,keep)
  }
 }""")

# Shared application settings, not a Cloudflared-specific controller.
p = T / "application_settings_linux.go"

replace(p,
    "type ApplicationOptions struct {",
    """type ApplicationOptions struct {
 KeepAlive time.Duration
 InitialPacketSize int""")

replace(p,
    "cfg := EstablishSettings{TLS:",
    """cfg := EstablishSettings{
 KeepAlive:o.KeepAlive,
 InitialPacketSize:o.InitialPacketSize,
 TLS:""")

# Real UDP test of an explicitly enabled keepalive.
# Existing default-disabled idle tests remain unchanged.
p = T / "session_test.go"

F[p] = get(p) + """
func TestMirzaExplicitKeepAlive(t *testing.T) {
 c,s,now := makeSessionPair(t,SessionCallbacks{},SessionCallbacks{},1000)

 if c.q.keepAliveDeadline()!=recovery.NoTime ||
    s.q.keepAliveDeadline()!=recovery.NoTime {
  t.Fatal("implicit keepalive enabled")
 }

 c.q.keepAlive=100*time.Millisecond
 before:=c.s.e.elicitingSent

 end:=time.Now().Add(2500*time.Millisecond)
 for time.Now().Before(end) {
  pumpSession(t,c,s,now)
 }

 if c.q.closed!=nil || s.q.closed!=nil {
  t.Fatal("idle connection lost with explicit keepalive")
 }
 if c.s.e.elicitingSent<=before {
  t.Fatal("no keepalive packets sent")
 }

 // Disable the feature and confirm that idle disposal still works.
 c.q.keepAlive=0
 if c.q.keepAliveDeadline()!=recovery.NoTime {
  t.Fatal("keepalive did not disable")
 }

 at:=c.q.idleDeadline()
 if _,e:=c.q.Flush(at);!errors.Is(e,ErrIdle) {
  t.Fatal("idle cleanup changed",e)
 }

 t.Log("MIRZA_EXPLICIT_KEEPALIVE=PASS")
}
"""

for p,s in F.items():
    p.write_text(s)

sp.check_call(["gofmt","-w",*map(str,F)])

print("MIRZA_CLOUDFLARED_WIRE_STAGE=APPLIED")
