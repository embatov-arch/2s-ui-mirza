"""Generate an isolated AES-128-GCM test package from the pinned CC0 source.

Only the cgo-free measurement binary sees the replacement. The upstream
project is experimental. Do not copy this into the release build.
"""
import os
from pathlib import Path
import re
import shutil
import subprocess as sp

root = Path.cwd()
box = root/'after/box'
q = box/'.r1-deps/quic-go'
src = root/'out/exciting/aesgcm'
dst = q/'internal/labvaes'
dst.mkdir()
for name in ['alias.go','ghash.go','gcm_noasm.go']:
    shutil.copyfile(src/name,dst/name)
shutil.copyfile(src.parent/'LICENSE',dst/'LICENSE')
shutil.copyfile(root/'ci/nq/vaes_test.go.in',dst/'lab_test.go')


def change(s, old, new, n=1):
    if s.count(old)!=n:
        raise RuntimeError(f'unexpected source near {old!r}')
    return s.replace(old,new)


# This module handles 16-byte keys only. Leave other key sizes with Go.
public=(src/'aesgcm.go').read_text()
public=public[public.index('package aesgcm'):].replace('32-byte','16-byte')
public=public.replace('AES-256','AES-128').replace('(16, 24)','(24, 32)')
(dst/'aesgcm.go').write_text(change(public,'len(key) == 32','len(key) == 16'))
impl=(src/'gcm_amd64.go').read_text().replace('AES-256','AES-128')
impl=change(impl,'[15 * 32]byte','[11 * 32]byte')
impl=change(impl,'[240]byte','[176]byte')
impl=change(impl,'range 15 {','range 11 {')
impl=impl.replace('15 AES-128','11 AES-128').replace('240 bytes','176 bytes')
impl+='\nfunc (*gcmAsm) LabVAES() {}\n'
(dst/'gcm_amd64.go').write_text(impl)

# Standard AES-128 key expansion and ten rounds on each lane. Keep every
# GHASH step, including the interleaved contributions and final tag check.
asm=(src/'gcm_amd64.s').read_text()
asm=asm[:asm.index('// Key expansion "b" step:')]
asm=change(asm,'AESKEYGENASSIST $rcon, X2, X1','AESKEYGENASSIST $rcon, X0, X1')
asm+="""
TEXT ·expandKey(SB), NOSPLIT, $0-16
    MOVQ key+0(FP), AX
    MOVQ rk+8(FP), BX
    VMOVDQU (AX), X0
    VMOVDQU X0, 0(BX)
"""
for i,rc in enumerate([1,2,4,8,16,32,64,128,27,54],1):
    asm+=f'    EXPAND_A(0x{rc:02x}, {16*i})\n'
asm+='    RET\n'
asm=asm.replace('AES256','AES128').replace('AES-256','AES-128')
for offset in (320,352,384,416):
    asm,n=re.subn(rf'(?m)^\s*(?:VAESENC\s+{offset}\(AX\), r, r;.*|ROUND[48]\({offset}\))\n','',asm)
    if n!=7:
        raise RuntimeError(f'round schedule drift: {offset}, {n}')
asm=change(asm,'VAESENCLAST 448(AX)','VAESENCLAST 320(AX)',18)
vectors=os.getenv('NQ_VECTORS')=='1'
if vectors:
    from vector import kernels,install
    asm=kernels(asm,dst)
    install(q,change)
(dst/'gcm_amd64.s').write_text(asm)

env=dict(os.environ,CGO_ENABLED='0',GOWORK='off')
def go(*args):
    sp.run(['go',*args],cwd=box,env=env,check=True)

go('test','-count=1','-v','-mod=mod','github.com/sagernet/quic-go/internal/labvaes')
suite=q/'internal/handshake/cipher_suite.go'
meter=q/'internal/handshake/lab_meter.go'
before,stats=suite.read_text(),meter.read_text()
if vectors:
    stats=change(stats,'labEnabled.Store(false)','labEnabled.Store(false)\n printVectors()')
new=change(before,'import (','''import (
    "os"
    "sync/atomic"
    vaes "github.com/sagernet/quic-go/internal/labvaes"''')
new=change(new,'aead, err := cipher.NewGCM(aes)','''var aead cipher.AEAD
    if useVAES && len(key)==16 {
        aead,err=vaes.New(key)
    } else {
        aead,err=cipher.NewGCM(aes)
    }''')
new+="""
var useVAES=os.Getenv("NQ_ENGINE")=="vaes"
var labVAESSamples atomic.Uint64
"""
for payload in ('plaintext','ciphertext'):
    anchor=f'if len({payload}) < 1000 {{ op += 2 }}'
    new=change(new,anchor,anchor+''' else if useVAES {
        if _,ok:=f.aead.(interface{ LabVAES() }); !ok {panic("unexpected software fallback")}
        labVAESSamples.Add(1)
    }''')
try:
    suite.write_text(new)
    meter.write_text(change(stats,'labEnabled.Store(false)','''labEnabled.Store(false)
    if useVAES && (suite != 0x1301 || labVAESSamples.Load()==0) {
        panic("AES-128-GCM VAES was not exercised on data packets")
    }'''))
    def build(name):
        go('build','-mod=mod','-ldflags','-checklinkname=0','-o',str(root/'out'/name),str(root/'out/meter-main.go'))
    if os.getenv('NQ_WINDOW')=='1':
        from window import compare
        compare(root,q,build)
    else:
        build('pure-probe')
finally:
    suite.write_text(before)
    meter.write_text(stats)
