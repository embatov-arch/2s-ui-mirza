//go:build linux && cgo && with_zeptun && with_zeptun_native

package zeptun
import ("testing";"bytes")
func TestBridgeBatch(t *testing.T){
 p:=new(RouterProvider)
 var q packetQueue
 for _,v:=range []string{"abc","def","g","hijk","","lm"}{
  if !q.push(p,[]byte(v),0){t.Fatal("enqueue")}
 }
 for _,v:=range []struct{want string;seg uint16}{{"abcdefg",3},{"hijk",0},{"",0},{"lm",0}}{
  b:=make([]byte,16);n,seg,ok:=q.drainBatch(p,b)
  if !ok||string(b[:n])!=v.want||seg!=v.seg{t.Fatal(n,seg,ok)}
 }
 var stream bytesQueue
 src:=bytes.Repeat([]byte{9},65536)
 if stream.put(p,src)!=len(src){t.Fatal("put")}
 clear(src)
 if stream.read(p,src[:17])!=17||stream.read(p,src[17:])!=65519||!bytes.Equal(src,bytes.Repeat([]byte{9},65536))||p.queuedBytes!=0{t.Fatal("ownership")}
}
