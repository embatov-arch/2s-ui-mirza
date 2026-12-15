//go:build with_mirzaquic_purego && linux && (amd64 || arm64)

package core

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
 "os"
	"strconv"
	"testing"
	"time"

	"golang.org/x/net/proxy"
)

// Exercise the real panel inbound and the registered sing-box outbound in all
// three directions. The original implementation is an independent wire peer,
// not an alternate engine inside the selected native path.
func TestMirzaHysteria2BidirectionalInterop(t *testing.T){
 testMirzaHysteria2Modes(t,[]string{"plain","salamander"})
}
func TestMirzaHysteria2Realm(t *testing.T){
 testMirzaHysteria2Modes(t,[]string{"realm","realm-salamander"})
}
func TestMirzaHysteria2Gecko(t *testing.T){
 testMirzaHysteria2Modes(t,[]string{"gecko","gecko-sized","realm-gecko"})
}
func TestMirzaHysteria2ExplicitOptions(t *testing.T){
 testMirzaHysteria2Modes(t,[]string{"quic-options","quic-options-salamander"})
}
func testMirzaHysteria2Modes(t *testing.T,modes []string) {
 testMirzaHysteria2ModesProfile(t,modes,false)
}
func TestMirzaHysteria2ChromeParrot(t *testing.T){
 testMirzaHysteria2ModesProfile(t,[]string{"plain","salamander","gecko","gecko-sized","realm","realm-salamander","realm-gecko"},true)
}
func TestMirzaHysteria2Default(t *testing.T){
 testMirzaHysteria2ModesProfile(t,[]string{"plain"},true,true)
}
func testMirzaHysteria2ModesProfile(t *testing.T,modes []string,chrome bool,defaults ...bool) {
 useDefaults:=len(defaults)>0&&defaults[0]
	target := echoServer(t)
	cert, key := writeTestCert(t)
	udpEcho, e := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = udpEcho.Close() })
	go func() {
		b := make([]byte, 65535)
		for {
			n, a, e := udpEcho.ReadFromUDP(b)
			if e != nil {
				return
			}
			_, _ = udpEcho.WriteToUDP(b[:n], a)
		}
	}()
	for _, mode := range modes {
		for _, pair := range [][2]string{{"1", "1"}, {"1", "0"}, {"0", "1"}} {
 if chrome&&pair[1]!="1"{continue}
 if useDefaults&&(pair[0]!="1"||pair[1]!="1"){continue}
			t.Run(fmt.Sprintf("native-server-%s-native-client-%s-%s", pair[0], pair[1], mode), func(t *testing.T) {
				t.Setenv("MQ_HYSTERIA2_SERVER", pair[0])
				t.Setenv("MQ_HYSTERIA2_CLIENT", pair[1])
 if useDefaults{
  if e:=os.Unsetenv("MQ_HYSTERIA2_SERVER");e!=nil{t.Fatal(e)}
  if e:=os.Unsetenv("MQ_HYSTERIA2_CLIENT");e!=nil{t.Fatal(e)}
 }
				var serverPort int
 var realmControl *mqRealmTestControl
 if mode=="realm"||mode=="realm-salamander"||mode=="realm-gecko"{realmControl=newMQRealmTestControl(t)}
				startTestCore(t, func() map[string]any {
					serverPort = freeUDPPort(t)
					in := map[string]any{"type": "hysteria2", "tag": "hy2-in", "listen": "127.0.0.1", "listen_port": serverPort, "users": []any{map[string]any{"name": "u", "password": "p"}}, "up_mbps": 100, "down_mbps": 100, "tls": map[string]any{"enabled": true, "alpn": []string{"h3"}, "certificate_path": cert, "key_path": key}}
					if mode=="salamander"||mode=="realm-salamander"||mode=="quic-options-salamander"{in["obfs"]=map[string]any{"type":"salamander","password":"interop"}}
 if mode=="quic-options"||mode=="quic-options-salamander"{in["keep_alive_period"]="200ms";in["initial_packet_size"]=1232;in["idle_timeout"]="1s"}
 if mode=="gecko"||mode=="gecko-sized"||mode=="realm-gecko"{in["obfs"]=map[string]any{"type":"gecko","password":"interop"};if mode=="gecko-sized"{in["obfs"]=map[string]any{"type":"gecko","password":"interop","min_packet_size":600,"max_packet_size":1000}}}
 if realmControl!=nil{in["realm"]=realmControl.options();in["listen"]="0.0.0.0"}
					return map[string]any{"log": map[string]any{"disabled": true}, "inbounds": []any{in}, "outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}}}
				})
				if realmControl!=nil{realmControl.wait(t)}
 var mixedPort int
				startTestCore(t, func() map[string]any {
					mixedPort = freeTCPPort(t)
					out := map[string]any{"type": "hysteria2", "tag": "out", "disable_chrome_parrot": !chrome, "server": "127.0.0.1", "server_port": serverPort, "password": "p", "up_mbps": 100, "down_mbps": 100, "tls": map[string]any{"enabled": true, "server_name": "t.example.com", "alpn": []string{"h3"}, "certificate_path": cert}}
					if mode=="salamander"||mode=="realm-salamander"||mode=="quic-options-salamander"{out["obfs"]=map[string]any{"type":"salamander","password":"interop"}}
 if mode=="quic-options"||mode=="quic-options-salamander"{out["keep_alive_period"]="200ms";out["initial_packet_size"]=1232;out["idle_timeout"]="1s"}
 if mode=="gecko"||mode=="gecko-sized"||mode=="realm-gecko"{out["obfs"]=map[string]any{"type":"gecko","password":"interop"};if mode=="gecko-sized"{out["obfs"]=map[string]any{"type":"gecko","password":"interop","min_packet_size":600,"max_packet_size":1000}}}
 if realmControl!=nil{out["realm"]=realmControl.options();delete(out,"server");delete(out,"server_port")}
					return map[string]any{"log": map[string]any{"disabled": true}, "inbounds": []any{map[string]any{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": mixedPort}}, "outbounds": []any{out}}
				})
				address := net.JoinHostPort("127.0.0.1", strconv.Itoa(mixedPort))
				socks, e := proxy.SOCKS5("tcp", address, nil, proxy.Direct)
				if e != nil {
					t.Fatal(e)
				}
				conn, e := socks.Dial("tcp", target.String())
				if e != nil {
					t.Fatal(e)
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
				payload := bytes.Repeat([]byte("mirza-h3"), 1024)
				if _, e = conn.Write(payload); e != nil {
					t.Fatal(e)
				}
				got := make([]byte, len(payload))
				if _, e = io.ReadFull(conn, got); e != nil || !bytes.Equal(got, payload) {
					t.Fatalf("TCP echo mismatch: %v", e)
				}
                if mode=="quic-options"||mode=="quic-options-salamander"{
                    // No application traffic across more than the configured idle interval.
                    time.Sleep(1500*time.Millisecond)
                    if _,e=conn.Write(payload);e!=nil{t.Fatalf("after idle write: %v",e)}
                    if _,e=io.ReadFull(conn,got);e!=nil||!bytes.Equal(got,payload){t.Fatalf("after idle echo: %v",e)}
                }
				mirzaHysteria2SOCKSUDP(t, address, udpEcho.LocalAddr().(*net.UDPAddr))
 if useDefaults{t.Log("MIRZA_HY2_DEFAULT_TCP_UDP=PASS")}
 if chrome{t.Logf("MIRZA_HY2_CHROME=PASS mode=%s server=%s client=%s",mode,pair[0],pair[1])}
 t.Logf("MIRZA_HY2_MODE=PASS mode=%s server=%s client=%s",mode,pair[0],pair[1])
			})
		}
	}
}
func mirzaHysteria2SOCKSUDP(t *testing.T, address string, dst *net.UDPAddr) {
	t.Helper()
	control, e := net.DialTimeout("tcp", address, 5*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer control.Close()
	_ = control.SetDeadline(time.Now().Add(20 * time.Second))
	if _, e = control.Write([]byte{5, 1, 0}); e != nil {
		t.Fatal(e)
	}
	var method [2]byte
	if _, e = io.ReadFull(control, method[:]); e != nil || method != [2]byte{5, 0} {
		t.Fatalf("SOCKS greeting: %v %v", method, e)
	}
	if _, e = control.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); e != nil {
		t.Fatal(e)
	}
	var reply [4]byte
	if _, e = io.ReadFull(control, reply[:]); e != nil || reply[0] != 5 || reply[1] != 0 {
		t.Fatalf("SOCKS UDP associate: %v %v", reply, e)
	}
	var ip net.IP
	switch reply[3] {
	case 1:
		ip = make(net.IP, 4)
	case 4:
		ip = make(net.IP, 16)
	default:
		t.Fatalf("unexpected UDP relay address type: %d", reply[3])
	}
	if _, e = io.ReadFull(control, ip); e != nil {
		t.Fatal(e)
	}
	var port [2]byte
	if _, e = io.ReadFull(control, port[:]); e != nil {
		t.Fatal(e)
	}
	if ip.IsUnspecified() {
		ip = net.IPv4(127, 0, 0, 1)
	}
	relay := &net.UDPAddr{IP: ip, Port: int(binary.BigEndian.Uint16(port[:]))}
	pc, e := net.DialUDP("udp", nil, relay)
	if e != nil {
		t.Fatal(e)
	}
	defer pc.Close()
	_ = pc.SetDeadline(time.Now().Add(15 * time.Second))
	for i, size := range []int{120, 2500} {
		payload := bytes.Repeat([]byte{byte(40 + i)}, size)
		packet := []byte{0, 0, 0, 1}
		packet = append(packet, dst.IP.To4()...)
		packet = binary.BigEndian.AppendUint16(packet, uint16(dst.Port))
		packet = append(packet, payload...)
		if _, e = pc.Write(packet); e != nil {
			t.Fatal(e)
		}
		got := make([]byte, 65535)
		n, e := pc.Read(got)
		if e != nil || n < 10 || got[0] != 0 || got[1] != 0 || got[2] != 0 || got[3] != 1 || !bytes.Equal(got[10:n], payload) {
			t.Fatalf("UDP echo %d bytes: n=%d err=%v", size, n, e)
		}
	}
}
