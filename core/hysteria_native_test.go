//go:build with_mirzaquic_purego && linux && (amd64 || arm64)

package core

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	hy "github.com/sagernet/sing-quic/hysteria"
)

// The client intentionally uses the legacy implementation: this checks wire
// interoperability of the new native Hysteria inbound, not native-vs-native.
// The existing TestObfuscatedQUICInboundsAnswerTheirClients covers TCP, and
// TestRemovingAQUICInboundTellsItsClients covers graceful listener removal.
func TestMirzaHysteriaUDPInterop(t *testing.T) {
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echo.Close() })
	go func() {
		b := make([]byte, 65535)
		for {
			n, addr, e := echo.ReadFromUDP(b)
			if e != nil {
				return
			}
			_, _ = echo.WriteToUDP(b[:n], addr)
		}
	}()
	target := echo.LocalAddr().(*net.UDPAddr)
	cert, key := writeTestCert(t)
	for _, obfs := range []string{"", "xplus-interop"} {
		t.Run(fmt.Sprintf("obfs=%t", obfs != ""), func(t *testing.T) {
			var port int
			startTestCore(t, func() map[string]any {
				port = freeUDPPort(t)
				in := map[string]any{"type": "hysteria", "tag": "hy-native", "listen": "127.0.0.1", "listen_port": port, "up_mbps": 100, "down_mbps": 100, "users": []any{map[string]any{"name": "u", "auth_str": "p"}}, "tls": map[string]any{"enabled": true, "alpn": []string{"h3"}, "certificate_path": cert, "key_path": key}}
				if obfs != "" {
					in["obfs"] = obfs
				}
				return map[string]any{"log": map[string]any{"disabled": true}, "inbounds": []any{in}, "outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}}}
			})
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			pc, e := net.ListenPacket("udp", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer pc.Close()
			tr := &quic.Transport{Conn: pc}
			if obfs != "" {
				tr.PacketCodec = hy.NewXPlusCodec([]byte(obfs))
			}
			defer tr.Close()
			client, e := tr.Dial(ctx, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, &quic.Config{EnableDatagrams: true})
			if e != nil {
				t.Fatal(e)
			}
			defer client.CloseWithError(0, "")
			control, e := client.OpenStreamSync(ctx)
			if e != nil {
				t.Fatal(e)
			}
			_ = control.SetDeadline(time.Now().Add(8 * time.Second))
			if e = hy.WriteClientHello(control, hy.ClientHello{Auth: "p", SendBPS: 12500000, RecvBPS: 12500000}); e != nil {
				t.Fatal(e)
			}
			hello, e := hy.ReadServerHello(control)
			if e != nil || !hello.OK {
				t.Fatalf("authentication: %+v %v", hello, e)
			}
			stream, e := client.OpenStreamSync(ctx)
			if e != nil {
				t.Fatal(e)
			}
			_ = stream.SetDeadline(time.Now().Add(8 * time.Second))
			req := hy.WriteClientRequest(hy.ClientRequest{UDP: true, Host: target.IP.String(), Port: uint16(target.Port)}, nil)
			_, e = stream.Write(req.Bytes())
			req.Release()
			if e != nil {
				t.Fatal(e)
			}
			response, e := hy.ReadServerResponse(stream)
			if e != nil || !response.OK || response.UDPSessionID == 0 {
				t.Fatalf("UDP association: %+v %v", response, e)
			}
			for seq, size := range []int{120, 2500} {
				payload := bytes.Repeat([]byte{byte(seq + 17)}, size)
				chunks := (size + 899) / 900
				for i := 0; i < chunks; i++ {
					data := payload[i*900 : min((i+1)*900, size)]
					var b bytes.Buffer
					write := func(v any) {
						if e := binary.Write(&b, binary.BigEndian, v); e != nil {
							t.Fatal(e)
						}
					}
					host := target.IP.String()
					write(response.UDPSessionID)
					write(uint16(len(host)))
					b.WriteString(host)
					write(uint16(target.Port))
					write(uint16(seq + 1))
					write(uint8(i))
					write(uint8(chunks))
					write(uint16(len(data)))
					b.Write(data)
					if e := client.SendDatagram(b.Bytes()); e != nil {
						t.Fatal(e)
					}
				}
				var parts [][]byte
				received := 0
				var packetID uint16
				for {
					data, e := client.ReceiveDatagram(ctx)
					if e != nil {
						t.Fatalf("UDP echo %d bytes: %v", size, e)
					}
					b := bytes.NewReader(data)
					read := func(v any) {
						if e := binary.Read(b, binary.BigEndian, v); e != nil {
							t.Fatal(e)
						}
					}
					var sid uint32
					var hostLen, remotePort, seqNo, dataLen uint16
					var index, total uint8
					read(&sid)
					read(&hostLen)
					host := make([]byte, hostLen)
					if _, e = io.ReadFull(b, host); e != nil {
						t.Fatal(e)
					}
					read(&remotePort)
					read(&seqNo)
					read(&index)
					read(&total)
					read(&dataLen)
					if sid != response.UDPSessionID || string(host) != target.IP.String() || remotePort != uint16(target.Port) || total == 0 || index >= total || int(dataLen) != b.Len() {
						t.Fatalf("bad Hysteria UDP response: %x", data)
					}
					if parts == nil {
						parts = make([][]byte, int(total))
						packetID = seqNo
					}
					if int(total) != len(parts) || packetID != seqNo {
						t.Fatal("fragment identity changed")
					}
					if parts[index] == nil {
						parts[index] = make([]byte, dataLen)
						if _, e = io.ReadFull(b, parts[index]); e != nil {
							t.Fatal(e)
						}
						received++
					}
					if received == len(parts) {
						break
					}
				}
				if actual := bytes.Join(parts, nil); !bytes.Equal(actual, payload) {
					t.Fatalf("UDP echo mismatch: got %d want %d", len(actual), size)
				}
			}
		})
	}
}
