package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/sagernet/sing-box/dns"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type r1Dialer struct {
	N.Dialer
	addr   string
	config *tls.Config
}

func (d r1Dialer) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	return (&tls.Dialer{Config: d.config}).DialContext(ctx, "tcp", d.addr)
}

// Hold A open on the same HTTP/2 session until AAAA has expired.
func TestR1DoHConcurrentDeadline(t *testing.T) {
	ready := make(chan string, 2)
	release := make(chan struct{})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var q mdns.Msg
		if q.Unpack(raw) != nil || r.ProtoMajor != 2 {
			http.Error(w, "bad request", 400)
			return
		}
		if q.Question[0].Name == "slow.test." {
			ready <- r.RemoteAddr
			if q.Question[0].Qtype == mdns.TypeAAAA {
				<-r.Context().Done()
				return
			}
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		response, _ := new(mdns.Msg).SetReply(&q).Pack()
		w.Header().Set("Content-Type", MimeType)
		w.Write(response)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	u, _ := url.Parse(server.URL)
	cfg := server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	cfg.NextProtos = []string{"h2"}
	tr := NewHTTPSRaw(dns.TransportAdapter{}, nil, r1Dialer{addr: u.Host, config: cfg}, u, make(http.Header), M.Socksaddr{}, nil)
	defer tr.Reset()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	query := func(ctx context.Context, name string, typ uint16) error {
		_, err := tr.Exchange(ctx, new(mdns.Msg).SetQuestion(name, typ))
		return err
	}
	recv := func() string {
		select {
		case addr := <-ready:
			return addr
		case <-ctx.Done():
			t.Fatal("request did not reach DoH server")
			return ""
		}
	}
	a := make(chan error, 1)
	go func() { a <- query(ctx, "slow.test.", mdns.TypeA) }()
	first := recv()
	short, stop := context.WithTimeout(ctx, 300*time.Millisecond)
	defer stop()
	aaaa := make(chan error, 1)
	go func() { aaaa <- query(short, "slow.test.", mdns.TypeAAAA) }()
	if recv() != first {
		t.Fatal("expected a shared HTTP/2 session")
	}
	if err := <-aaaa; !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("AAAA: %v", err)
	}
	close(release)
	if err := <-a; err != nil {
		t.Fatalf("sibling A interrupted: %v", err)
	}
	if err := query(ctx, "next.test.", mdns.TypeA); err != nil {
		t.Fatal(err)
	}
}
