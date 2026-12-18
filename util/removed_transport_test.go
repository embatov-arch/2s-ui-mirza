package util

import (
	"encoding/base64"
	"testing"
)

func TestRejectV2RayQUICLinks(t *testing.T) {
	for _, link := range []string{
		"vless://u@example.com:443?type=quic",
		"trojan://p@example.com:443?type=QUIC",
		"vmess://" + base64.StdEncoding.EncodeToString([]byte(`{"add":"example.com","port":"443","id":"u","net":"quic"}`)),
	} {
		for _, parse := range []func(string, int) (*map[string]interface{}, string, error){GetOutbound, GetOutboundForClash} {
			if out, _, err := parse(link, 0); err == nil || out != nil {
				t.Errorf("accepted unsupported link %q as %v", link, out)
			}
		}
	}
}
