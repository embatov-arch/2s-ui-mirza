package service

import (
	"encoding/json"
	"testing"
)

func TestMirzaLocalProtocolRetirement(t *testing.T) {
	for _, protocol := range []string{"vmess", "hysteria"} {
		if checkMirzaLocalProtocol(protocol) == nil {
			t.Fatalf("retired protocol accepted: %s", protocol)
		}
	}
	for _, protocol := range []string{"hysteria2", "tuic", "naive", "vless", "anytls", "mieru", "direct", "selector", "urltest"} {
		if err := checkMirzaLocalProtocol(protocol); err != nil {
			t.Fatal(protocol, err)
		}
	}
}

func TestMirzaLocalOptions(t *testing.T) {
	for _, tc := range []struct {
		protocol string
		inbound  bool
		options  string
		valid    bool
	}{
		{"tuic", true, `{"congestion_control":"bbr"}`, true},
		{"tuic", false, `{"congestion_control":"cubic","udp_relay_mode":"native"}`, true},
		{"tuic", false, `{"congestion_control":"new_reno","udp_over_stream":true}`, true},
		{"tuic", false, `{"udp_relay_mode":"quic"}`, false},
		{"tuic", false, `{"udp_over_stream":true,"udp_relay_mode":"native"}`, false},
		{"tuic", true, `{"zero_rtt_handshake":true}`, false},
		{"tuic", false, `{"zero_rtt_handshake":true}`, false},
		{"tuic", false, `{"congestion_control":"bbr2"}`, false},
		{"naive", true, `{"quic_congestion_control":"bbr2_variant"}`, false},
		{"naive", true, `{"quic_congestion_control":"bbr2"}`, false},
		{"naive", true, `{"quic_congestion_control":"bbr"}`, true},
		{"naive", false, `{"quic_congestion_control":"bbr2"}`, true},
		{"hysteria2", false, `{"bbr_profile":"unknown"}`, false},
		{"hysteria2", true, `{"bbr_profile":"conservative","listen_port":443}`, true},
		{"hysteria2", false, `{"bbr_profile":"aggressive","password":"a"}`, true},
	} {
		t.Run(tc.protocol+tc.options, func(t *testing.T) {
			raw := json.RawMessage(tc.options)
			err := checkMirzaLocalOptions(tc.protocol, tc.inbound, &raw)
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v, error=%v", tc.valid, err)
			}
			if tc.valid && tc.protocol == "hysteria2" {
				var got, original map[string]json.RawMessage
				_ = json.Unmarshal(raw, &got)
				_ = json.Unmarshal([]byte(tc.options), &original)
				delete(original, "bbr_profile")
				if len(got) != len(original) {
					t.Fatal("wrong fields", got)
				}
				for k, v := range original {
					if string(got[k]) != string(v) {
						t.Fatal("changed unrelated field", k)
					}
				}
			} else if string(raw) != tc.options {
				t.Fatal("unrelated or refused options modified")
			}
		})
	}
}
