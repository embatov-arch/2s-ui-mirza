package service

import "testing"

func TestRejectRetiredOpenVPNKey(t *testing.T) {
	var server ServerService
	if lines, err := server.GenKeypair("openvpn", ""); err == nil || len(lines) != 0 {
		t.Fatal("OpenVPN key generation should be unavailable")
	}
}
