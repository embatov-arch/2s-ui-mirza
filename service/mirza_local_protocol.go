package service

import (
	"encoding/json"
	"fmt"
)

// The release has no local VMess or Hysteria v1 registry entries.
// This check intentionally does not apply to historical or remote metadata.
func checkMirzaLocalProtocol(protocol string) error {
	switch protocol {
	case "vmess", "hysteria":
		return fmt.Errorf("retired local protocol %q: choose a supported protocol or delete the configuration", protocol)
	default:
		return nil
	}
}

// Validate known local native-only modes even when the core is stopped. Never
// replace a requested relay mode by a different reliability model. Retired
// Hysteria2 profiles are the sole exception: the native adapter already maps
// all three to the identical standard BBRv2 policy, so remove that dead key.
func checkMirzaLocalOptions(protocol string, inbound bool, raw *json.RawMessage) error {
	if err := checkMirzaLocalProtocol(protocol); err != nil {
		return err
	}
	if protocol != "tuic" && protocol != "hysteria2" && !(protocol == "naive" && inbound) {
		return nil
	}
	var fields map[string]json.RawMessage
	if len(*raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(*raw, &fields); err != nil {
		return err
	}
	stringField := func(name string) (string, error) {
		var value string
		if data, ok := fields[name]; ok {
			if err := json.Unmarshal(data, &value); err != nil {
				return "", fmt.Errorf("%s: %w", name, err)
			}
		}
		return value, nil
	}
	boolField := func(name string) (bool, error) {
		var value bool
		if data, ok := fields[name]; ok {
			if err := json.Unmarshal(data, &value); err != nil {
				return false, fmt.Errorf("%s: %w", name, err)
			}
		}
		return value, nil
	}
	switch protocol {
	case "tuic":
		cc, err := stringField("congestion_control")
		if err != nil {
			return err
		}
		switch cc {
		case "", "bbr", "cubic", "new_reno":
		default:
			return fmt.Errorf("TUIC: unsupported native congestion_control %q", cc)
		}
		early, err := boolField("zero_rtt_handshake")
		if err != nil {
			return err
		}
		if early {
			return fmt.Errorf("TUIC: 0-RTT is not implemented in Mirza; turn it off")
		}
		if !inbound {
			mode, err := stringField("udp_relay_mode")
			if err != nil {
				return err
			}
			if mode != "" && mode != "native" {
				return fmt.Errorf("TUIC: udp_relay_mode %q is not implemented; select native DATAGRAM", mode)
			}
			uot, err := boolField("udp_over_stream")
			if err != nil {
				return err
			}
			if uot && mode != "" {
				return fmt.Errorf("TUIC: udp_over_stream conflicts with udp_relay_mode")
			}
		}
	case "naive":
		cc, err := stringField("quic_congestion_control")
		if err != nil {
			return err
		}
		switch cc {
		case "", "bbr", "cubic", "reno":
		default:
			return fmt.Errorf("Naive inbound: unsupported Mirza quic_congestion_control %q", cc)
		}
	case "hysteria2":
		if _, ok := fields["bbr_profile"]; !ok {
			return nil
		}
		profile, err := stringField("bbr_profile")
		if err != nil {
			return err
		}
		switch profile {
		case "", "standard", "conservative", "aggressive":
		default:
			return fmt.Errorf("Hysteria2: unknown bbr_profile %q", profile)
		}
		delete(fields, "bbr_profile")
		cleaned, err := json.Marshal(fields)
		if err != nil {
			return err
		}
		*raw = cleaned
	}
	return nil
}
