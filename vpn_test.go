package main

// vpn.go: reading the config, the privileges the tunnel needs, and the connect script
// for each kind. The nft ruleset, endpoint parsing and the openvpn route handling are
// pinned down in network_test.go, next to the generator they share with egress-only
// envs.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func vpnManifest(t *testing.T, vpn string) *Manifest {
	t.Helper()
	m, err := Parse([]byte("schema = 1\nname = \"v\"\ntools = [\"nmap\"]\n" + vpn))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestVPNConfigBodyReadsAPathRelativeToTheManifest(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "lab.ovpn"), []byte("remote 10.0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := vpnManifest(t, "[vpn]\nkind = \"openvpn\"\nconfig = \"lab.ovpn\"\n")
	b, err := m.vpnConfigBody(dir)
	if err != nil || string(b) != "remote 10.0.0.1\n" {
		t.Fatalf("got %q, %v", b, err)
	}
	if _, err := m.vpnConfigBody(t.TempDir()); err == nil {
		t.Error("a config that is not there was read")
	}
}

// A secret handle is read from the tmpfs stage only: never from disk, and a secret
// that was not staged is an error that names it rather than an empty config.
func TestVPNConfigBodyNeedsTheSecretStaged(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	m := vpnManifest(t, "[secrets]\nvpn = \"vpn.ovpn.age\"\n[vpn]\nkind = \"openvpn\"\nconfig = \"secret:vpn\"\n")
	_, err := m.vpnConfigBody(t.TempDir())
	if err == nil || !strings.Contains(err.Error(), `"vpn" is not staged`) {
		t.Fatalf("unstaged secret: %v", err)
	}
	stage, err := secretsStage(m.Name)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "vpn"), []byte("remote 10.0.0.2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := m.vpnConfigBody(t.TempDir()); err != nil || string(b) != "remote 10.0.0.2\n" {
		t.Errorf("staged secret: got %q, %v", b, err)
	}

	t.Setenv("XDG_RUNTIME_DIR", "")
	if _, err := m.vpnConfigBody(t.TempDir()); err == nil {
		t.Error("read a secret with no tmpfs to stage it in")
	}
}

func TestPolicyUndoneByNetAdmin(t *testing.T) {
	if why := vpnManifest(t, "caps = [\"NET_ADMIN\"]\n").policyUndoneBy(); why != "" {
		t.Errorf("no policy, nothing to undo, got %q", why)
	}
	for _, c := range []string{"NET_ADMIN", "ALL"} {
		m := vpnManifest(t, "caps = [\""+c+"\"]\n[network]\negress = \"deny\"\n")
		if why := m.policyUndoneBy(); !strings.Contains(why, c) {
			t.Errorf("%s with a policy: got %q", c, why)
		}
	}
	if why := vpnManifest(t, "caps = [\"NET_RAW\"]\n[network]\negress = \"deny\"\n").policyUndoneBy(); why != "" {
		t.Errorf("NET_RAW cannot undo the policy, got %q", why)
	}
}

func TestNetupScriptWireGuard(t *testing.T) {
	m := vpnManifest(t, "[vpn]\nkind = \"wireguard\"\nconfig = \"wg.conf\"\n")
	s := m.netupScript("/nix/store/p", []endpoint{{ip: "198.51.100.1", port: 51820, proto: "udp", host: "198.51.100.1"}})
	for _, want := range []string{
		"ip link add wg0 type wireguard",
		"wireguard-go wg0", // the userspace fallback
		"wg setconf wg0",
		// wg setconf rejects wg-quick's keys, so they are stripped first.
		"address|dns|mtu|table|preup|postup|predown|postdown|saveconfig) continue",
		"ini_values " + vpnConfFile + " Address",
		"ip link set wg0 up",
		"ip route replace 198.51.100.1/32 $_uplink",
		"ip route replace default dev wg0",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("wireguard script lacks %q", want)
		}
	}
	if strings.Contains(s, "openvpn") || strings.Contains(s, "tun0") {
		t.Error("wireguard script mentions openvpn or tun0")
	}
}

// An egress policy with no VPN applies the policy and stops: nothing to connect.
func TestNetupScriptPolicyOnly(t *testing.T) {
	s := vpnManifest(t, "[network]\negress = \"deny\"\n").netupScript("/nix/store/p", nil)
	if !strings.Contains(s, "nft -f "+nftFile) || !strings.HasSuffix(s, "exit 0\n") {
		t.Errorf("policy-only script:\n%s", s)
	}
	if strings.Contains(s, "openvpn --config") || strings.Contains(s, "wg setconf") {
		t.Error("policy-only script starts a tunnel")
	}
}

// The policy is egress only. A reverse shell from a target over the VPN is a NEW
// inbound connection to a listener in the env; an input hook with a drop policy would
// silently break that, the main reason a pentest env has a VPN at all.
func TestPolicyFiltersOutputOnly(t *testing.T) {
	for _, src := range []string{
		"[network]\negress = \"deny\"\n",
		"[vpn]\nkind = \"openvpn\"\nconfig = \"lab.ovpn\"\n",
	} {
		rs := vpnManifest(t, src).nftRuleset([]endpoint{{ip: "198.51.100.1", port: 1194, proto: "udp"}})
		if !strings.Contains(rs, "hook output") {
			t.Fatalf("no output hook in:\n%s", rs)
		}
		for _, hook := range []string{"hook input", "hook forward", "hook prerouting"} {
			if strings.Contains(rs, hook) {
				t.Errorf("ruleset filters inbound (%s):\n%s", hook, rs)
			}
		}
		// Replies to an accepted inbound connection leave as established traffic.
		if !strings.Contains(rs, "ct state established,related accept") {
			t.Error("replies to inbound connections are not let out")
		}
	}
}
