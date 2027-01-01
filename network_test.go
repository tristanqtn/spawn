package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestNetworkValidationRejects(t *testing.T) {
	bad := map[string]string{
		"unknown egress mode": `[network]` + "\n" + `egress = "maybe"`,
		// vpn-only egress with no VPN would drop everything forever.
		"vpn egress with no vpn": `[network]` + "\n" + `egress = "vpn"`,
		"allow not an address":   `[network]` + "\n" + `allow = ["example.com"]`,
		"allow bad cidr":         `[network]` + "\n" + `allow = ["10.0.0.0/99"]`,
		"allow bad proto":        `[network]` + "\n" + `allow = ["sctp:1"]`,
		"unknown vpn kind":       `[vpn]` + "\n" + `kind = "ipsec"` + "\n" + `config = "./x.conf"`,
		"vpn with no config":     `[vpn]` + "\n" + `kind = "openvpn"`,
		"vpn dns not an ip":      `[vpn]` + "\n" + `kind = "openvpn"` + "\n" + `config = "./x"` + "\n" + `dns = ["ns.lab"]`,
		// A secret handle that names nothing is a typo that would otherwise surface
		// as a missing file much later.
		"vpn secret not declared": `[vpn]` + "\n" + `kind = "openvpn"` + "\n" + `config = "secret:nope"`,
	}
	for why, field := range bad {
		src := "schema = 1\nname = \"x\"\ntools = [\"nmap\"]\n" + field + "\n"
		if _, err := Parse([]byte(src)); err == nil {
			t.Errorf("%s: accepted", why)
		}
	}

	ok := "schema = 1\nname = \"x\"\ntools = [\"nmap\"]\n" +
		"[network]\negress = \"deny\"\nallow = [\"10.10.0.0/16\", \"1.1.1.1\", \"udp:53\", \"tcp:443\"]\n"
	if _, err := Parse([]byte(ok)); err != nil {
		t.Errorf("rejected a valid policy: %v", err)
	}
}

// A declared VPN implies vpn-only egress, so the common case needs no [network].
func TestEffectiveEgress(t *testing.T) {
	plain := mustParse(t, "schema = 1\nname = \"x\"\ntools = [\"nmap\"]")
	if plain.effectiveEgress() != egressAllow {
		t.Error("an env with no policy should not get a firewall")
	}
	if plain.nftRuleset(nil) != "" {
		t.Error("allow-mode must generate no ruleset at all")
	}

	vpn := mustParse(t, "schema = 1\nname = \"x\"\ntools = [\"nmap\"]\n"+
		"[vpn]\nkind = \"openvpn\"\nconfig = \"./lab.ovpn\"\n")
	if vpn.effectiveEgress() != egressVPN {
		t.Error("a declared VPN should imply vpn-only egress")
	}

	// Opting out is explicit, and then there is no firewall.
	off := mustParse(t, "schema = 1\nname = \"x\"\ntools = [\"nmap\"]\n"+
		"[vpn]\nkind = \"openvpn\"\nconfig = \"./lab.ovpn\"\nkill_switch = false\n")
	if off.effectiveEgress() != egressAllow {
		t.Errorf("kill_switch = false should leave egress open, got %q", off.effectiveEgress())
	}
}

// The VPN and the firewall need privileges; spawn adds them rather than letting the
// user discover that nftables silently did nothing.
func TestNetworkAddsItsPackagesAndPrivileges(t *testing.T) {
	m := mustParse(t, "schema = 1\nname = \"x\"\ntools = [\"nmap\"]\n"+
		"[vpn]\nkind = \"wireguard\"\nconfig = \"./wg.conf\"\n")
	for _, want := range []string{"nftables", "iproute2", "wireguard-tools", "wireguard-go"} {
		if !m.has(want) {
			t.Errorf("a wireguard VPN did not pull in %s", want)
		}
	}
	// NET_RAW yes; NET_ADMIN never -- see TestEgressPolicyDoesNotHandTheEnvTheKeys.
	if contains(m.Caps, "NET_ADMIN") || !contains(m.Caps, "NET_RAW") {
		t.Errorf("caps = %v, want NET_RAW and not NET_ADMIN", m.Caps)
	}
	if !contains(m.Devices, "/dev/net/tun") {
		t.Errorf("devices = %v, want /dev/net/tun", m.Devices)
	}
	// Declaring them as well must not duplicate them.
	dup := mustParse(t, "schema = 1\nname = \"x\"\ntools = [\"nmap\"]\n"+
		"caps = [\"NET_ADMIN\"]\ndevices = [\"/dev/net/tun\"]\n"+
		"[vpn]\nkind = \"openvpn\"\nconfig = \"./x.ovpn\"\n")
	if n := count(dup.Caps, "NET_ADMIN"); n != 1 {
		t.Errorf("NET_ADMIN appears %d times", n)
	}
	if n := count(dup.Devices, "/dev/net/tun"); n != 1 {
		t.Errorf("/dev/net/tun appears %d times", n)
	}
}

// The ruleset is the kill switch. Every claim it makes is checked here, because the
// integration test can only prove one configuration at a time.
func TestNftRulesetVPNMode(t *testing.T) {
	m := mustParse(t, "schema = 1\nname = \"x\"\ntools = [\"nmap\"]\n"+
		"[vpn]\nkind = \"openvpn\"\nconfig = \"./lab.ovpn\"\n"+
		"[network]\nallow = [\"10.10.0.0/16\", \"udp:53\"]\n")
	rs := m.nftRuleset([]endpoint{{ip: "203.0.113.7", port: 1194, proto: "udp"}})

	for _, want := range []string{
		"policy drop;",                            // default deny, not default allow
		`oifname "lo" accept`,                     // loopback is not egress
		`oifname "tun0" accept`,                   // the tunnel
		"ip daddr 203.0.113.7 udp dport 1194 acc", // the pinned endpoint hole
		"ip daddr 10.10.0.0/16 accept",            // an explicit exception
		"udp dport 53 accept",
		"ct state established,related accept",
		"spawn-dropped", // auditable, which M4 needs
	} {
		if !strings.Contains(rs, want) {
			t.Errorf("ruleset missing %q:\n%s", want, rs)
		}
	}
	// It must not permit anything by hostname: name resolution is the classic leak.
	if strings.Contains(rs, "example") || strings.Contains(rs, "lab.ovpn") {
		t.Errorf("ruleset references a name rather than an address:\n%s", rs)
	}
}

// deny mode is M4's agent sandbox: no tunnel, nothing out but explicit exceptions.
func TestNftRulesetDenyMode(t *testing.T) {
	m := mustParse(t, "schema = 1\nname = \"x\"\ntools = [\"nmap\"]\n"+
		"[network]\negress = \"deny\"\nallow = [\"1.1.1.1\"]\n")
	rs := m.nftRuleset(nil)
	if !strings.Contains(rs, "policy drop;") {
		t.Error("deny mode must default-drop")
	}
	if strings.Contains(rs, "tun0") || strings.Contains(rs, "wg0") {
		t.Errorf("deny mode must not reference a tunnel:\n%s", rs)
	}
	if !strings.Contains(rs, "ip daddr 1.1.1.1 accept") {
		t.Error("deny mode dropped its allow list")
	}
}

func TestWireguardUsesItsOwnInterface(t *testing.T) {
	m := mustParse(t, "schema = 1\nname = \"x\"\ntools = [\"nmap\"]\n"+
		"[vpn]\nkind = \"wireguard\"\nconfig = \"./wg.conf\"\n")
	rs := m.nftRuleset(nil)
	if !strings.Contains(rs, `oifname "wg0" accept`) {
		t.Errorf("wireguard ruleset should name wg0:\n%s", rs)
	}
	if strings.Contains(rs, "tun0") {
		t.Error("wireguard ruleset should not name tun0")
	}
}

// Endpoint parsing is what keeps the hole in the firewall small. If it silently found
// nothing, the tunnel could never connect; if it found too much, the hole is wide.
func TestParseEndpointsOpenVPN(t *testing.T) {
	resolve := func(host string) ([]net.IP, error) {
		if host == "vpn.lab.example" {
			return []net.IP{net.ParseIP("198.51.100.4")}, nil
		}
		return nil, fmt.Errorf("unexpected lookup of %q", host)
	}

	eps, err := parseEndpoints("openvpn", "client\ndev tun\nproto tcp\nremote vpn.lab.example 443 tcp\n", resolve)
	if err != nil {
		t.Fatal(err)
	}
	if len(eps) != 1 || eps[0].ip != "198.51.100.4" || eps[0].port != 443 || eps[0].proto != "tcp" {
		t.Errorf("got %+v", eps)
	}

	// The default port and protocol, when the config omits them.
	eps, err = parseEndpoints("openvpn", "remote 203.0.113.9\n", resolve)
	if err != nil {
		t.Fatal(err)
	}
	if eps[0].port != 1194 || eps[0].proto != "udp" {
		t.Errorf("OpenVPN defaults wrong: %+v", eps[0])
	}

	// Multiple remotes are a failover list, so all of them need a hole.
	eps, err = parseEndpoints("openvpn", "remote 203.0.113.1 1194\nremote 203.0.113.2 1195\n", resolve)
	if err != nil || len(eps) != 2 {
		t.Errorf("failover remotes: %+v (%v)", eps, err)
	}

	// A config with no remote cannot be made safe, so it must be an error rather
	// than a ruleset that blocks the tunnel it is meant to permit.
	if _, err := parseEndpoints("openvpn", "client\ndev tun\n", resolve); err == nil {
		t.Error("a config with no remote should be rejected")
	}
}

func TestParseEndpointsWireGuard(t *testing.T) {
	conf := "[Interface]\nPrivateKey = x\nAddress = 10.44.0.2/24\n\n" +
		"[Peer]\nPublicKey = y\nEndpoint = 192.0.2.50:51820\nAllowedIPs = 0.0.0.0/0\n"
	eps, err := parseEndpoints("wireguard", conf, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(eps) != 1 || eps[0].ip != "192.0.2.50" || eps[0].port != 51820 || eps[0].proto != "udp" {
		t.Errorf("got %+v", eps)
	}
	if _, err := parseEndpoints("wireguard", "[Interface]\nPrivateKey = x\n", nil); err == nil {
		t.Error("a peerless config should be rejected")
	}
	if _, err := parseEndpoints("wireguard", "[Peer]\nEndpoint = 192.0.2.50\n", nil); err == nil {
		t.Error("an endpoint without a port should be rejected")
	}
}

// An IPv6-only endpoint would produce an ip (v4) rule that never matches, so it must
// be reported rather than silently generating a firewall the tunnel cannot cross.
func TestParseEndpointsRejectsIPv6Only(t *testing.T) {
	resolve := func(string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("2001:db8::1")}, nil
	}
	if _, err := parseEndpoints("openvpn", "remote vpn6.example 1194\n", resolve); err == nil {
		t.Error("an IPv6-only endpoint should be an error, not a silent no-op")
	}
}

// The kill switch allows no DNS out, so a hostname remote left in the config makes the
// env's VPN client fail to resolve it and the tunnel never comes up. The staged config
// must name the endpoint by the SAME IP the firewall pinned. A literal IP is untouched.
func TestPinRemotesRewritesHostToPinnedIP(t *testing.T) {
	resolve := func(host string) ([]net.IP, error) {
		switch host {
		case "edge.hackthebox.eu":
			return []net.IP{net.ParseIP("154.57.166.111")}, nil
		case "wg.example":
			return []net.IP{net.ParseIP("198.51.100.9")}, nil
		}
		return nil, fmt.Errorf("unexpected lookup of %q", host)
	}

	// OpenVPN: the host becomes the pinned IP; port and proto survive untouched.
	conf := "client\ndev tun\nproto udp\nremote edge.hackthebox.eu 1337\ncomp-lzo\n"
	eps, err := parseEndpoints("openvpn", conf, resolve)
	if err != nil {
		t.Fatal(err)
	}
	got := pinRemotes("openvpn", conf, eps)
	if !strings.Contains(got, "remote 154.57.166.111 1337") {
		t.Errorf("host not pinned to IP:\n%s", got)
	}
	if strings.Contains(got, "edge.hackthebox.eu") {
		t.Errorf("hostname still present, env cannot resolve it:\n%s", got)
	}
	// Nothing but the remote line changed.
	if !strings.Contains(got, "comp-lzo") || !strings.Contains(got, "proto udp") {
		t.Errorf("rewrite disturbed other directives:\n%s", got)
	}

	// A literal-IP remote is left exactly as written.
	lit := "remote 203.0.113.9 1194\n"
	le, err := parseEndpoints("openvpn", lit, resolve)
	if err != nil {
		t.Fatal(err)
	}
	if out := pinRemotes("openvpn", lit, le); out != lit {
		t.Errorf("a literal IP should be untouched: %q", out)
	}

	// WireGuard: the host part of Endpoint is pinned, the port kept.
	wg := "[Interface]\nPrivateKey = x\nAddress = 10.44.0.2/24\n\n" +
		"[Peer]\nEndpoint = wg.example:51820\nAllowedIPs = 0.0.0.0/0\n"
	we, err := parseEndpoints("wireguard", wg, resolve)
	if err != nil {
		t.Fatal(err)
	}
	wgot := pinRemotes("wireguard", wg, we)
	if !strings.Contains(wgot, "Endpoint = 198.51.100.9:51820") || strings.Contains(wgot, "wg.example") {
		t.Errorf("WireGuard endpoint not pinned:\n%s", wgot)
	}
}

// The script's ordering is the safety property: policy before connect.
func TestNetupScriptAppliesPolicyBeforeConnecting(t *testing.T) {
	m := mustParse(t, "schema = 1\nname = \"x\"\ntools = [\"nmap\"]\n"+
		"[vpn]\nkind = \"openvpn\"\nconfig = \"./lab.ovpn\"\n")
	s := m.netupScript("/nix/store/p", []endpoint{{ip: "203.0.113.7", port: 1194, proto: "udp"}})
	nft, ovpn := strings.Index(s, "nft -f"), strings.Index(s, "openvpn --mssfix 1400 mtu --config")
	if nft < 0 || ovpn < 0 {
		t.Fatalf("script is missing a step:\n%s", s)
	}
	if nft > ovpn {
		t.Error("the policy must be applied BEFORE the tunnel starts, or it leaks during the handshake")
	}
	// A failure to apply the policy must abort rather than connect unprotected.
	if !strings.Contains(s, "FAILED to apply the egress policy") {
		t.Error("the script does not abort when the policy cannot be applied")
	}
	// And a tunnel that never arrives must not look like success.
	if !strings.Contains(s, "did not come up") || !strings.Contains(s, "exit 1") {
		t.Error("the script does not fail when the tunnel never comes up")
	}
}

// routeAll sends the default into the tunnel, but the VPN peer itself must be pinned to
// the real uplink FIRST -- otherwise the tunnel's own packets recurse into it and it
// carries nothing. This guards the ordering and the pin.
func TestNetupScriptPinsEndpointBeforeDefault(t *testing.T) {
	m := mustParse(t, "schema = 1\nname = \"x\"\ntools = [\"nmap\"]\n"+
		"[vpn]\nkind = \"openvpn\"\nconfig = \"./lab.ovpn\"\n")
	eps := []endpoint{{ip: "198.51.100.7", port: 1337, proto: "udp"}}
	s := m.netupScript("/nix/store/p", eps)

	pin := strings.Index(s, "198.51.100.7/32")
	def := strings.Index(s, "ip route replace default")
	if pin < 0 {
		t.Fatalf("the VPN endpoint is not pinned to the uplink:\n%s", s)
	}
	if def < 0 {
		t.Fatalf("routeAll does not send the default into the tunnel:\n%s", s)
	}
	if pin > def {
		t.Error("the endpoint must be pinned BEFORE the default goes into the tunnel, or the tunnel carries nothing")
	}

	// kill_switch/route opt-out still means no default takeover and nothing to pin.
	off := mustParse(t, "schema = 1\nname = \"x\"\ntools = [\"nmap\"]\n"+
		"[vpn]\nkind = \"openvpn\"\nconfig = \"./lab.ovpn\"\nroute_all = false\n")
	if s := off.netupScript("/nix/store/p", eps); strings.Contains(s, "ip route replace default") {
		t.Error("route_all = false should not take over the default route")
	}
}

func contains(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}

func count(ss []string, want string) int {
	n := 0
	for _, s := range ss {
		if s == want {
			n++
		}
	}
	return n
}

// The generated script may only use what spawn installs. An earlier version reached
// for sed, grep and pgrep -- none of which spawn adds -- and a WireGuard tunnel came
// up with no address at all, silently, because the line parsing the config could not
// run. This is the regression guard.
func TestNetupScriptUsesNoUninstalledTools(t *testing.T) {
	for _, kind := range []string{"openvpn", "wireguard"} {
		m := mustParse(t, "schema = 1\nname = \"x\"\ntools = [\"nmap\"]\n"+
			"[vpn]\nkind = \""+kind+"\"\nconfig = \"./c.conf\"\n")
		s := m.netupScript("/nix/store/p", []endpoint{{ip: "203.0.113.7", port: 1194, proto: "udp"}})
		// Anything spawn does not install for a VPN env.
		for _, forbidden := range []string{"sed ", "grep ", "pgrep", "awk ", "cut ", "tr "} {
			if strings.Contains(s, forbidden) {
				t.Errorf("%s script calls %q, which spawn does not install:\n%s", kind, forbidden, s)
			}
		}
		// And it must still actually parse the config it needs to.
		if kind == "wireguard" && !strings.Contains(s, "ini_values") {
			t.Error("the wireguard script lost its config parsing")
		}
	}
}

// The bash emitted for WireGuard has to be syntactically valid, which a Go test can
// check cheaply by asking bash itself.
func TestNetupScriptIsValidBash(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("no bash on PATH")
	}
	for _, kind := range []string{"openvpn", "wireguard"} {
		m := mustParse(t, "schema = 1\nname = \"x\"\ntools = [\"nmap\"]\n"+
			"[vpn]\nkind = \""+kind+"\"\nconfig = \"./c.conf\"\n")
		cmd := exec.Command("bash", "-n")
		cmd.Stdin = strings.NewReader(m.netupScript("/nix/store/p", []endpoint{{ip: "203.0.113.7", port: 1194, proto: "udp"}}))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s script is not valid bash: %v\n%s", kind, err, out)
		}
	}
}

func TestPrivilegeRowsShowPolicyAndEndpoint(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "lab.ovpn"), []byte("remote vpn.example 1337 udp\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := Parse([]byte(`schema = 1
name = "p"
tools = ["nmap"]
caps = ["NET_RAW"]
[network]
allow = ["10.10.10.0/24"]
[vpn]
kind = "openvpn"
config = "lab.ovpn"
`))
	if err != nil {
		t.Fatal(err)
	}
	resolve := func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("198.51.100.7")}, nil }
	got := map[string]string{}
	for _, r := range m.privilegeRows(dir, resolve) {
		got[r[0]] = r[1]
	}
	want := map[string]string{
		// The tun device is added by spawn for the VPN; check must show it.
		"caps":         "NET_RAW",
		"devices":      "/dev/net/tun",
		"egress":       "vpn, except 10.10.10.0/24",
		"vpn":          "openvpn via tun0, kill switch on, route all on",
		"vpn endpoint": "198.51.100.7 udp/1337 (vpn.example)",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}

	plain, err := Parse([]byte("schema = 1\nname = \"p\"\ntools = [\"nmap\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	rows := plain.privilegeRows(dir, resolve)
	if len(rows) != 3 || rows[0][1] != "none" || rows[2][1] != "allow" {
		t.Errorf("no-VPN rows = %v, want caps/devices none and egress allow only", rows)
	}
}
