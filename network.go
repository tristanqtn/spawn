package main

// Egress policy and the VPN kill switch.
//
// The rule that shapes all of this: the policy is installed BEFORE the tunnel is
// started, with a default-drop and a hole only for the VPN endpoint. A kill switch
// applied after the tunnel comes up is not a kill switch -- it leaks for however long
// the handshake takes, and it leaks again if the tunnel dies and something races to
// re-establish it.
//
// nftables matches output interfaces by NAME, so a rule may reference tun0 or wg0
// before that interface exists. That is what makes "deny first, connect second"
// possible at all.
//
// The generator here is a pure function from manifest to nft script, so the policy
// can be tested exhaustively without root, a container, or a VPN.

import (
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type networkConfig struct {
	// allow (default), deny, or vpn.
	Egress string `toml:"egress"`
	// Join a podman network, so several envs can talk to each other directly.
	// Without this an env is behind pasta's NAT and is reachable only through
	// published ports -- which is fine for a shell, but breaks anything that needs
	// a sustained flow between two envs, a VPN datapath being the obvious case.
	Join string `toml:"join"`
	// Exceptions: CIDRs, bare IPs, or proto:port such as "udp:53".
	Allow []string `toml:"allow"`
}

type vpnConfig struct {
	Kind string `toml:"kind"`   // openvpn or wireguard
	Conf string `toml:"config"` // a secret handle ("secret:vpn") or a host path
	// KillSwitch defaults to true: a VPN without one is a false sense of safety.
	KillSwitch *bool `toml:"kill_switch"`
	// RouteAll defaults to true. The kill switch guarantees nothing LEAVES except
	// through the tunnel; this guarantees traffic actually GOES through it. They are
	// different properties: with the switch on and no default route via the tunnel,
	// an env is simply offline, which is safe but rarely what was wanted.
	RouteAll *bool    `toml:"route_all"`
	DNS      []string `toml:"dns"`
}

const (
	egressAllow = "allow"
	egressDeny  = "deny"
	egressVPN   = "vpn"
)

// tunnelIface is the interface name spawn gives the tunnel, so the generated rules
// and the generated connect script agree on it.
func (v vpnConfig) tunnelIface() string {
	if v.Kind == "wireguard" {
		return "wg0"
	}
	return "tun0"
}

func (v vpnConfig) declared() bool { return v.Kind != "" || v.Conf != "" }

func (v vpnConfig) killSwitch() bool {
	return v.KillSwitch == nil || *v.KillSwitch
}

func (v vpnConfig) routeAll() bool {
	return v.RouteAll == nil || *v.RouteAll
}

// effectiveEgress resolves the policy. A declared VPN with its kill switch on implies
// vpn-only egress, so the common case needs no [network] section at all.
func (m *Manifest) effectiveEgress() string {
	if m.Network.Egress != "" {
		return m.Network.Egress
	}
	if m.VPN.declared() && m.VPN.killSwitch() {
		return egressVPN
	}
	return egressAllow
}

var protoPortRe = regexp.MustCompile(`^(tcp|udp):(\d{1,5})$`)

func (m *Manifest) validateNetwork() error {
	switch m.Network.Egress {
	case "", egressAllow, egressDeny, egressVPN:
	default:
		return fmt.Errorf("network.egress %q is not allow, deny or vpn", m.Network.Egress)
	}
	if m.Network.Egress == egressVPN && !m.VPN.declared() {
		return fmt.Errorf("network.egress = \"vpn\" but no [vpn] is declared, " +
			"so nothing would ever be allowed out")
	}
	for _, a := range m.Network.Allow {
		if err := validAllowEntry(a); err != nil {
			return err
		}
	}
	// The name becomes a podman network name and a CLI argument.
	if j := m.Network.Join; j != "" && !attrRe.MatchString(j) {
		return fmt.Errorf("network.join %q is not a plain name", j)
	}
	if v := m.VPN; v.declared() {
		if v.Kind != "openvpn" && v.Kind != "wireguard" {
			return fmt.Errorf("vpn.kind %q is not openvpn or wireguard", v.Kind)
		}
		if v.Conf == "" {
			return fmt.Errorf("vpn.config is required: a secret handle or a path")
		}
		if strings.HasPrefix(v.Conf, "secret:") {
			name := strings.TrimPrefix(v.Conf, "secret:")
			if _, ok := m.Secrets[name]; !ok {
				return fmt.Errorf("vpn.config references secret %q, which is not declared in [secrets]", name)
			}
		}
		for _, d := range v.DNS {
			if net.ParseIP(d) == nil {
				return fmt.Errorf("vpn.dns %q is not an IP address", d)
			}
		}
	}
	return nil
}

// ipFamily is the nft match family for an allow entry: an IPv6 address under `ip
// daddr` is a syntax error that fails the whole policy load.
func ipFamily(a string) string {
	ip := net.ParseIP(a)
	if ip == nil {
		ip, _, _ = net.ParseCIDR(a)
	}
	if ip != nil && ip.To4() == nil {
		return "ip6"
	}
	return "ip"
}

func validAllowEntry(a string) error {
	if protoPortRe.MatchString(a) {
		return nil
	}
	if strings.Contains(a, "/") {
		if _, _, err := net.ParseCIDR(a); err == nil {
			return nil
		}
		return fmt.Errorf("network.allow %q is not a valid CIDR", a)
	}
	if net.ParseIP(a) != nil {
		return nil
	}
	return fmt.Errorf("network.allow %q is not an IP, a CIDR, or proto:port like \"udp:53\"", a)
}

// endpoint is a VPN server address, pinned to an IP.
type endpoint struct {
	ip    string
	port  int
	proto string
	// host is the token as the config wrote it -- a hostname or an IP literal. It is
	// what the `remote`/`Endpoint` line has to be rewritten FROM, so the env's VPN
	// client never has to resolve a name the kill switch will not let it resolve.
	host string
}

var (
	ovpnRemoteRe = regexp.MustCompile(`(?m)^\s*remote\s+(\S+)(?:\s+(\d+))?(?:\s+(udp|tcp)\S*)?`)
	ovpnProtoRe  = regexp.MustCompile(`(?m)^\s*proto\s+(udp|tcp)`)
	wgEndpointRe = regexp.MustCompile(`(?m)^\s*Endpoint\s*=\s*(\S+)`)
)

// parseEndpoints pulls the server addresses out of a VPN config.
//
// This matters more than it looks: the kill switch has to allow the tunnel itself out,
// and the hole must be as small as possible. Resolving the hostname HERE, on the host,
// before any rule is applied, means the hole is a pinned IP and port -- no DNS has to
// be allowed out of the env, which is exactly the leak a kill switch is meant to stop.
func parseEndpoints(kind, conf string, resolve func(string) ([]net.IP, error)) ([]endpoint, error) {
	if resolve == nil {
		resolve = net.LookupIP
	}
	var hosts []struct {
		host, port, proto string
	}
	if kind == "wireguard" {
		for _, m := range wgEndpointRe.FindAllStringSubmatch(conf, -1) {
			h, p, err := splitHostPort(m[1])
			if err != nil {
				return nil, err
			}
			hosts = append(hosts, struct{ host, port, proto string }{h, p, "udp"})
		}
	} else {
		proto := "udp" // OpenVPN's default
		if pm := ovpnProtoRe.FindStringSubmatch(conf); pm != nil {
			proto = pm[1]
		}
		for _, m := range ovpnRemoteRe.FindAllStringSubmatch(conf, -1) {
			port := m[2]
			if port == "" {
				port = "1194"
			}
			pr := proto
			if m[3] != "" {
				pr = m[3]
			}
			hosts = append(hosts, struct{ host, port, proto string }{m[1], port, pr})
		}
	}
	if len(hosts) == 0 {
		return nil, fmt.Errorf("no server endpoint found in the %s config; "+
			"the kill switch needs it to let the tunnel itself connect", kind)
	}

	var eps []endpoint
	seen := map[string]bool{}
	for _, h := range hosts {
		port, err := strconv.Atoi(h.port)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("endpoint %s has an invalid port %q", h.host, h.port)
		}
		ips := []net.IP{}
		if ip := net.ParseIP(h.host); ip != nil {
			ips = append(ips, ip)
		} else {
			resolved, err := resolve(h.host)
			if err != nil {
				return nil, fmt.Errorf("cannot resolve VPN endpoint %q: %w", h.host, err)
			}
			ips = resolved
		}
		for _, ip := range ips {
			// IPv6 endpoints would need their own rule family; skip rather than
			// emit a rule that silently never matches.
			if ip.To4() == nil {
				continue
			}
			key := fmt.Sprintf("%s/%d/%s", ip, port, h.proto)
			if seen[key] {
				continue
			}
			seen[key] = true
			eps = append(eps, endpoint{ip: ip.String(), port: port, proto: h.proto, host: h.host})
		}
	}
	if len(eps) == 0 {
		return nil, fmt.Errorf("the %s config's endpoints resolved to no IPv4 address", kind)
	}
	return eps, nil
}

func splitHostPort(s string) (string, string, error) {
	h, p, err := net.SplitHostPort(s)
	if err != nil {
		return "", "", fmt.Errorf("endpoint %q is not host:port", s)
	}
	return h, p, nil
}

// nftRuleset renders the egress policy. Empty when the policy is "allow", so an env
// that declares nothing gets no firewall at all.
func (m *Manifest) nftRuleset(eps []endpoint) string {
	mode := m.effectiveEgress()
	if mode == egressAllow {
		return ""
	}
	var b strings.Builder
	b.WriteString("# Generated by spawn. Egress policy: " + mode + "\n")
	b.WriteString("flush ruleset\n\n")
	b.WriteString("table inet spawn {\n")
	// A dynamic set makes the policy an audit trail rather than just a counter: every
	// refused destination is remembered. The timeout keeps it bounded without needing
	// anything to prune it.
	b.WriteString("  set blocked {\n")
	b.WriteString("    type ipv4_addr\n")
	b.WriteString("    flags dynamic,timeout\n")
	b.WriteString("    timeout 24h\n")
	b.WriteString("    size 4096\n")
	b.WriteString("  }\n\n")
	b.WriteString("  chain output {\n")
	b.WriteString("    type filter hook output priority filter; policy drop;\n\n")
	b.WriteString("    # Loopback is never egress.\n")
	b.WriteString("    oifname \"lo\" accept\n")
	b.WriteString("    # Replies to connections the policy already permitted.\n")
	b.WriteString("    ct state established,related accept\n")

	if mode == egressVPN {
		iface := m.VPN.tunnelIface()
		fmt.Fprintf(&b, "\n    # Everything the env sends must leave through the tunnel.\n")
		fmt.Fprintf(&b, "    oifname %q accept\n", iface)
		if len(eps) > 0 {
			b.WriteString("\n    # The tunnel itself, pinned to resolved IPs so no DNS\n")
			b.WriteString("    # has to be allowed out before the tunnel exists.\n")
			for _, e := range eps {
				fmt.Fprintf(&b, "    ip daddr %s %s dport %d accept\n", e.ip, e.proto, e.port)
			}
		}
	}

	if len(m.Network.Allow) > 0 {
		b.WriteString("\n    # network.allow exceptions.\n")
		for _, a := range m.Network.Allow {
			if pm := protoPortRe.FindStringSubmatch(a); pm != nil {
				fmt.Fprintf(&b, "    %s dport %s accept\n", pm[1], pm[2])
				continue
			}
			fmt.Fprintf(&b, "    %s daddr %s accept\n", ipFamily(a), a)
		}
	}

	// Counting what is dropped turns "it seems fine" into something auditable, and
	// M4's agent audit log needs exactly this.
	// Anything reaching here is being dropped, so record WHERE it was going before
	// counting it. A count alone cannot answer "what did the agent try to reach",
	// which is the question an audit log exists for.
	b.WriteString("\n    # Audit: remember every destination that was refused.\n")
	b.WriteString("    update @blocked { ip daddr }\n")
	b.WriteString("    counter comment \"spawn-dropped\"\n")
	b.WriteString("  }\n}\n")
	return b.String()
}

// auditEntry is one destination the policy refused.
type auditEntry struct {
	Addr    string
	Expires string
}

// auditEgress reads the destinations the policy blocked, newest information first.
// It reads the nftables set rather than a log file, because a rootless env cannot
// read the kernel log where `nft log` would write.
func auditEgress(env, prof string) ([]auditEntry, error) {
	// Privileged: reading a ruleset needs NET_ADMIN, which the env itself never holds.
	out, err := podmanOut("exec", "--privileged", "-e", "PATH="+prof+"/bin", cname(env),
		prof+"/bin/nft", "-j", "list", "set", "inet", "spawn", "blocked")
	if err != nil {
		return nil, fmt.Errorf("no policy in env %q, so there is nothing to audit", env)
	}
	var doc struct {
		Nftables []struct {
			Set *struct {
				Elem []json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		return nil, fmt.Errorf("could not read the audit set: %w", err)
	}
	var entries []auditEntry
	for _, n := range doc.Nftables {
		if n.Set == nil {
			continue
		}
		for _, raw := range n.Set.Elem {
			// An element is either a bare address or {"elem":{"val":...,"expires":N}}.
			var bare string
			if err := json.Unmarshal(raw, &bare); err == nil {
				entries = append(entries, auditEntry{Addr: bare})
				continue
			}
			var wrapped struct {
				Elem struct {
					Val     string  `json:"val"`
					Expires float64 `json:"expires"`
				} `json:"elem"`
			}
			if err := json.Unmarshal(raw, &wrapped); err == nil && wrapped.Elem.Val != "" {
				e := auditEntry{Addr: wrapped.Elem.Val}
				if wrapped.Elem.Expires > 0 {
					e.Expires = (time.Duration(wrapped.Elem.Expires) * time.Second).String()
				}
				entries = append(entries, e)
			}
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Addr < entries[j].Addr })
	return entries, nil
}

// privilegeRows is what `spawn check` prints about the env's privilege surface and
// network policy, so the kill switch can be verified before anything is built. A VPN
// config held as a secret is only decrypted at `up`, so its endpoint is not shown here.
func (m *Manifest) privilegeRows(manifestDir string, resolve func(string) ([]net.IP, error)) [][2]string {
	orNone := func(ss []string) string {
		if len(ss) == 0 {
			return "none"
		}
		return strings.Join(ss, ", ")
	}
	rows := [][2]string{
		{"caps", orNone(m.Caps)},
		{"devices", orNone(m.Devices)},
	}
	egress := m.effectiveEgress()
	if len(m.Network.Allow) > 0 && egress != egressAllow {
		egress += ", except " + strings.Join(m.Network.Allow, ", ")
	}
	rows = append(rows, [2]string{"egress", egress})
	if !m.VPN.declared() {
		return rows
	}
	onOff := func(b bool) string {
		if b {
			return "on"
		}
		return "off"
	}
	rows = append(rows, [2]string{"vpn", fmt.Sprintf("%s via %s, kill switch %s, route all %s",
		m.VPN.Kind, m.VPN.tunnelIface(), onOff(m.VPN.killSwitch()), onOff(m.VPN.routeAll()))})
	var ep string
	if strings.HasPrefix(m.VPN.Conf, "secret:") {
		ep = "in " + m.VPN.Conf + ", resolved at up"
	} else if body, err := m.vpnConfigBody(manifestDir); err != nil {
		ep = "unreadable: " + err.Error()
	} else if eps, err := parseEndpoints(m.VPN.Kind, string(body), resolve); err != nil {
		ep = err.Error()
	} else {
		var ss []string
		for _, e := range eps {
			s := fmt.Sprintf("%s %s/%d", e.ip, e.proto, e.port)
			if e.host != e.ip {
				s += " (" + e.host + ")"
			}
			ss = append(ss, s)
		}
		ep = strings.Join(ss, ", ")
	}
	return append(rows, [2]string{"vpn endpoint", ep})
}
