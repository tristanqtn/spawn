package main

// Bringing the tunnel up, in the one order that is actually safe.
//
//  1. install the default-drop ruleset, with a pinned hole for the endpoint
//  2. start the VPN client
//  3. wait for the tunnel interface
//
// Doing it the other way round leaks for the length of the handshake, and leaks again
// every time the tunnel drops. Because nftables matches the output interface by name,
// step 1 can reference tun0/wg0 before it exists, which is what makes this ordering
// possible rather than merely desirable.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Where the generated network files live inside the env.
const (
	netDir      = "/etc/spawn"
	nftFile     = netDir + "/egress.nft"
	vpnConfFile = netDir + "/vpn.conf"
	netUpScript = netDir + "/netup.sh"
)

// vpnPackages are added to the env automatically. Declaring [vpn] and then having to
// remember openvpn, nftables and iproute2 by hand would be a trap, and forgetting
// nftables in particular would silently disable the kill switch.
func (m *Manifest) networkPackages() []string {
	var ps []string
	if m.effectiveEgress() != egressAllow {
		ps = append(ps, "nftables", "iproute2")
	}
	switch m.VPN.Kind {
	case "openvpn":
		ps = append(ps, "openvpn")
	case "wireguard":
		// wireguard-tools for wg/wg-quick, wireguard-go as the userspace fallback
		// when the kernel module is unavailable.
		ps = append(ps, "wireguard-tools", "wireguard-go")
	}
	return ps
}

// networkCaps are the privileges the env itself holds because of [network] and [vpn].
// `spawn check` prints the effective set so the privilege surface stays visible.
//
// NET_ADMIN is deliberately NOT one of them. The policy is enforced inside the env's
// own network namespace, so a container holding NET_ADMIN lets anything running in it
// undo the policy: `nft flush ruleset` from an egress = deny env, and curl reached
// the internet. The policy and the VPN client are started by bringUpNetwork through a
// privileged exec instead, so only those processes ever hold it.
func (m *Manifest) networkCaps() (caps []string, devices []string) {
	if m.effectiveEgress() != egressAllow {
		caps = append(caps, "NET_RAW")
	}
	if m.VPN.declared() {
		devices = append(devices, "/dev/net/tun")
	}
	return caps, devices
}

// policyUndoneBy reports why the egress policy cannot hold, or "" if it can: a
// manifest that grants NET_ADMIN itself hands the env what it needs to remove it.
func (m *Manifest) policyUndoneBy() string {
	if m.effectiveEgress() == egressAllow {
		return ""
	}
	for _, c := range m.Caps {
		if c == "NET_ADMIN" || c == "ALL" {
			return "caps grants " + c + ", so anything in the env can remove its own egress policy " +
				"(nft flush ruleset). spawn applies the policy and the VPN itself; drop " + c +
				" unless you mean to give that away"
		}
	}
	return ""
}

// vpnConfigBody returns the VPN configuration text. A secret handle is read from the
// tmpfs stage, so the config never lands in the nix store or in spawn's state; a path
// is read from disk.
func (m *Manifest) vpnConfigBody(manifestDir string) ([]byte, error) {
	conf := m.VPN.Conf
	if strings.HasPrefix(conf, "secret:") {
		name := strings.TrimPrefix(conf, "secret:")
		stage, err := secretsStage(m.Name)
		if err != nil {
			return nil, err
		}
		b, err := os.ReadFile(filepath.Join(stage, name))
		if err != nil {
			return nil, fmt.Errorf("vpn.config secret %q is not staged: %w", name, err)
		}
		return b, nil
	}
	p, err := resolveHostPath(conf, manifestDir)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(p)
}

// pinRemotes rewrites every VPN endpoint hostname in the config to the IP spawn
// already resolved for the kill switch, so the env's VPN client connects by address
// and never resolves a name.
//
// This is not an optimisation -- it is what makes a hostname-based config work at all
// under the kill switch. The policy's only holes are tun0 and the pinned endpoint IP,
// so no DNS can leave the env; a `remote vpn.example 1337` left intact makes OpenVPN
// die inside the netns with "Temporary failure in name resolution" and the tunnel
// never comes up. Almost every real config (every Hack The Box .ovpn, for one) names
// its endpoint by host, so without this the feature is unusable outside tests that
// happen to use an IP literal.
//
// The IP written is the SAME one parseEndpoints pinned, because it comes from the same
// eps; a second resolution could pick a different round-robin answer that the firewall
// would then drop. A literal-IP remote maps to itself and is left untouched.
func pinRemotes(kind, conf string, eps []endpoint) string {
	ipOf := map[string]string{}
	for _, e := range eps {
		if e.host != "" && ipOf[e.host] == "" {
			ipOf[e.host] = e.ip
		}
	}
	re := ovpnRemoteRe
	if kind == "wireguard" {
		re = wgEndpointRe
	}
	return re.ReplaceAllStringFunc(conf, func(match string) string {
		host := re.FindStringSubmatch(match)[1]
		if kind == "wireguard" {
			if h, _, err := splitHostPort(host); err == nil {
				host = h
			}
		}
		ip := ipOf[host]
		if ip == "" || ip == host {
			return match
		}
		// Replace only the host token: the port, proto and any trailing options the
		// match covers stay exactly as the config wrote them.
		return strings.Replace(match, host, ip, 1)
	})
}

// netupScript renders the in-env script that applies the policy and connects.
//
// It uses ONLY bash builtins plus ip, wg, nft and the VPN client. An earlier version
// reached for sed, grep and pgrep, none of which spawn adds to an env -- the result
// was a WireGuard tunnel that came up with no address at all, silently, because the
// line that parsed the config could not run. A generated script may not assume tools
// the manifest never asked for.
func (m *Manifest) netupScript(prof string, eps []endpoint) string {
	var b strings.Builder
	b.WriteString("#!/usr/bin/env bash\n")
	b.WriteString("# Generated by spawn. Applies the egress policy, then connects.\n")
	b.WriteString("set -u\n")
	fmt.Fprintf(&b, "export PATH=%s/bin:$PATH\n\n", prof)

	// Pure-bash helpers, so the script needs nothing spawn did not install.
	b.WriteString(bashHelpers)

	if m.effectiveEgress() != egressAllow {
		b.WriteString("# Policy first: nftables matches the output interface by name, so these\n")
		b.WriteString("# rules can name the tunnel before it exists. Nothing leaves until it does.\n")
		fmt.Fprintf(&b, "nft -f %s || { echo 'spawn: FAILED to apply the egress policy' >&2; exit 1; }\n\n", nftFile)
	}

	if !m.VPN.declared() {
		b.WriteString("exit 0\n")
		return b.String()
	}

	iface := m.VPN.tunnelIface()
	switch m.VPN.Kind {
	case "openvpn":
		// The interface doubles as the "already connected" check, so procps is not
		// needed either.
		fmt.Fprintf(&b, openvpnTemplate, iface, iface, vpnConfFile, iface, netDir)
	case "wireguard":
		fmt.Fprintf(&b, wireguardTemplate,
			iface, iface, iface, vpnConfFile, iface, vpnConfFile, iface, iface)
	}

	fmt.Fprintf(&b, waitTemplate, iface, iface, iface)

	if m.VPN.routeAll() {
		b.WriteString(routeAllPreamble)
		// Pin every VPN endpoint to the ORIGINAL default route before the default is
		// sent into the tunnel. Without this, openvpn's own encrypted packets to the
		// server route back into tun0, the data channel stalls, and tun0 RX stays 0 --
		// the tunnel "comes up" and then carries nothing. A split-tunnel server (every
		// Hack The Box one) never pushes the bypass itself, so spawn must add it.
		if len(eps) > 0 {
			fmt.Fprintf(&b, "_uplink=$(uplink_default %s)\n", iface)
			b.WriteString("if [ -n \"$_uplink\" ]; then\n")
			for _, e := range eps {
				fmt.Fprintf(&b, "  ip route replace %s/32 $_uplink 2>/dev/null || echo \"spawn: could not pin VPN endpoint %s to the uplink\" >&2\n", e.ip, e.ip)
			}
			b.WriteString("else\n")
			b.WriteString("  echo \"spawn: no uplink default route to pin the VPN endpoint; the tunnel may carry no traffic\" >&2\n")
			b.WriteString("fi\n")
		}
		fmt.Fprintf(&b, "ip route replace default dev %s 2>/dev/null || echo \"spawn: could not route the default via %s\" >&2\n", iface, iface)
	}
	fmt.Fprintf(&b, "\necho \"spawn: %s is up\"\nexit 0\n", iface)
	return b.String()
}

// bashHelpers reimplements the few things the script would otherwise shell out for.
const bashHelpers = `iface_exists() { ip link show "$1" >/dev/null 2>&1; }

# An interface counts as up when its state is UP or UNKNOWN; a tun/wg device reports
# UNKNOWN even when it is carrying traffic.
iface_up() {
  local line
  while IFS= read -r line; do
    case "$line" in *" UP "*|*" UNKNOWN "*) return 0 ;; esac
  done < <(ip -br addr show "$1" 2>/dev/null)
  return 1
}

# Read "Key = value" out of an ini-style file, comments stripped, commas split.
ini_values() { # file key
  local line key val
  while IFS= read -r line; do
    line="${line%%#*}"
    key="${line%%=*}"; val="${line#*=}"
    key="${key// /}"
    [[ "${key,,}" == "${2,,}" ]] || continue
    val="${val// /}"
    printf '%s\n' "${val//,/ }"
  done < "$1"
}

# Print the default route that is NOT through the given tunnel interface, as
# "via GW dev DEV" or "dev DEV", so the VPN peer can be pinned to the real uplink before
# the default is handed to the tunnel. Empty (and non-zero) if there is none.
uplink_default() { # tunnel-iface
  local w
  while read -ra w; do
    [ "${w[0]}" = default ] || continue
    case " ${w[*]} " in *" dev $1 "*) continue ;; esac
    if [ "${w[1]}" = via ]; then printf 'via %s dev %s\n' "${w[2]}" "${w[4]}"; return 0; fi
    [ "${w[1]}" = dev ] && { printf 'dev %s\n' "${w[2]}"; return 0; }
  done < <(ip route show default)
  return 1
}

`

// --mssfix caps TCP segments so an encapsulated packet is at most 1400 bytes. openvpn's
// default assumes a 1500-byte path: on a real one of 1480 (a tunnelled or PPPoE uplink)
// the handshake passed, TCP connected, and then no reply larger than ~1386 bytes ever
// arrived -- openvpn logged EMSGSIZE Path-MTU=1480 and carried on. HTB pushes
// tun-mtu 1500 with no mssfix, so this is the common case, not an edge one. It comes
// before --config so a config that sets its own mssfix still wins.
const openvpnTemplate = `if iface_exists %s; then
  echo "spawn: %s already exists, leaving it alone"
else
  openvpn --mssfix 1400 mtu --config %s --dev %s --daemon --log %s/openvpn.log --script-security 1 \
    || { echo 'spawn: openvpn failed to start' >&2; exit 1; }
fi
`

const wireguardTemplate = `# Prefer the kernel module: it autoloads on the netlink request even in a rootless
# userns. Fall back to userspace, which needs only /dev/net/tun, so WireGuard works
# anywhere OpenVPN does.
if ! iface_exists %s; then
  if ! ip link add %s type wireguard 2>/dev/null; then
    echo "spawn: kernel wireguard unavailable, using wireguard-go"
    wireguard-go %s || { echo 'spawn: wireguard-go failed' >&2; exit 1; }
  fi
fi

# wg setconf rejects the keys wg-quick handles itself, so strip them here.
# The doubled percent signs survive Fprintf; bash needs them doubled too.
wgconf=$(mktemp)
while IFS= read -r line; do
  k="${line%%%%=*}"; k="${k// /}"
  case "${k,,}" in
    address|dns|mtu|table|preup|postup|predown|postdown|saveconfig) continue ;;
  esac
  printf '%%s\n' "$line"
done < %s > "$wgconf"
wg setconf %s "$wgconf" || { rm -f "$wgconf"; echo 'spawn: wg setconf failed' >&2; exit 1; }
rm -f "$wgconf"

# Addresses come from the config's Address lines, which wg itself ignores.
for addr in $(ini_values %s Address); do
  [ -n "$addr" ] && ip addr replace "$addr" dev %s
done
ip link set %s up
`

const waitTemplate = `
# Wait for the tunnel, but never longer than this: a hung connect must not be
# mistaken for a working one.
up=0
for i in {1..100}; do
  if iface_exists %s && iface_up %s; then up=1; break; fi
  sleep 0.1
done
if [ "$up" != 1 ]; then
  echo "spawn: %s did not come up within 10s; the kill switch is still in force" >&2
  exit 1
fi
`

// routeAllPreamble introduces the block that sends everything through the tunnel. The
// kill switch only stops traffic leaving by another route; without this an env would
// have no egress at all unless the server pushed a default route itself.
const routeAllPreamble = `
# Send everything through the tunnel, keeping the VPN peer itself off it (see below).
`

// ensureJoinedNetwork creates the shared network if it does not exist. Creating it is
// idempotent and saves a manual step that would otherwise fail the first `up`.
func ensureJoinedNetwork(name string) error {
	if name == "" {
		return nil
	}
	if _, err := podmanOut("network", "exists", name); err == nil {
		return nil
	}
	if _, err := podmanOut("network", "create", name); err != nil {
		return fmt.Errorf("could not create the podman network %q: %w", name, err)
	}
	fmt.Fprintf(os.Stderr, "spawn: created podman network %s\n", name)
	return nil
}

// seedNetwork writes the policy, the VPN config and the connect script into the env.
func (m *Manifest) seedNetwork(prof, manifestDir string) error {
	if m.effectiveEgress() == egressAllow && !m.VPN.declared() {
		return nil
	}
	var eps []endpoint
	if m.VPN.declared() {
		body, err := m.vpnConfigBody(manifestDir)
		if err != nil {
			return err
		}
		eps, err = parseEndpoints(m.VPN.Kind, string(body), nil)
		if err != nil {
			return err
		}
		// Rewrite the endpoint host(s) to the IPs just pinned, so the env's VPN client
		// connects by address -- it cannot resolve a name with no DNS allowed out.
		body = []byte(pinRemotes(m.VPN.Kind, string(body), eps))
		// A VPN config carries keys, so it is never world-readable.
		if _, err := writeIfChanged(m.Name, vpnConfFile, body, 0o600); err != nil {
			return err
		}
		if len(m.VPN.DNS) > 0 {
			// With vpn-only egress the host resolver is unreachable by design, so
			// the env needs a resolver that lives inside the tunnel.
			var rc strings.Builder
			rc.WriteString("# Generated by spawn from vpn.dns\n")
			for _, d := range m.VPN.DNS {
				fmt.Fprintf(&rc, "nameserver %s\n", d)
			}
			if _, err := writeIfChanged(m.Name, "/etc/resolv.conf", []byte(rc.String()), 0o644); err != nil {
				return err
			}
		}
	}

	if rs := m.nftRuleset(eps); rs != "" {
		if _, err := writeIfChanged(m.Name, nftFile, []byte(rs), 0o600); err != nil {
			return err
		}
	}
	if _, err := writeIfChanged(m.Name, netUpScript, []byte(m.netupScript(prof, eps)), 0o700); err != nil {
		return err
	}
	return nil
}

// bringUpNetwork runs the connect script inside the env. --privileged gives THIS exec,
// and the VPN daemon it starts, the NET_ADMIN the container itself never holds; a
// process with fewer capabilities cannot ptrace it to borrow them. The script was
// rewritten by seedNetwork while the env was stopped, so nothing in the env has had a
// chance to edit what runs here.
func (m *Manifest) bringUpNetwork(prof string) error {
	if m.effectiveEgress() == egressAllow && !m.VPN.declared() {
		return nil
	}
	out, err := podmanOut("exec", "--privileged", "-e", "PATH="+prof+"/bin", cname(m.Name),
		prof+"/bin/bash", netUpScript)
	if out != "" {
		fmt.Fprintln(os.Stderr, indentLines(out))
	}
	if err != nil {
		return fmt.Errorf("network setup failed: %w", err)
	}
	return nil
}

// policyInstalled reports whether spawn's ruleset is loaded in the env. Reading it
// needs NET_ADMIN too, so this is a privileged exec like the one that loaded it.
func policyInstalled(env, prof string) bool {
	_, err := podmanOut("exec", "--privileged", "-e", "PATH="+prof+"/bin", cname(env),
		prof+"/bin/nft", "list", "table", "inet", "spawn")
	return err == nil
}

func indentLines(s string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, l := range lines {
		lines[i] = "  " + l
	}
	return strings.Join(lines, "\n")
}
