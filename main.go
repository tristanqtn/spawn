// spawn — declarative, disposable environments.
//
// Mechanism (settled by spike/w1-nix-seam.sh): a nix closure brings its own glibc,
// so an env is the host /nix mounted read-only over an EMPTY rootfs. No base image,
// no Containerfile, no registry. Everything in the env, including the shell, comes
// from the profile.
package main

import (
	"bytes"
	"embed"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

const schemaVersion = 1

// version is stamped by the release build; "dev" when built from a working copy.
var version = "dev"

// A revision, never a branch: "nixos-unstable" would resolve to something different
// next month, and rebuilding identically months later is the whole point. This
// constant IS the lock -- it moves when spawn is upgraded, not when nixpkgs is, so a
// manifest with no nixpkgs field still pins. Override per manifest to pick another.
// nixos-unstable as of 2026-11-12.
const defaultNixpkgs = "github:NixOS/nixpkgs/d5cc6833999746cffdfe0598f7bc801a57b887a9"

// With no base image there is no /bin/sh and no /etc/ssl, so every env gets a
// userland. cacert is not optional: without it every TLS client in the env fails.
// nix is included so an env can add a package it turns out to need without a rebuild.
// iana-etc supplies /etc/protocols and /etc/services, which spawn seeds into the
// env. Without them getprotobyname("icmp") fails and fping dies with "icmp: unknown
// protocol" -- and so does anything else that resolves a protocol or service by name.
var baseTools = []string{"bashInteractive", "coreutils", "cacert", "nix", "iana-etc"}

// Attr names reach a nix expression and a container name, so they are a trust boundary.
var attrRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.+-]*$`)

// validEnvName guards every command that turns a name it was GIVEN into a path. Parse
// checks the name in a manifest, but `spawn rm <name>` and the MCP tools take one from
// the command line or from an agent, and envDir() joins it under the data dir as-is:
// `spawn rm ../../..` once deleted whatever that resolved to, and reported success.
func validEnvName(name string) error {
	if !attrRe.MatchString(name) {
		return fmt.Errorf("%q is not an env name (letters, digits and _ . + - only)", name)
	}
	return nil
}

//go:embed profiles/*.toml
var profileFS embed.FS

type Manifest struct {
	Schema   int      `toml:"schema"`
	Name     string   `toml:"name"`
	Profiles []string `toml:"profiles"`
	Tools    []string `toml:"tools"`
	Nixpkgs  string   `toml:"nixpkgs"`

	// Licence and security opt-ins. These are manifest fields rather than an
	// environment variable spawn sets for you, because allowing unfree or insecure
	// code is the user's decision and should be visible in review. burpsuite,
	// wpscan and volatility3 need the first; the archived bloodhound needs the second.
	AllowUnfree   bool     `toml:"allow_unfree"`
	AllowInsecure []string `toml:"allow_insecure"`

	// Runtime surface. caps and devices are deliberately first-class and visible
	// rather than hidden behind wrapper flags: without NET_RAW, ping fails at exec
	// and nmap dies with "dnet: Failed to open device eth0", and neither error names
	// the cause. The privilege an env holds is exactly what a user needs to reason
	// about.
	// Where a shell starts, and what the prompt shows. Exegol uses /workspace.
	Workdir string            `toml:"workdir"`
	Env     map[string]string `toml:"env"`
	Mounts  []string          `toml:"mounts"`
	Ports   []string          `toml:"ports"`
	Caps    []string          `toml:"caps"`
	Devices []string          `toml:"devices"`
	// Egress policy and the VPN. See network.go and vpn.go.
	Network networkConfig `toml:"network"`
	VPN     vpnConfig     `toml:"vpn"`
	// The generated shell. See shell.go.
	Shell shellConfig `toml:"shell"`
	// Config files copied into the env, writable, so a tool that rewrites its own
	// config works. Keyed by the path inside the env. See files.go.
	Files map[string]fileSpec `toml:"files"`
	// Secrets, referenced by path to an ENCRYPTED file and exposed read-only at
	// /run/secrets/<name>. Never a nix store path: /nix/store is world-readable and
	// permanent. See secrets.go.
	Secrets map[string]string `toml:"secrets"`
	// Directories that outlive the env itself. The rootfs already survives a restart
	// and a manifest change, so what persist buys is surviving `spawn rm` and a
	// rebuild from scratch: a tool upgrade should never cost you your notes.
	Persist []string `toml:"persist"`
	Limits  struct {
		CPUs   string `toml:"cpus"`
		Memory string `toml:"memory"`
		PIDs   int    `toml:"pids"`
	} `toml:"limits"`
	Hooks struct {
		PostStart []string `toml:"post_start"`
	} `toml:"hooks"`

	resolved []string // baseTools + every profile's tools + tools, deduplicated
}

func profileNames() []string {
	es, _ := profileFS.ReadDir("profiles")
	var out []string
	for _, e := range es {
		out = append(out, strings.TrimSuffix(e.Name(), ".toml"))
	}
	sort.Strings(out)
	return out
}

func profileTools(name string) ([]string, error) {
	return profileToolsSeen(name, map[string]bool{})
}

// profileToolsSeen resolves a suite and everything it includes, depth first, with the
// including suite's own tools last. `seen` both breaks cycles and dedups a diamond --
// two suites including the same base is the normal case, not an error.
func profileToolsSeen(name string, seen map[string]bool) ([]string, error) {
	// Reject path separators before touching the FS: a profile name is a bare word.
	if !attrRe.MatchString(name) {
		return nil, fmt.Errorf("profile %q is not a bare name", name)
	}
	if seen[name] {
		return nil, nil
	}
	seen[name] = true
	b, err := profileFS.ReadFile("profiles/" + name + ".toml")
	if err != nil {
		return nil, fmt.Errorf("no such profile %q (have: %s)", name, strings.Join(profileNames(), ", "))
	}
	var p profileFile
	if err := toml.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("profile %q: %w", name, err)
	}
	var out []string
	for _, inc := range p.Includes {
		ts, err := profileToolsSeen(inc, seen)
		if err != nil {
			return nil, fmt.Errorf("profile %q includes %w", name, err)
		}
		out = append(out, ts...)
	}
	return append(out, p.Tools...), nil
}

// profileFile is a shipped suite: a tool list plus one line saying what it is for,
// so `spawn profiles` can be read without opening the repository.
//
// includes lets a suite build on others. Without it, the engagement suites would each
// repeat nmap, netexec and the rest, and the repetition would drift -- a tool added to
// one and forgotten in the next. It is composition between SHIPPED suites only; a
// manifest composes by listing several in `profiles`.
type profileFile struct {
	Description string   `toml:"description"`
	Includes    []string `toml:"includes"`
	Tools       []string `toml:"tools"`
	// note says what the suite needs from the host that spawn will not grant itself:
	// caps, a device, egress. Printed by `spawn profiles` and `spawn check`, never
	// acted on -- a profile that silently granted NET_ADMIN would defeat the point of
	// privileges being visible in the manifest.
	Note string `toml:"note"`
	// Smoke overrides the default `command -v <attr>` check per tool. See smoke.go.
	Smoke map[string]string `toml:"smoke"`
}

func profileDescription(name string) (string, error) {
	b, err := profileFS.ReadFile("profiles/" + name + ".toml")
	if err != nil {
		return "", err
	}
	var p profileFile
	if err := toml.Unmarshal(b, &p); err != nil {
		return "", err
	}
	return p.Description, nil
}

func Parse(b []byte) (*Manifest, error) {
	var m Manifest
	md, err := toml.Decode(string(b), &m)
	if err != nil {
		return nil, err
	}
	if u := md.Undecoded(); len(u) > 0 {
		return nil, fmt.Errorf("unknown field %q", u[0].String())
	}
	if m.Schema != schemaVersion {
		return nil, fmt.Errorf("manifest schema = %d, this spawn speaks schema %d", m.Schema, schemaVersion)
	}
	if !attrRe.MatchString(m.Name) {
		return nil, fmt.Errorf("name %q is empty or not [A-Za-z0-9_.+-]", m.Name)
	}
	if len(m.Profiles) == 0 && len(m.Tools) == 0 {
		return nil, fmt.Errorf("declare at least one of profiles or tools (profiles available: %s)",
			strings.Join(profileNames(), ", "))
	}

	seen := map[string]bool{}
	add := func(t string) error {
		if !attrRe.MatchString(t) {
			return fmt.Errorf("tool %q is not a nixpkgs attribute name", t)
		}
		if !seen[t] {
			seen[t] = true
			m.resolved = append(m.resolved, t)
		}
		return nil
	}
	for _, t := range baseTools {
		add(t)
	}
	for _, p := range m.Profiles {
		ts, err := profileTools(p)
		if err != nil {
			return nil, err
		}
		for _, t := range ts {
			if err := add(t); err != nil {
				return nil, fmt.Errorf("profile %q: %w", p, err)
			}
		}
	}
	for _, t := range m.Tools {
		if err := add(t); err != nil {
			return nil, err
		}
	}
	// [shell] implies its own packages: declaring shell.use = "zsh" and then having
	// to remember to add zsh to tools would be a trap.
	for _, t := range m.Shell.packages() {
		add(t)
	}
	// Same reasoning for the network: forgetting nftables would silently disable
	// the kill switch, which is the worst possible way for this to fail.
	for _, t := range m.networkPackages() {
		add(t)
	}
	// permittedInsecurePackages entries are versioned names like "bloodhound-4.3.1".
	// nixStrings quotes them, so this is shape validation rather than the injection
	// guard, but a typo here fails late and confusingly otherwise.
	for _, p := range m.AllowInsecure {
		if !attrRe.MatchString(p) {
			return nil, fmt.Errorf("allow_insecure %q is not a versioned package name", p)
		}
	}
	if m.Nixpkgs == "" {
		m.Nixpkgs = defaultNixpkgs
	}
	if err := m.validateRuntime(); err != nil {
		return nil, err
	}
	if err := m.validateFiles(); err != nil {
		return nil, err
	}
	if err := m.validateShell(); err != nil {
		return nil, err
	}
	if err := m.validateNetwork(); err != nil {
		return nil, err
	}
	// The tunnel and the firewall need privileges spawn knows about, so it adds
	// them; `spawn check` prints the effective set so they stay visible.
	nc, nd := m.networkCaps()
	m.Caps = dedupeAppend(m.Caps, nc...)
	m.Devices = dedupeAppend(m.Devices, nd...)
	// Persisted history needs somewhere persistent to live, so [shell] adds it
	// rather than making the user wire up a persist entry by hand.
	if m.Shell.persistHistory() && m.shadowedBy(historyDir) == "" {
		m.Persist = append(m.Persist, historyDir)
	}
	return &m, nil
}

func nixSystem() string {
	if runtime.GOARCH == "arm64" {
		return "aarch64-linux"
	}
	return "x86_64-linux"
}

// nixStrings renders a Go slice as a nix list of quoted strings.
func nixStrings(ss []string) string {
	q := make([]string, len(ss))
	for i, s := range ss {
		q[i] = fmt.Sprintf("%q", s)
	}
	return strings.Join(q, " ")
}

// expr imports nixpkgs rather than using the flake's legacyPackages, because
// legacyPackages carries a fixed config and the licence opt-ins have to be set here.
func (m *Manifest) expr() string {
	return fmt.Sprintf(`let
  fl = builtins.getFlake %q;
  pkgs = import fl.outPath {
    system = %q;
    config = { allowUnfree = %t; permittedInsecurePackages = [ %s ]; };
%s  };
in pkgs.buildEnv { name = "spawn-%s"; ignoreCollisions = true; paths = with pkgs; [ %s ]; }`,
		m.Nixpkgs, nixSystem(), m.AllowUnfree, nixStrings(m.AllowInsecure),
		m.overlayFor(), m.Name, m.nixPaths())
}

// ignoreCollisions, on the buildEnv above, is load-bearing for the python handling.
//
// withPackages produces a merged interpreter env, and several AD tools are themselves
// python applications whose closures contain the same site-packages: buildEnv then
// refuses outright with "two given paths contain a conflicting subpath" on
// ldapdomaindump, and the active-directory suite does not build at all.
//
// The cost is that a colliding file is resolved by paths order rather than reported.
// That order is deterministic -- baseTools, then each suite in the order declared,
// then tools -- and the colliding copies here are the same version of the same
// package. It is also what `nix profile` does for the same reason: a profile that
// combines 150 packages will collide on a man page or a share/ file eventually, and
// refusing to build is the wrong answer for a tool whose job is combining tools.

const pyPrefix = "python3Packages."

// nixPaths renders the buildEnv paths, routing python3Packages.* through
// python3.withPackages.
//
// Listing python3Packages.impacket directly installs its SCRIPTS -- secretsdump.py and
// the rest, which work -- while `python3 -c "import impacket"` fails with
// ModuleNotFoundError, because a package's site-packages is not on the interpreter's
// path just because both are in the same buildEnv. Anyone writing a script in the env
// hits that, and nothing in the error suggests the manifest is at fault.
//
// withPackages builds an interpreter that can import them, and still provides the
// scripts. It also means the bare python3 has to go: two pythons in one buildEnv
// collide on bin/python3.
func (m *Manifest) nixPaths() string {
	var plain, py []string
	for _, t := range m.resolved {
		if strings.HasPrefix(t, pyPrefix) {
			py = append(py, strings.TrimPrefix(t, pyPrefix))
			continue
		}
		plain = append(plain, t)
	}
	if len(py) == 0 {
		return strings.Join(plain, " ")
	}
	out := make([]string, 0, len(plain)+1)
	for _, t := range plain {
		if t == "python3" {
			continue // withPackages brings its own
		}
		out = append(out, t)
	}
	out = append(out, "(python3.withPackages (ps: with ps; [ "+strings.Join(py, " ")+" ]))")
	return strings.Join(out, " ")
}

func nixCmd(args ...string) *exec.Cmd {
	c := exec.Command("nix", args...)
	c.Env = append(os.Environ(), "NIX_CONFIG=experimental-features = nix-command flakes"+cacheConfig())
	return c
}

// runQuiet runs a command and returns stdout only. Stderr is deliberately dropped by
// the caller when the output could contain secret material.
func runQuiet(bin string, args ...string) ([]byte, error) {
	return exec.Command(bin, args...).Output()
}

// build resolves the manifest to a single nix store path.
func (m *Manifest) build() (string, error) {
	c := nixCmd("build", "--impure", "--no-link", "--print-out-paths", "--expr", m.expr())
	c.Stderr = os.Stderr
	out, err := c.Output()
	if err != nil {
		return "", fmt.Errorf("nix build: %w", err)
	}
	p := strings.TrimSpace(string(out))
	if p == "" {
		return "", fmt.Errorf("nix build printed no store path")
	}
	return p, nil
}

// check evaluates the manifest without building or downloading anything. Evaluation
// is what surfaces a bad attribute name, an unfree licence or an insecure package,
// so this is the cheap gate for a suite that would otherwise cost GBs to discover.
func (m *Manifest) check() (string, error) {
	// The path is stdout alone: nix also writes progress to stderr ("unpacking
	// 'github:NixOS/nixpkgs/...'" on a cold fetcher cache), which is only worth
	// showing when the eval fails.
	var stderr bytes.Buffer
	c := nixCmd("eval", "--impure", "--raw", "--expr", "("+m.expr()+").drvPath")
	c.Stderr = &stderr
	out, err := c.Output()
	if err != nil {
		// With no output there is nothing to show, and reporting only "does not
		// evaluate" blames the manifest for a missing nix.
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return "", fmt.Errorf("%s", msg)
		}
		return "", fmt.Errorf("nix eval failed: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

// manifestArg pulls an optional manifest path off the front of the args.
func manifestArg(args []string) (string, []string) {
	if len(args) > 0 && strings.HasSuffix(args[0], ".toml") {
		return args[0], args[1:]
	}
	return "spawn.toml", args
}

func load(path string) *Manifest {
	b, err := os.ReadFile(path)
	if err != nil {
		die(err)
	}
	m, err := Parse(b)
	if err != nil {
		die(fmt.Errorf("%s: %s", path, err))
	}
	return m
}

// absPath makes a manifest path absolute, since it is recorded on the container and
// has to still mean something from another directory.
func absPath(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return p
	}
	return abs
}

// exitWith ends a command that ran something in an env. A command that exited
// non-zero passes its status through silently: it has already said why, and a script
// needs `spawn exec env false` to fail exactly as false does.
func exitWith(err error) {
	if err == nil {
		return
	}
	if code, ok := exitCode(err); ok {
		os.Exit(code)
	}
	die(err)
}

func die(err error) {
	fmt.Fprintln(os.Stderr, "spawn:", err)
	os.Exit(1)
}

// arg1 returns the single required argument for a command that names an env.
func arg1(args []string, cmd string) string {
	if len(args) != 1 {
		fmt.Fprintf(os.Stderr, "usage: spawn %s <name>\n", cmd)
		os.Exit(2)
	}
	return args[0]
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		return
	}
	args := os.Args[2:]
	switch os.Args[1] {
	case "help", "-h", "--help":
		printUsage()
	case "version", "--version":
		fmt.Printf("spawn %s, nixpkgs %s\n", version, shortRev(defaultNixpkgs))
	case "completion":
		if len(args) != 1 {
			die(fmt.Errorf("usage: spawn completion bash|zsh|fish"))
		}
		script, err := completionScript(args[0])
		if err != nil {
			die(err)
		}
		fmt.Print(script)
	case "__complete":
		// Hidden: this is what the shell completion scripts call.
		complete(args)
	case "__changed":
		// Hidden: this is what CI and CONTRIBUTING.md call to decide whether a change
		// can merge itself. See changed.go.
		out, note, err := changedReport(args)
		if err != nil {
			die(err)
		}
		fmt.Fprint(os.Stderr, note)
		fmt.Print(out)
	case "init":
		dir, force, engagement := ".", false, false
		for _, a := range args {
			switch a {
			case "--force", "-f":
				force = true
			case "--engagement":
				engagement = true
			default:
				// A typo'd flag must not become a directory name. Without this,
				// `spawn init --engagment` silently creates a directory called
				// "--engagment" and writes the whole kit into it.
				if strings.HasPrefix(a, "-") {
					die(fmt.Errorf("unknown flag %q; usage: spawn init [--engagement] [--force] [dir]", a))
				}
				dir = a
			}
		}
		if err := initKit(dir, force, engagement); err != nil {
			die(err)
		}
	case "profiles":
		// --names is the stable, parseable form. The table is for humans and its
		// header and rule are not contractual: a CI step that awk'd the table
		// started treating "SUITE" and "-----" as suite names the moment the table
		// gained a header.
		if len(args) == 1 && args[0] == "--names" {
			for _, n := range profileNames() {
				fmt.Println(n)
			}
			return
		}
		if len(args) > 0 {
			die(fmt.Errorf("usage: spawn profiles [--names]"))
		}
		if err := listProfiles(); err != nil {
			die(err)
		}
	case "smoke":
		if err := requireDeps(depNix, depPodman); err != nil {
			die(err)
		}
		keep := false
		var prof string
		for _, a := range args {
			switch a {
			case "--keep":
				keep = true
			default:
				if prof != "" {
					die(fmt.Errorf("usage: spawn smoke [--keep] <suite>"))
				}
				prof = a
			}
		}
		if prof == "" {
			die(fmt.Errorf("usage: spawn smoke [--keep] <suite> (have: %s)",
				strings.Join(profileNames(), ", ")))
		}
		if err := smoke(prof, keep); err != nil {
			die(err)
		}
	case "check":
		if err := requireDeps(depNix); err != nil {
			die(err)
		}
		path, _ := manifestArg(args)
		m := load(path)
		drv, err := m.check()
		if err != nil {
			die(fmt.Errorf("%s does not evaluate:\n%s", path, err))
		}
		t := newTable()
		t.add("env", ui.paint(ui.bold, m.Name))
		if len(m.Profiles) > 0 {
			t.add("suites", strings.Join(m.Profiles, ", "))
		}
		t.add("packages", fmt.Sprint(len(m.resolved)))
		t.add("nixpkgs", shortRev(m.Nixpkgs))
		if len(m.Secrets) > 0 {
			t.add("secrets", strings.Join(sortedKeys(m.Secrets), ", "))
		}
		if len(m.Persist) > 0 {
			t.add("persist", strings.Join(m.Persist, ", "))
		}
		for _, r := range m.privilegeRows(filepath.Dir(absPath(path)), nil) {
			t.add(r[0], r[1])
		}
		// An override means this env is not running stock nixpkgs. Say so: it is the
		// kind of thing that should never be a surprise when a result is disputed.
		if ov := m.overriddenBy(); len(ov) > 0 {
			t.add("spawn-maintained", strings.Join(ov, ", "))
		}
		t.add("derivation", ui.paint(ui.dim, drv))
		t.print()
		// What the suites need from the host that spawn will not grant itself.
		for _, p := range m.Profiles {
			notes, err := profileNotes(p)
			if err != nil {
				die(err)
			}
			for _, n := range notes {
				fmt.Println(ui.paint(ui.yellow, "note"), n)
			}
		}
		if why := m.policyUndoneBy(); why != "" {
			fmt.Println(ui.paint(ui.yellow, "warning"), why)
		}
		fmt.Println(ui.paint(ui.green, "evaluates; nothing was downloaded"))
	case "up":
		if err := requireDeps(depNix, depPodman); err != nil {
			die(err)
		}
		exitWith(upTarget(resolveTarget(args)))
	case "exec":
		if err := requireDeps(depNix, depPodman); err != nil {
			die(err)
		}
		var timeout time.Duration
		for len(args) > 0 && (args[0] == "--timeout" || strings.HasPrefix(args[0], "--timeout=")) {
			v, ok := strings.CutPrefix(args[0], "--timeout=")
			args = args[1:]
			if !ok && len(args) > 0 {
				v, args = args[0], args[1:]
			}
			d, err := time.ParseDuration(v)
			if err != nil || d <= 0 {
				die(fmt.Errorf("--timeout %q is not a duration like 90s or 5m", v))
			}
			timeout = d
		}
		if len(args) > 1 && args[1] == "--" {
			args = append(args[:1], args[2:]...)
		}
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: spawn exec [--timeout 90s] <env> [--] <command> [args...]")
			os.Exit(2)
		}
		exitWith(execEnv(args[0], args[1:], timeout))
	case "ip":
		if err := requireDeps(depPodman); err != nil {
			die(err)
		}
		env := arg1(args, "ip")
		if err := validEnvName(env); err != nil {
			die(err)
		}
		prof := inspect(env, `{{index .Config.Labels "spawn.profile"}}`)
		if prof == "" {
			die(fmt.Errorf("no env named %q", env))
		}
		ip := vpnIP(env, prof)
		if ip == "" {
			die(fmt.Errorf("%s has no VPN address (no tunnel, not up yet, or the env is stopped)", env))
		}
		fmt.Println(ip)
	case "doctor":
		path, _ := manifestArg(args)
		// Unlike the other commands, doctor is useful with no manifest at all.
		if _, err := os.Stat(path); err != nil {
			path = ""
		}
		if err := doctor(path); err != nil {
			die(err)
		}
	case "diff":
		ch, err := diffEnv(arg1(args, "diff"))
		if err != nil {
			die(err)
		}
		if len(ch) == 0 {
			fmt.Println(ui.paint(ui.dim, "nothing changed since the env was created"))
			break
		}
		tb := newTable("", "BYTES", "PATH")
		for _, c := range ch {
			colour := ui.green
			switch c.Kind {
			case "deleted":
				colour = ui.red
			case "modified":
				colour = ui.yellow
			}
			tb.add(ui.paint(colour, c.Kind), fmt.Sprint(c.Size), c.Path)
		}
		tb.print()
		fmt.Printf("\n%d file(s) changed\n", len(ch))
	case "cp":
		if err := requireDeps(depPodman); err != nil {
			die(err)
		}
		if len(args) != 2 {
			die(fmt.Errorf("usage: spawn cp <host-path> <env>:/path, or spawn cp <env>:/path <host-path>"))
		}
		if err := cpEnv(args[0], args[1]); err != nil {
			die(err)
		}
	case "export":
		if err := requireDeps(depPodman); err != nil {
			die(err)
		}
		if len(args) != 2 {
			die(fmt.Errorf("usage: spawn export <env> <file.tar.gz>"))
		}
		n, err := exportEnv(args[0], args[1])
		if err != nil {
			die(err)
		}
		fmt.Printf("exported %s to %s (%d bytes)\n", args[0], args[1], n)
		fmt.Println(ui.paint(ui.dim,
			"The nix closure is not included: the manifest pins the revision to rebuild it from."))
	case "import":
		if err := requireDeps(depNix, depPodman); err != nil {
			die(err)
		}
		if len(args) < 1 || len(args) > 2 {
			die(fmt.Errorf("usage: spawn import <file.tar.gz> [new-name]"))
		}
		newName := ""
		if len(args) == 2 {
			newName = args[1]
		}
		name, mpath, err := importEnv(args[0], newName)
		if err != nil {
			die(err)
		}
		m := load(mpath)
		if reach := m.hostReach(); len(reach) > 0 {
			fmt.Printf("imported as %s, but NOT built: its manifest reaches this host\n", name)
			for _, r := range reach {
				fmt.Println("  " + ui.paint(ui.yellow, r))
			}
			fmt.Printf("Read %s, and build it only if you trust it:\n  spawn up %s\n", mpath, mpath)
			return
		}
		fmt.Printf("imported as %s; building it from the exported manifest\n", name)
		if err := up(m, mpath, []string{"true"}); err != nil {
			die(err)
		}
		fmt.Printf("%s is ready: spawn up %s\n", name, name)
	case "mcp":
		// Speaks MCP over stdio, so nothing but protocol may reach stdout.
		mcpMain()
	case "audit":
		if err := requireDeps(depPodman); err != nil {
			die(err)
		}
		env := arg1(args, "audit")
		prof := inspect(env, `{{index .Config.Labels "spawn.profile"}}`)
		if prof == "" {
			die(fmt.Errorf("no env named %q", env))
		}
		entries, err := auditEgress(env, prof)
		if err != nil {
			die(err)
		}
		if len(entries) == 0 {
			fmt.Println(ui.paint(ui.dim, "nothing was refused: the env has not tried to reach a blocked address"))
			break
		}
		tb := newTable("REFUSED DESTINATION", "FORGOTTEN IN")
		for _, e := range entries {
			exp := e.Expires
			if exp == "" {
				exp = "-"
			}
			tb.add(ui.paint(ui.red, e.Addr), ui.paint(ui.dim, exp))
		}
		tb.print()
		fmt.Printf("\n%d destination(s) refused by the egress policy\n", len(entries))
	case "snapshot":
		if err := requireDeps(depPodman); err != nil {
			die(err)
		}
		if len(args) < 1 || len(args) > 2 {
			die(fmt.Errorf("usage: spawn snapshot <env> [tag]"))
		}
		tag := ""
		if len(args) == 2 {
			tag = args[1]
		}
		dst, err := snapshot(args[0], tag)
		if err != nil {
			die(err)
		}
		fmt.Printf("snapshot saved: %s\n", ui.paint(ui.dim, dst))
	case "snapshots":
		snaps, err := listSnapshots(arg1(args, "snapshots"))
		if err != nil {
			die(err)
		}
		if len(snaps) == 0 {
			fmt.Println(ui.paint(ui.dim, "no snapshots"))
			break
		}
		for _, s := range snaps {
			fmt.Println(s)
		}
	case "restore":
		if err := requireDeps(depPodman); err != nil {
			die(err)
		}
		if len(args) != 2 {
			die(fmt.Errorf("usage: spawn restore <env> <tag>"))
		}
		if err := restore(args[0], args[1]); err != nil {
			die(err)
		}
		fmt.Printf("restored %s from %s; spawn up starts it again\n", args[0], args[1])
	case "fork":
		if err := requireDeps(depPodman); err != nil {
			die(err)
		}
		if len(args) != 2 {
			die(fmt.Errorf("usage: spawn fork <env> <new-name>"))
		}
		if err := fork(args[0], args[1]); err != nil {
			die(err)
		}
		fmt.Printf("forked %s -> %s (filesystem only; running processes are not copied)\n",
			args[0], args[1])
	case "ls":
		if err := requireDeps(depPodman); err != nil {
			die(err)
		}
		if err := ls(); err != nil {
			die(err)
		}
	case "stop":
		if err := requireDeps(depPodman); err != nil {
			die(err)
		}
		if err := stop(arg1(args, "stop")); err != nil {
			die(err)
		}
	case "rm":
		if err := requireDeps(depPodman); err != nil {
			die(err)
		}
		purge := len(args) > 0 && args[0] == "--purge"
		if purge {
			args = args[1:]
		}
		if len(args) == 0 {
			fmt.Fprintln(os.Stderr, "usage: spawn rm [--purge] <name>...")
			os.Exit(2)
		}
		// One bad name must not spare the rest: remove what can be removed, report
		// each failure, and fail overall if any did.
		failed := false
		for _, name := range args {
			if err := rm(name, purge); err != nil {
				fmt.Fprintln(os.Stderr, "spawn:", err)
				failed = true
			}
		}
		if failed {
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "spawn: unknown command %q\n\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}
}

// listProfiles shows the built-in suites with what each is for, so choosing one does
// not require opening the repository.
func listProfiles() error {
	t := newTable("SUITE", "TOOLS", "FOR")
	for _, n := range profileNames() {
		ts, err := profileTools(n)
		if err != nil {
			return err
		}
		d, err := profileDescription(n)
		if err != nil {
			return err
		}
		t.add(n, fmt.Sprint(len(ts)), ui.paint(ui.dim, d))
	}
	t.print()
	return nil
}

// dedupeAppend adds values not already present, preserving order.
func dedupeAppend(dst []string, add ...string) []string {
	seen := map[string]bool{}
	for _, d := range dst {
		seen[d] = true
	}
	for _, a := range add {
		if !seen[a] {
			seen[a] = true
			dst = append(dst, a)
		}
	}
	return dst
}
