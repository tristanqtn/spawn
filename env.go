package main

// Container lifecycle. Podman already tracks containers, so spawn keeps no state file
// of its own: the manifest name, the resolved profile and the manifest path live on the
// container as labels, and `podman ps` is the source of truth.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// A multi-user nix install puts its daemon socket here. The socket's DIRECTORY is
// mode 0770 root:nix-users, and that gid is not mapped into a rootless userns, so the
// container cannot traverse it -- so bind-mount the socket file itself (mode 0666).
// Store writes then happen host-side as root, which is why /nix can stay read-only
// inside the env and one env still cannot corrupt another.
const nixDaemonSocket = "/nix/var/nix/daemon-socket/socket"
const envDaemonSocket = "/spawn-nix-daemon"

func dataDir() string {
	if d := os.Getenv("XDG_DATA_HOME"); d != "" {
		return filepath.Join(d, "spawn")
	}
	h, err := os.UserHomeDir()
	if err != nil {
		h = "."
	}
	return filepath.Join(h, ".local", "share", "spawn")
}

// envDir holds the env's writable rootfs. --rootfs uses the directory directly with no
// overlay, so anything the env writes outside /nix lands here and survives a restart.
func envDir(name string) string   { return filepath.Join(dataDir(), "envs", name) }
func cname(name string) string    { return "spawn-" + name }
func certPath(prof string) string { return prof + "/etc/ssl/certs/ca-bundle.crt" }

// podmanOut runs podman and returns its trimmed stdout.
func podmanOut(args ...string) (string, error) {
	out, err := exec.Command("podman", args...).Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok && len(ee.Stderr) > 0 {
			return "", fmt.Errorf("podman %s: %s", args[0], strings.TrimSpace(string(ee.Stderr)))
		}
		return "", fmt.Errorf("podman %s: %w", args[0], err)
	}
	return strings.TrimSpace(string(out)), nil
}

// podmanIO runs podman with the terminal attached, for exec and attach.
func podmanIO(args ...string) error {
	c := exec.Command("podman", args...)
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	return c.Run()
}

// inspect returns "" when the container does not exist.
func inspect(name, format string) string {
	out, err := podmanOut("inspect", "--type", "container", "-f", format, cname(name))
	if err != nil {
		return ""
	}
	return out
}

// createArgs renders the whole podman create invocation, plus a fingerprint of it.
// The fingerprint is what makes the manifest authoritative: a changed mount, port,
// cap or limit has to replace the container just as a changed tool list does, and
// comparing one hash is cheaper and more honest than comparing each field back out
// of podman inspect.
func createArgs(m *Manifest, prof, manifestPath string) ([]string, string, error) {
	root := filepath.Join(envDir(m.Name), "rootfs")
	// There is no base image, so the few directories podman and bash expect have to
	// exist before the container can start.
	for _, d := range []string{"etc", "root", "tmp"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			return nil, "", err
		}
	}
	args := []string{
		// --rootfs is a boolean flag: the path is the first POSITIONAL arg, where an
		// image name would go. Every flag must precede it.
		"--rootfs",
		"-v", "/nix:/nix:ro",
		"-e", "PATH=" + prof + "/bin",
		"-e", "HOME=/root",
		// ponytail: covers curl/openssl/git. Tools that hardcode
		// /etc/ssl/certs/ca-certificates.crt need a real /etc; revisit in M2.
		"-e", "SSL_CERT_FILE=" + certPath(prof),
		"-e", "NIX_SSL_CERT_FILE=" + certPath(prof),
		"-e", "NIX_CONFIG=experimental-features = nix-command flakes",
		// The env's own name, so a prompt or a script can say which box it is in.
		"-e", "SPAWN_ENV=" + m.Name,
		// And the profile itself, so a script can find share/ and etc/ without
		// deriving them from $(command -v bash) and a pile of ../.
		"-e", "SPAWN_PROFILE=" + prof,
		"-w", m.workdir()}
	// An OpenCL implementation is useless unless the loader can find its ICD, and
	// ocl-icd only looks in /etc/OpenCL/vendors -- which in an env is spawn's seeded
	// /etc, not the profile. Without this hashcat starts, finds zero devices and
	// exits, which looks exactly like a broken package. Same reasoning as
	// SSL_CERT_FILE above: the profile knows where the file is, the tool does not.
	if m.has("pocl") {
		args = append(args, "-e", "OCL_ICD_VENDORS="+prof+"/etc/OpenCL/vendors")
	}
	if _, err := os.Stat(nixDaemonSocket); err == nil {
		args = append(args,
			"-v", nixDaemonSocket+":"+envDaemonSocket,
			"-e", "NIX_REMOTE=unix://"+envDaemonSocket)
	} else {
		fmt.Fprintf(os.Stderr, "spawn: no nix daemon at %s, so nix inside the env is read-only\n", nixDaemonSocket)
	}
	if j := m.Network.Join; j != "" {
		if err := ensureJoinedNetwork(j); err != nil {
			return nil, "", err
		}
		args = append(args, "--network", j)
	}
	rt, err := m.runtimeArgs(filepath.Dir(manifestPath))
	if err != nil {
		return nil, "", err
	}
	args = append(args, rt...)
	pers, err := m.persistArgs()
	if err != nil {
		return nil, "", err
	}
	args = append(args, pers...)
	// Secrets are staged on tmpfs and mounted read-only. The flags name the stage
	// directory, never the plaintext, so the fingerprint below stays secret-free.
	sec, err := m.stageSecrets(filepath.Dir(manifestPath))
	if err != nil {
		return nil, "", err
	}
	args = append(args, sec...)
	// PID 1 just has to stay alive; every real command arrives via podman exec.
	args = append(args, root, prof+"/bin/sleep", "infinity")

	sum := sha256.Sum256([]byte(strings.Join(args, "\x00")))
	fp := hex.EncodeToString(sum[:])

	full := append([]string{"create", "--name", cname(m.Name),
		"--label", "spawn.name=" + m.Name,
		"--label", "spawn.profile=" + prof,
		"--label", "spawn.manifest=" + manifestPath,
		"--label", "spawn.config=" + fp,
		// Recorded so `spawn up <name>` can attach without the manifest.
		"--label", "spawn.shell=" + m.shellBin(prof)}, args...)
	return full, fp, nil
}

// postStart runs the manifest's hooks inside the env, every time it starts, so a
// started env always matches what the manifest declared.
func postStart(m *Manifest, prof string) error {
	for _, h := range m.Hooks.PostStart {
		out, err := podmanOut("exec", "-e", "PATH="+prof+"/bin", "-w", "/root",
			cname(m.Name), prof+"/bin/bash", "-lc", h)
		if err != nil {
			return fmt.Errorf("hooks.post_start %q: %w", h, err)
		}
		if out != "" {
			fmt.Println(out)
		}
	}
	return nil
}

func up(m *Manifest, manifestPath string, cmd []string) error {
	return upRun(m, manifestPath, cmd, 0)
}

// upRun is up with a time limit on the command, for `spawn exec --timeout`.
func upRun(m *Manifest, manifestPath string, cmd []string, timeout time.Duration) error {
	if err := m.validateHostPaths(filepath.Dir(manifestPath)); err != nil {
		return err
	}
	if why := m.policyUndoneBy(); why != "" {
		fmt.Fprintln(os.Stderr, "spawn: warning:", why)
	}
	// Fail here rather than let podman fail with an unreadable conmon error.
	if fstype, why := checkRootfsFS(); why != "" {
		return fmt.Errorf("the env directory %s is on %s (%s), which cannot hold a container rootfs. "+
			"Set XDG_DATA_HOME to a path on the Linux filesystem, e.g. XDG_DATA_HOME=$HOME/.local/share",
			dataDir(), fstype, why)
	}
	prof, err := m.build()
	if err != nil {
		return err
	}
	args, fp, err := createArgs(m, prof, manifestPath)
	if err != nil {
		return err
	}
	// The manifest is the source of truth. If anything it declares has changed,
	// replace the container; the rootfs directory is kept, so nothing the env wrote
	// is lost.
	if cur := inspect(m.Name, `{{index .Config.Labels "spawn.config"}}`); cur != "" && cur != fp {
		fmt.Fprintln(os.Stderr, "spawn: manifest changed, recreating the container (rootfs kept)")
		if _, err := podmanOut("rm", "-f", cname(m.Name)); err != nil {
			return err
		}
	}
	if inspect(m.Name, "{{.Id}}") == "" {
		if _, err := podmanOut(args...); err != nil {
			return err
		}
	}
	// On every up, so that editing a host dotfile and re-running applies it -- even
	// to an env already running, since the rootfs directory IS the container's
	// filesystem. Base identity first, so a manifest can override any of it.
	if err := seedBaseEtc(m.Name, m.shellBin(prof), prof); err != nil {
		return err
	}
	if err := m.seedShell(prof); err != nil {
		return err
	}
	if err := m.seedFiles(filepath.Dir(manifestPath)); err != nil {
		return err
	}
	// The baseline records the env as spawn leaves it, so `spawn diff` reports what
	// the env changed rather than what spawn seeded. Written once: re-recording it
	// on every up would quietly adopt an agent's changes as the starting point.
	if _, err := os.Stat(filepath.Join(envDir(m.Name), baselineFile)); os.IsNotExist(err) {
		if err := writeBaseline(m.Name, prof); err != nil {
			return err
		}
	}
	// The network files have to exist before the container starts, so the policy can
	// go on at once rather than after something has had a chance to leak.
	if err := m.seedNetwork(prof, filepath.Dir(manifestPath)); err != nil {
		return err
	}
	if inspect(m.Name, "{{.State.Running}}") != "true" {
		if _, err := podmanOut("start", cname(m.Name)); err != nil {
			return err
		}
		// Policy and tunnel before any user hook, so a hook cannot be the thing
		// that leaks.
		if err := m.bringUpNetwork(prof); err != nil {
			// A tunnel that did not come up leaves the policy in force -- a sealed env,
			// kept so it can be debugged. A policy that did not load leaves nothing,
			// and the next `up` found the env running and went straight to the shell:
			// fail closed instead.
			if m.effectiveEgress() == egressAllow || policyInstalled(m.Name, prof) {
				return err
			}
			if _, kerr := podmanOut("kill", cname(m.Name)); kerr != nil {
				return fmt.Errorf("%w; and the env could not be stopped, so it is running WITHOUT its policy: %v", err, kerr)
			}
			return fmt.Errorf("%w; the env was stopped rather than left running without its policy", err)
		}
		if err := postStart(m, prof); err != nil {
			return err
		}
	}
	r := execRun{env: m.Name, prof: prof, workdir: m.workdir(), shell: m.shellBin(prof),
		cmd: cmd, timeout: timeout}
	// The tunnel connects in the background; a command started before it has an
	// address races it, so every scripted run used to begin with a wait loop.
	if m.VPN.declared() {
		r.vpnIP = waitForTunnel(m.Name, prof)
	}
	return r.run()
}

// envRecord is one env as podman reports it.
type envRecord struct{ Name, State, Age, Manifest string }

// listEnvs reads spawn's containers, optionally only those in one state.
//
// As JSON, not a --format template: `{{index .Labels "spawn.name"}}` stopped working
// on podman 6, where .Labels in a ps template is no longer a map, and `spawn ls`,
// completion and spawn_list all failed with a template error. The JSON form has
// carried Labels as an object since podman 4.
func listEnvs(state string) ([]envRecord, error) {
	args := []string{"ps", "-a", "--filter", "label=spawn.name", "--format", "json"}
	if state != "" {
		args = append(args, "--filter", "status="+state)
	}
	out, err := podmanOut(args...)
	if err != nil {
		return nil, err
	}
	return parseEnvList(out)
}

func parseEnvList(out string) ([]envRecord, error) {
	if strings.TrimSpace(out) == "" {
		return nil, nil
	}
	var cs []struct {
		Labels    map[string]string
		State     string
		CreatedAt string
	}
	if err := json.Unmarshal([]byte(out), &cs); err != nil {
		return nil, fmt.Errorf("could not read podman ps: %w", err)
	}
	recs := make([]envRecord, 0, len(cs))
	for _, c := range cs {
		recs = append(recs, envRecord{c.Labels["spawn.name"], c.State, c.CreatedAt, c.Labels["spawn.manifest"]})
	}
	sort.Slice(recs, func(i, j int) bool { return recs[i].Name < recs[j].Name })
	return recs, nil
}

func ls() error {
	recs, err := listEnvs("")
	if err != nil {
		return err
	}
	if len(recs) == 0 {
		fmt.Println(ui.paint(ui.dim, "no envs yet. Write a spawn.toml and run: spawn up"))
		return nil
	}
	t := newTable("NAME", "STATE", "AGE", "PERSIST", "MANIFEST")
	for _, r := range recs {
		f := []string{r.Name, r.State, r.Age, r.Manifest}
		state := f[1]
		switch state {
		case "running":
			state = ui.paint(ui.green, state)
		case "exited", "created":
			state = ui.paint(ui.dim, state)
		default:
			state = ui.paint(ui.yellow, state)
		}
		persist := ui.paint(ui.dim, "-")
		if dirExists(persistDir(f[0])) {
			persist = "yes"
		}
		// The manifest path is the least important column and the longest, so it is
		// the one that gets shortened.
		t.add(ui.paint(ui.bold, f[0]), state, f[2], persist, ui.paint(ui.dim, truncate(f[3], 44)))
	}
	t.print()
	return nil
}

func stop(name string) error {
	if err := validEnvName(name); err != nil {
		return err
	}
	if inspect(name, "{{.Id}}") == "" {
		return fmt.Errorf("no env named %q", name)
	}
	_, err := podmanOut("stop", cname(name))
	// The mount only means anything while the env runs, so do not leave plaintext
	// sitting in tmpfs afterwards.
	clearSecrets(name)
	return err
}

// rm destroys the container and the env's writable rootfs. Anything the env wrote that
// the manifest does not declare is gone, which is the point of a disposable env.
// Directories named in persist are KEPT unless purge is set, so rebuilding from
// scratch costs nothing you declared you wanted to keep.
func rm(name string, purge bool) error {
	if err := validEnvName(name); err != nil {
		return err
	}
	if inspect(name, "{{.Id}}") == "" && !dirExists(envDir(name)) && !dirExists(persistDir(name)) {
		return fmt.Errorf("no env named %q", name)
	}
	// Remove the container BEFORE touching the rootfs, and stop if it cannot be
	// removed. Deleting the rootfs out from under a live container loses data and
	// leaves an orphan, and reporting success while doing it is worse still.
	if existed := inspect(name, "{{.Id}}") != ""; existed {
		if _, err := podmanOut("rm", "-f", cname(name)); err != nil {
			return fmt.Errorf("could not remove the container, so the rootfs was left alone: %w", err)
		}
	}
	clearSecrets(name)
	if err := os.RemoveAll(envDir(name)); err != nil {
		return err
	}
	fmt.Printf("removed env %s and its rootfs\n", name)

	p := persistDir(name)
	if !dirExists(p) {
		return nil
	}
	if purge {
		fmt.Printf("purged persisted data at %s\n", p)
		return os.RemoveAll(p)
	}
	fmt.Printf("kept persisted data at %s (spawn rm --purge %s to delete it)\n", p, name)
	return nil
}

func dirExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

// execIn runs a script inside an env. It must use the PROFILE's bash: there is no base
// image, so /bin/sh does not exist -- a mistake that once made a leak test report a
// wide-open env when the policy was in fact installed.
//
// It lives here rather than in a test file because `spawn smoke` needs exactly this:
// run something in an env built from a profile and read what it printed.
func execIn(env, script string) (string, error) {
	prof := inspect(env, `{{index .Config.Labels "spawn.profile"}}`)
	if prof == "" {
		return "", errNoProfile
	}
	return podmanOut("exec", "-e", "PATH="+prof+"/bin", cname(env), prof+"/bin/bash", "-c", script)
}

var errNoProfile = errors.New("env has no recorded profile")
