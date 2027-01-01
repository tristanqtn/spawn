package main

// Running a command inside an env, for scripts and agents as much as for people.
//
// Three things a script needs that a bare `podman exec` does not give it:
//
//   - Output as it happens. A program whose stdout is a pipe block-buffers it, so a
//     command killed by the caller's timeout used to come back with nothing at all.
//     The command runs under coreutils' stdbuf (line-buffered stdout; coreutils is in
//     every env) and with PYTHONUNBUFFERED set, so each line is written as it is made.
//   - A command that dies with spawn. podman exec does not pass SIGINT or SIGTERM on,
//     so killing spawn left the command running inside the env with nobody reading
//     it. spawn catches both and sends them to the command itself.
//   - A tunnel that is up before the command starts, and its address. See vpnIP.

import (
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// tunnelWait bounds how long a command waits for the VPN to get an address. Past it
// the command runs anyway: the kill switch still holds, so nothing leaks, and a shell
// in an env whose tunnel will not come up is exactly what is needed to find out why.
const tunnelWait = 30 * time.Second

// tunnelAddr picks the VPN address out of `ip -4 -brief addr`: the first address on
// tun0 or wg0, the two interfaces spawn names its tunnels, without its prefix length.
func tunnelAddr(brief string) string {
	for _, line := range strings.Split(brief, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || (f[0] != "tun0" && f[0] != "wg0") {
			continue
		}
		ip, _, _ := strings.Cut(f[2], "/")
		return ip
	}
	return ""
}

// vpnIP returns the env's tunnel address, or "" when it has none (no VPN, not up yet,
// or no iproute2 in the env).
func vpnIP(env, prof string) string {
	out, err := podmanOut("exec", cname(env), prof+"/bin/ip", "-4", "-brief", "addr")
	if err != nil {
		return ""
	}
	return tunnelAddr(out)
}

// waitForTunnel waits until the env's tunnel has an address, and returns it.
func waitForTunnel(env, prof string) string {
	if ip := vpnIP(env, prof); ip != "" {
		return ip
	}
	fmt.Fprintln(os.Stderr, "spawn: waiting for the VPN tunnel")
	for deadline := time.Now().Add(tunnelWait); time.Now().Before(deadline); {
		time.Sleep(500 * time.Millisecond)
		if ip := vpnIP(env, prof); ip != "" {
			return ip
		}
	}
	fmt.Fprintf(os.Stderr, "spawn: the tunnel has no address after %s; continuing, the kill switch is still in force\n", tunnelWait)
	return ""
}

// execRun is one command (or shell) to run in an env.
type execRun struct {
	env, prof, workdir, shell string
	cmd                       []string      // empty: an interactive shell
	vpnIP                     string        // exported as SPAWN_VPN_IP when set
	timeout                   time.Duration // 0: none
}

// pidFile is where the wrapper records the command's pid inside the env, so a
// signal spawn receives can be passed on to it. Per spawn process, so two concurrent
// execs in one env cannot signal each other's command.
func pidFile() string { return fmt.Sprintf("/tmp/.spawn-exec-%d", os.Getpid()) }

// wrapper runs the command in the background so its pid can be recorded, with stdin
// passed explicitly (a background job otherwise reads /dev/null), and exits with the
// command's status. $0 is the pid file. set -m puts the job in its own process group,
// led by that pid, so a signal reaches everything the command started -- signalling
// the pid alone left `sh -c '... | tr'` pipelines running.
const wrapper = `set -m; "$@" <&0 & p=$!; echo "$p" > "$0"; wait "$p"; rc=$?; rm -f "$0"; exit "$rc"`

// stdinTTY is a variable so a test can pick either answer.
var stdinTTY = func() bool { return isTerminal(os.Stdin) }

// args renders the podman exec invocation.
func (r execRun) args() []string {
	ex := []string{"exec", "-e", "PATH=" + r.prof + "/bin", "-w", r.workdir}
	if r.vpnIP != "" {
		ex = append(ex, "-e", "SPAWN_VPN_IP="+r.vpnIP)
	}
	if len(r.cmd) == 0 {
		// A tty only for a terminal: with one, podman never passes EOF on, so
		// `spawn up </dev/null` built the env and then hung at its prompt forever.
		// Without, the shell reads commands from stdin and exits at its end.
		if !stdinTTY() {
			return append(ex, "-i", cname(r.env), r.shell)
		}
		return append(ex, "-it", cname(r.env), r.shell)
	}
	// -i so a command can be piped into: `echo x | spawn up env.toml cat`.
	// Without it podman does not attach stdin and the command reads EOF.
	ex = append(ex, "-e", "PYTHONUNBUFFERED=1", "-i", cname(r.env),
		r.prof+"/bin/bash", "-c", wrapper, pidFile())
	if r.timeout > 0 {
		// coreutils' timeout: exit status 124 when it fires, and a KILL if the
		// command ignores the TERM.
		ex = append(ex, "timeout", "--kill-after=5s", strconv.FormatFloat(r.timeout.Seconds(), 'f', -1, 64)+"s")
	}
	ex = append(ex, "stdbuf", "-oL")
	return append(ex, r.cmd...)
}

// run executes it with the terminal attached.
func (r execRun) run() error {
	if len(r.cmd) == 0 {
		return podmanIO(r.args()...)
	}
	c := exec.Command("podman", r.args()...)
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigs)
	if err := c.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	for {
		select {
		case err := <-done:
			return err
		case s := <-sigs:
			name := "TERM"
			if s == syscall.SIGINT {
				name = "INT"
			}
			r.signalGroup(name)
		}
	}
}

// signalGroup sends a signal to the command's process group inside the env. After INT
// it watches the group for up to 2s and sends TERM to whatever is left: a
// non-interactive shell starts its & jobs with SIGINT ignored (POSIX), so INT alone
// left them running (#42). That has to happen in here, in one exec: podman returns as
// soon as the command itself dies, and the wrapper then removes the pid file.
// Best effort: if the command already exited there is no pid to signal.
func (r execRun) signalGroup(name string) {
	script := `[ -f "$1" ] || exit 0; g=-$(<"$1"); kill -` + name + ` -- "$g"`
	if name == "INT" {
		script += `; for ((i = 0; i < 20; i++)); do kill -0 -- "$g" 2>/dev/null || exit 0; "$2"/sleep 0.1; done; kill -TERM -- "$g"`
	}
	podmanOut("exec", cname(r.env), r.prof+"/bin/bash", "-c", script, "_", pidFile(), r.prof+"/bin")
}

// takeTimeout strips leading --timeout D / --timeout=D flags from args.
func takeTimeout(args []string) ([]string, time.Duration, error) {
	var timeout time.Duration
	for len(args) > 0 && (args[0] == "--timeout" || strings.HasPrefix(args[0], "--timeout=")) {
		v, ok := strings.CutPrefix(args[0], "--timeout=")
		args = args[1:]
		if !ok && len(args) > 0 {
			v, args = args[0], args[1:]
		}
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return nil, 0, fmt.Errorf("--timeout %q is not a duration like 90s or 5m", v)
		}
		timeout = d
	}
	return args, timeout, nil
}

// execArgs parses `spawn exec`'s arguments: the env, then the command. --timeout may
// come before the env or right after it: `spawn exec lab --timeout 5s -- cmd` used
// to hand --timeout to the command, which failed with an error naming stdbuf (#42).
func execArgs(args []string) (env string, cmd []string, timeout time.Duration, err error) {
	args, timeout, err = takeTimeout(args)
	if err != nil || len(args) == 0 {
		return "", nil, 0, err
	}
	env = args[0]
	rest, after, err := takeTimeout(args[1:])
	if err != nil {
		return "", nil, 0, err
	}
	if after > 0 {
		timeout = after
	}
	if len(rest) > 0 && rest[0] == "--" {
		rest = rest[1:]
	}
	return env, rest, timeout, nil
}

// exitCode is the status a command in the env exited with, so spawn can exit with it
// too: a script needs `spawn exec env false` to fail as false does, not as spawn does.
func exitCode(err error) (int, bool) {
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode(), true
	}
	return 0, false
}

// execEnv is `spawn exec`: run a command in an existing env. A running env is used
// as it is, so a script pays for one podman exec rather than a nix evaluation; a
// stopped one is brought up from its manifest first, exactly as `spawn up <env>` does.
func execEnv(env string, cmd []string, timeout time.Duration) error {
	if err := validEnvName(env); err != nil {
		return err
	}
	if !envExists(env) {
		return fmt.Errorf("no env named %q", env)
	}
	if inspect(env, "{{.State.Running}}") != "true" {
		return upTarget(target{env: env, cmd: cmd, timeout: timeout})
	}
	prof := inspect(env, `{{index .Config.Labels "spawn.profile"}}`)
	if prof == "" {
		return errNoProfile
	}
	r := execRun{env: env, prof: prof, workdir: "/root", cmd: cmd, timeout: timeout}
	// The manifest says whether there is a tunnel to wait for and where a shell
	// starts. Without it (moved, deleted, invalid) run anyway, as attach does.
	m, err := Parse(readFileOrNil(inspect(env, `{{index .Config.Labels "spawn.manifest"}}`)))
	switch {
	case err != nil:
		r.vpnIP = vpnIP(env, prof)
	case m.VPN.declared():
		r.workdir = m.workdir()
		r.vpnIP = waitForTunnel(env, prof)
	default:
		r.workdir = m.workdir()
	}
	return r.run()
}

func readFileOrNil(path string) []byte {
	b, _ := os.ReadFile(path)
	return b
}
