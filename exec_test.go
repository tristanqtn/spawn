package main

import (
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestTunnelAddrPicksTheVPNInterface(t *testing.T) {
	brief := "lo               UNKNOWN        127.0.0.1/8 \n" +
		"eth0@if5         UP             10.88.0.4/16 \n" +
		"tun0             UNKNOWN        10.10.14.23/23 \n"
	if got := tunnelAddr(brief); got != "10.10.14.23" {
		t.Errorf("tun0: got %q", got)
	}
	if got := tunnelAddr("wg0              UNKNOWN        10.8.0.2/32 \n"); got != "10.8.0.2" {
		t.Errorf("wg0: got %q", got)
	}
	// No tunnel, or a tunnel with no address yet: nothing, not eth0's address.
	if got := tunnelAddr("eth0 UP 10.88.0.4/16\ntun0 DOWN\n"); got != "" {
		t.Errorf("no tunnel address: got %q", got)
	}
}

func TestExecArgsStreamTimeoutAndVPNIP(t *testing.T) {
	r := execRun{env: "lab", prof: "/nix/store/p", workdir: "/workspace", shell: "/nix/store/p/bin/zsh",
		cmd: []string{"nmap", "-sV", "10.10.10.5"}, vpnIP: "10.10.14.23", timeout: 90 * time.Second}
	a := strings.Join(r.args(), " ")
	for _, want := range []string{
		"-e SPAWN_VPN_IP=10.10.14.23",
		"-e PYTHONUNBUFFERED=1",
		"-i spawn-lab /nix/store/p/bin/bash -c",
		"timeout --kill-after=5s 90s stdbuf -oL nmap -sV 10.10.10.5",
		"-w /workspace",
	} {
		if !strings.Contains(a, want) {
			t.Errorf("args lack %q:\n%s", want, a)
		}
	}

	// A shell is interactive: a tty, no wrapper, nothing between podman and the shell.
	r.cmd, r.timeout, r.vpnIP = nil, 0, ""
	defer func(f func() bool) { stdinTTY = f }(stdinTTY)
	stdinTTY = func() bool { return true }
	sh := r.args()
	if !slices.Contains(sh, "-it") || sh[len(sh)-1] != r.shell || slices.Contains(sh, "stdbuf") {
		t.Errorf("shell args: %v", sh)
	}
	// stdin not a terminal (`spawn up </dev/null`): no tty, or the shell never sees EOF.
	stdinTTY = func() bool { return false }
	if noTTY := r.args(); slices.Contains(noTTY, "-it") || !slices.Contains(noTTY, "-i") {
		t.Errorf("shell args without a terminal: %v", noTTY)
	}
	if strings.Contains(strings.Join(sh, " "), "SPAWN_VPN_IP") {
		t.Error("SPAWN_VPN_IP set with no tunnel address")
	}
}

// The wrapper is real bash: it must keep stdin, record the pid, clean up, and pass
// the command's exit status through.
func TestExecWrapperKeepsStdinAndStatus(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("no bash")
	}
	pid := t.TempDir() + "/pid"
	c := exec.Command("bash", "-c", wrapper, pid, "bash", "-c", "cat; exit 3")
	c.Stdin = strings.NewReader("piped\n")
	out, err := c.Output()
	if string(out) != "piped\n" {
		t.Errorf("stdin did not reach the command: %q", out)
	}
	if code, ok := exitCode(err); !ok || code != 3 {
		t.Errorf("exit status = %v, want 3", err)
	}
	if _, err := exec.Command("test", "-e", pid).Output(); err == nil {
		t.Error("pid file left behind")
	}
}

// --timeout goes before the env or right after it; after `--` it belongs to the command.
func TestExecArgsTimeoutEitherSide(t *testing.T) {
	for _, tc := range []struct {
		args    []string
		cmd     string
		timeout time.Duration
	}{
		{[]string{"--timeout", "5s", "lab", "--", "sleep", "30"}, "sleep 30", 5 * time.Second},
		{[]string{"lab", "--timeout", "5s", "--", "sleep", "30"}, "sleep 30", 5 * time.Second},
		{[]string{"lab", "--timeout=5s", "sleep", "30"}, "sleep 30", 5 * time.Second},
		{[]string{"lab", "--", "--timeout", "5s"}, "--timeout 5s", 0},
		{[]string{"lab", "echo", "--timeout"}, "echo --timeout", 0},
	} {
		env, cmd, timeout, err := execArgs(tc.args)
		if err != nil || env != "lab" || strings.Join(cmd, " ") != tc.cmd || timeout != tc.timeout {
			t.Errorf("%v: got env=%q cmd=%q timeout=%v err=%v", tc.args, env, cmd, timeout, err)
		}
	}
	if _, _, _, err := execArgs([]string{"lab", "--timeout", "soon", "true"}); err == nil {
		t.Error("a bad duration after the env was accepted")
	}
}
