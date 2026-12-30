package main

// spawn cp: one file in or out of a running env, without a manifest edit and a
// rebuild. [files] is for declared inputs; this is for the exploit fetched on the host a
// minute ago, and the loot coming back.
//
// It is podman cp rather than a host-side copy into the rootfs, for two reasons: a
// persist directory or a mount is a separate host directory bind-mounted over the
// rootfs, so a rootfs copy would land underneath it, invisible; and podman resolves
// the in-env path inside the container, so a link the env planted points at most
// somewhere else in the env. Files copied in are owned by the env's root.

import (
	"fmt"
	"strings"
)

// envPath splits "env:/path" into its env and path. A host path is anything else,
// including a relative one with a colon later on (./a:b).
func envPath(arg string) (env, path string, ok bool) {
	env, path, found := strings.Cut(arg, ":")
	if !found || !strings.HasPrefix(path, "/") || !attrRe.MatchString(env) {
		return "", "", false
	}
	return env, path, true
}

// cpArgs renders the podman cp invocation, and names the env it touches.
func cpArgs(src, dst string) (args []string, env string, err error) {
	se, sp, sIn := envPath(src)
	de, dp, dIn := envPath(dst)
	switch {
	case sIn == dIn:
		return nil, "", fmt.Errorf("exactly one side must be <env>:/path: spawn cp <host> <env>:/path, or spawn cp <env>:/path <host>")
	case sIn:
		return []string{"cp", cname(se) + ":" + sp, dst}, se, nil
	default:
		return []string{"cp", src, cname(de) + ":" + dp}, de, nil
	}
}

func cpEnv(src, dst string) error {
	args, env, err := cpArgs(src, dst)
	if err != nil {
		return err
	}
	if !envExists(env) {
		return fmt.Errorf("no env named %q", env)
	}
	// podman cp cannot reach a stopped --rootfs container's own filesystem, and
	// starting it here would skip the egress policy that spawn up applies first.
	if inspect(env, "{{.State.Running}}") != "true" {
		return fmt.Errorf("%s is not running; spawn up %s first", env, env)
	}
	_, err = podmanOut(args...)
	return err
}
