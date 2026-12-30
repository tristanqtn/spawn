package main

import (
	"slices"
	"testing"
)

func TestCpArgsNeedExactlyOneEnvSide(t *testing.T) {
	in, env, err := cpArgs("./exploit.tar.gz", "lab:/root/exploit.tar.gz")
	if err != nil || env != "lab" || !slices.Equal(in, []string{"cp", "./exploit.tar.gz", "spawn-lab:/root/exploit.tar.gz"}) {
		t.Errorf("in: %v %q %v", in, env, err)
	}
	out, env, err := cpArgs("lab:/loot/hashes.txt", ".")
	if err != nil || env != "lab" || !slices.Equal(out, []string{"cp", "spawn-lab:/loot/hashes.txt", "."}) {
		t.Errorf("out: %v %q %v", out, env, err)
	}
	for _, bad := range [][2]string{
		{"a.txt", "b.txt"},            // neither side is an env
		{"lab:/a", "other:/b"},        // both are
		{"a.txt", "lab:relative"},     // an env path must be absolute
		{"a.txt", "../x:/etc/passwd"}, // not an env name, so a host path: neither side
		{"/tmp/a:b", "/tmp/c"},        // a colon in a host path is not an env
	} {
		if _, _, err := cpArgs(bad[0], bad[1]); err == nil {
			t.Errorf("cp %s %s accepted", bad[0], bad[1])
		}
	}
}
