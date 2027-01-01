package main

import "testing"

func TestShortRev(t *testing.T) {
	for ref, want := range map[string]string{
		"github:NixOS/nixpkgs/0a961f2ba865a8881a7689536f72d7a37a9b0c9b": "0a961f2",
		"github:NixOS/nixpkgs/nixos-unstable":                           "nixos-unstable",
		"github:NixOS/nixpkgs/abc":                                      "abc",
		"flake:local":                                                   "flake:local",
	} {
		if got := shortRev(ref); got != want {
			t.Errorf("shortRev(%q) = %q, want %q", ref, got, want)
		}
	}
}

func TestLimitField(t *testing.T) {
	// The cgroup controller is "cpu" but the manifest field is "cpus"; reporting the
	// controller name would send the user looking for a field that does not exist.
	if limitField("cpu") != "cpus" {
		t.Error("cpu controller should map to the limits.cpus field")
	}
	for _, c := range []string{"memory", "pids"} {
		if limitField(c) != c {
			t.Errorf("%s should map to itself", c)
		}
	}
}
