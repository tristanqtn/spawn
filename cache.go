package main

import (
	"os/user"
	"slices"
	"strings"
)

// The binary cache for what spawn builds itself: the pkgs/ overrides (hashcat, neo4j)
// are not on cache.nixos.org, so without it every machine compiles them on a first
// `spawn up`. .github/workflows/cache.yml fills it weekly from main. Empty means no
// cache: nothing is added to nix's configuration. The key is Cachix-managed; it comes
// from https://app.cachix.org/api/v1/cache/spawn.
var (
	cacheURL = "https://spawn.cachix.org"
	cacheKey = "spawn.cachix.org-1:0SanXQJpDoV2IsnXwYXAM4rTFBklXPjOBRl8qp7BknA="
)

// cacheConfig is appended to NIX_CONFIG. The daemon only uses an extra substituter
// for a trusted user, or one it lists in trusted-substituters; anyone else gets a
// warning from nix and a build from source, which is what happens with no cache.
func cacheConfig() string {
	if cacheURL == "" || cacheKey == "" {
		return ""
	}
	return "\nextra-substituters = " + cacheURL + "\nextra-trusted-public-keys = " + cacheKey
}

// cacheTrusted reads `nix show-config` output: will the daemon take paths from the
// cache for this user? Either the user is trusted, or the daemon lists the cache and
// trusts its key.
// Group entries (@wheel) in trusted-users are not resolved, so a user trusted only
// through a group is reported untrusted.
func cacheTrusted(conf, username string) bool {
	set := map[string][]string{}
	for _, l := range strings.Split(conf, "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			set[strings.TrimSpace(k)] = strings.Fields(v)
		}
	}
	if u := set["trusted-users"]; slices.Contains(u, username) || slices.Contains(u, "*") {
		return true
	}
	listed := slices.Contains(set["trusted-substituters"], cacheURL) || slices.Contains(set["substituters"], cacheURL)
	return listed &&
		slices.Contains(set["trusted-public-keys"], cacheKey)
}

func currentUser() string {
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return ""
}
