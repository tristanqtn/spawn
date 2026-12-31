package main

import (
	"strings"
	"testing"
)

func TestCacheConfigOnlyWhenComplete(t *testing.T) {
	url, key := cacheURL, cacheKey
	t.Cleanup(func() { cacheURL, cacheKey = url, key })

	cacheURL, cacheKey = "", ""
	if c := cacheConfig(); c != "" {
		t.Errorf("no cache should add nothing, got %q", c)
	}
	cacheURL = "https://spawn.cachix.org"
	if c := cacheConfig(); c != "" {
		t.Errorf("a cache with no key should add nothing, got %q", c)
	}
	cacheKey = "spawn.cachix.org-1:abc="
	c := cacheConfig()
	if !strings.Contains(c, "\nextra-substituters = https://spawn.cachix.org") ||
		!strings.Contains(c, "\nextra-trusted-public-keys = spawn.cachix.org-1:abc=") {
		t.Errorf("cacheConfig() = %q", c)
	}
}

func TestCacheTrusted(t *testing.T) {
	url, key := cacheURL, cacheKey
	t.Cleanup(func() { cacheURL, cacheKey = url, key })
	cacheURL, cacheKey = "https://spawn.cachix.org", "spawn.cachix.org-1:abc="

	for conf, want := range map[string]bool{
		"trusted-users = root\n":                            false,
		"substituters = https://spawn.cachix.org\n":         false, // key missing
		"trusted-users = root alice\n":                      true,
		"trusted-users = *\n":                               true,
		"trusted-users = root @wheel\n":                     false, // groups are not resolved
		"trusted-substituters = https://spawn.cachix.org\n": false, // key missing
		"trusted-substituters = https://spawn.cachix.org\ntrusted-public-keys = cache.nixos.org-1:x spawn.cachix.org-1:abc=\n": true,
		"substituters = https://spawn.cachix.org\ntrusted-public-keys = spawn.cachix.org-1:abc=\n":                             true,
	} {
		if got := cacheTrusted(conf, "alice"); got != want {
			t.Errorf("cacheTrusted(%q) = %v, want %v", conf, got, want)
		}
	}
}
