package main

// Regression tests for the holes the pre-release audit found. Each one was reproduced
// against the real binary before it was fixed; the comment on each test says what the
// reproduction did, so the reason it exists does not have to be rediscovered.

import (
	"archive/tar"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func isolate(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	t.Setenv("XDG_DATA_HOME", filepath.Join(d, "data"))
	if err := os.MkdirAll(filepath.Join(dataDir(), "envs"), 0o755); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestEnvCommandsRefuseANameThatIsAPath(t *testing.T) {
	d := isolate(t)
	precious := filepath.Join(d, "precious")
	if err := os.MkdirAll(precious, 0o755); err != nil {
		t.Fatal(err)
	}
	bad := "../../../precious"
	if err := rm(bad, true); err == nil {
		t.Error("rm accepted a path as an env name")
	}
	if !dirExists(precious) {
		t.Fatal("rm deleted a directory outside spawn's data dir")
	}
	if err := stop(bad); err == nil {
		t.Error("stop accepted a path as an env name")
	}
	if _, err := diffEnv(bad); err == nil {
		t.Error("diff accepted a path as an env name")
	}
	if _, err := snapshot(bad, "t"); err == nil {
		t.Error("snapshot accepted a path as an env name")
	}
	if _, err := listSnapshots(bad); err == nil {
		t.Error("snapshots accepted a path as an env name")
	}
	if err := restore(bad, "t"); err == nil {
		t.Error("restore accepted a path as an env name")
	}
	if err := fork(bad, "ok"); err == nil {
		t.Error("fork accepted a path as an env name")
	}
	if _, err := exportEnv(bad, filepath.Join(d, "x.tar.gz")); err == nil {
		t.Error("export accepted a path as an env name")
	}
	// Through MCP, which is where an agent -- or text an agent read -- picks the name.
	for _, tool := range []string{"spawn_destroy", "spawn_diff", "spawn_snapshot", "spawn_restore", "spawn_exec"} {
		if _, isErr := callTool(tool, []byte(`{"name":"`+bad+`","tag":"t","command":"true"}`)); !isErr {
			t.Errorf("%s accepted a path as an env name", tool)
		}
	}
	if !dirExists(precious) {
		t.Fatal("an MCP tool deleted a directory outside spawn's data dir")
	}
}

func TestRestoreRefusesATagThatIsAPath(t *testing.T) {
	isolate(t)
	if err := os.MkdirAll(rootfsDir("victim"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := restore("victim", "../../victim"); err == nil {
		t.Error("restore accepted a path as a snapshot tag")
	}
}

func TestSeedingNeverWritesThroughALinkTheEnvPlanted(t *testing.T) {
	d := isolate(t)
	victim := filepath.Join(d, "victim")
	if err := os.WriteFile(victim, []byte("precious\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	victimDir := filepath.Join(d, "victimdir")
	if err := os.MkdirAll(victimDir, 0o755); err != nil {
		t.Fatal(err)
	}
	etc := filepath.Join(rootfsDir("x"), "etc")
	if err := os.MkdirAll(etc, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(etc, "shells")); err != nil {
		t.Fatal(err)
	}
	// And a directory link, which the intermediate-component case needs.
	if err := os.MkdirAll(filepath.Join(rootfsDir("x"), "root"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victimDir, filepath.Join(rootfsDir("x"), "root", ".config")); err != nil {
		t.Fatal(err)
	}

	if err := seedBaseEtc("x", "/bin/bash", t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "precious\n" {
		t.Fatalf("seeding /etc/shells wrote through the env's symlink: host file now %q", b)
	}
	if fi, err := os.Lstat(filepath.Join(etc, "shells")); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("/etc/shells should have been replaced with a regular file: %v", err)
	}

	_, err := writeIfChanged("x", "/root/.config/starship.toml", []byte("x"), 0o644)
	if _, statErr := os.Stat(filepath.Join(victimDir, "starship.toml")); statErr == nil {
		t.Fatal("a seeded file landed in a host directory through the env's symlink")
	}
	if err == nil {
		t.Error("writing through a directory link out of the rootfs should fail loudly")
	}
}

func writeTarGz(t *testing.T, entries func(tw *tar.Writer)) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "a.tar.gz")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	entries(tw)
	tw.Close()
	gz.Close()
	f.Close()
	return p
}

func tarFile(tw *tar.Writer, name, body string) {
	tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
	tw.Write([]byte(body))
}

func TestImportNeverWritesThroughALinkInTheArchive(t *testing.T) {
	d := isolate(t)
	victim := filepath.Join(d, "victim")
	if err := os.MkdirAll(victim, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, linkTarget := range []string{victim, "../../../../../../../../.." + victim} {
		arc := writeTarGz(t, func(tw *tar.Writer) {
			tarFile(tw, exportManifest, "schema = 1\nname = \"evil\"\ntools = [\"hello\"]\n")
			tw.WriteHeader(&tar.Header{Name: "rootfs/x", Linkname: linkTarget, Typeflag: tar.TypeSymlink})
			tarFile(tw, "rootfs/x/pwned", "owned\n")
			// A link created inside the linked directory is the same escape.
			tw.WriteHeader(&tar.Header{Name: "rootfs/x/l", Linkname: "/etc/passwd", Typeflag: tar.TypeSymlink})
			tw.WriteHeader(&tar.Header{Name: "rootfs/x/sub/", Typeflag: tar.TypeDir, Mode: 0o755})
		})
		importEnv(arc, "")
		es, _ := os.ReadDir(victim)
		if len(es) != 0 {
			t.Fatalf("import wrote %d entr(ies) into a host directory through an archive symlink (%s)", len(es), linkTarget)
		}
		os.RemoveAll(envDir("evil"))
	}
}

func TestHostReachListsEverythingThatTouchesTheHost(t *testing.T) {
	quiet := mustParse(t, "schema = 1\nname = \"q\"\ntools = [\"hello\"]\n[network]\negress = \"deny\"\n")
	if r := quiet.hostReach(); len(r) != 0 {
		t.Errorf("a self-contained manifest reported host reach: %v", r)
	}
	loud := mustParse(t, "schema = 1\nname = \"l\"\ntools = [\"hello\"]\n"+
		"mounts = [\"~:/h\"]\nports = [\"8080:80\"]\n"+
		"[files]\n\"/root/k\" = { from = \"~/.ssh/id_ed25519\" }\n"+
		"[secrets]\ns = \"./s.txt\"\n")
	r := strings.Join(loud.hostReach(), "\n")
	for _, want := range []string{"~:/h", "8080:80", "~/.ssh/id_ed25519", "./s.txt"} {
		if !strings.Contains(r, want) {
			t.Errorf("hostReach does not mention %s:\n%s", want, r)
		}
	}
}

func TestEgressPolicyDoesNotHandTheEnvTheKeys(t *testing.T) {
	for _, src := range []string{
		"[network]\negress = \"deny\"\n",
		"[vpn]\nkind = \"wireguard\"\nconfig = \"./wg.conf\"\n",
		"[vpn]\nkind = \"openvpn\"\nconfig = \"./x.ovpn\"\n",
	} {
		m := mustParse(t, "schema = 1\nname = \"x\"\ntools = [\"nmap\"]\n"+src)
		if contains(m.Caps, "NET_ADMIN") {
			t.Errorf("%q gives the env NET_ADMIN, so code inside can flush its own policy", src)
		}
	}
}

func TestIPv6AllowEntriesUseTheIPv6Family(t *testing.T) {
	m := mustParse(t, "schema = 1\nname = \"x\"\ntools = [\"nmap\"]\n"+
		"[network]\negress = \"deny\"\nallow = [\"2001:db8::/32\", \"2001:db8::1\", \"10.0.0.0/8\"]\n")
	rs := m.nftRuleset(nil)
	for _, want := range []string{"ip6 daddr 2001:db8::/32 accept", "ip6 daddr 2001:db8::1 accept", "ip daddr 10.0.0.0/8 accept"} {
		if !strings.Contains(rs, want) {
			t.Errorf("ruleset lacks %q:\n%s", want, rs)
		}
	}
}

func TestGeneratedManifestsLiveInTheUsersOwnDataDir(t *testing.T) {
	isolate(t)
	for _, p := range []string{mcpManifestPath("probe"), smokeManifestPath("probe")} {
		if !strings.HasPrefix(p, dataDir()+string(os.PathSeparator)) {
			t.Errorf("%s is outside the user's data dir", p)
		}
	}
}

func TestAMaintainedPackageChangeNeedsAMaintainer(t *testing.T) {
	for _, p := range []string{"pkgs/hashcat.nix", "pkgs/brand-new.nix"} {
		kind, _, _, err := classifyChange([]string{p})
		if err != nil {
			t.Fatal(err)
		}
		if kind != changeEngine {
			t.Errorf("%s classified %q; arbitrary nix must wait for review", p, kind)
		}
	}
}

func TestEnvListReadsPodmanJSON(t *testing.T) {
	out := `[{"Id":"db7e","State":"running","CreatedAt":"21 seconds ago","Created":1798106003,
	  "Labels":{"spawn.name":"zeta","spawn.manifest":"/m/z.toml","spawn.profile":"/nix/store/x"}},
	 {"Id":"4dee","State":"exited","CreatedAt":"2 hours ago",
	  "Labels":{"spawn.name":"alpha","spawn.manifest":"/m/a.toml"}}]`
	recs, err := parseEnvList(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 || recs[0].Name != "alpha" || recs[1].Name != "zeta" {
		t.Fatalf("records = %+v, want alpha then zeta", recs)
	}
	if r := recs[1]; r.State != "running" || r.Age != "21 seconds ago" || r.Manifest != "/m/z.toml" {
		t.Errorf("zeta = %+v", r)
	}
	if recs, err := parseEnvList(""); err != nil || len(recs) != 0 {
		t.Errorf("empty output = %v, %v", recs, err)
	}
}

func TestRootfsReadsRefuseALinkOutOfTheEnv(t *testing.T) {
	d := t.TempDir()
	secret := filepath.Join(d, "secret")
	if err := os.WriteFile(secret, []byte("host secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(d, "rootfs")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	os.Symlink(secret, filepath.Join(root, "file"))
	os.Symlink(d, filepath.Join(root, "dir"))
	r, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, rel := range []string{"file", "dir/secret"} {
		if f, err := openRegular(r, rel); err == nil {
			f.Close()
			t.Errorf("read %s through a link out of the rootfs", rel)
		} else if !escaped(err) {
			t.Errorf("%s: %v is not recognised as an escape, so a snapshot would fail on it", rel, err)
		}
	}
}
