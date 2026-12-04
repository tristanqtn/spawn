package main

import (
	"os"
	"strings"
	"testing"
)

// The whole of M6 rests on this classification: get it wrong in the permissive
// direction and an engine change merges itself.
func TestClassifyChange(t *testing.T) {
	cases := []struct {
		name   string
		paths  []string
		kind   changeKind
		suites []string
	}{
		// osint is a leaf: pentest deliberately leaves it out, because it needs
		// egress. So a change to it smokes exactly one suite.
		{"a tool added to one leaf suite", []string{"profiles/osint.toml"},
			changeToolOnly, []string{"osint"}},
		{"docs alone", []string{"README.md", "test/VALIDATION.md"},
			changeDocs, nil},
		{"any go file is the engine", []string{"profiles/osint.toml", "smoke.go"},
			changeEngine, profileNames()},
		{"so is the workflow itself", []string{".github/workflows/ci.yml"},
			changeEngine, profileNames()},
		{"so is a test script", []string{"test/engagement.sh"},
			changeEngine, profileNames()},
		{"nothing changed", nil, changeDocs, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			kind, suites, _, err := classifyChange(c.paths)
			if err != nil {
				t.Fatal(err)
			}
			if kind != c.kind {
				t.Errorf("kind = %q, want %q", kind, c.kind)
			}
			if strings.Join(suites, " ") != strings.Join(c.suites, " ") {
				t.Errorf("suites = %v, want %v", suites, c.suites)
			}
		})
	}
}

// A changed base suite has to reach everything built on it, or a diamond's far side
// ships unsmoked. recon is included by active-directory and web, and pentest composes
// those -- so editing recon must name all four and ctf must stay out of it.
func TestAChangedBaseSuiteReachesEverySuiteBuiltOnIt(t *testing.T) {
	_, suites, _, err := classifyChange([]string{"profiles/recon.toml"})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, s := range suites {
		got[s] = true
	}
	for _, want := range []string{"recon", "active-directory", "web", "pentest"} {
		if !got[want] {
			t.Errorf("a change to recon does not reach %q: %v", want, suites)
		}
	}
	if got["forensics"] {
		t.Errorf("a change to recon should not reach forensics: %v", suites)
	}
}

// A spawn-maintained package is a tool change too, and it has to find the suites that
// resolve the attribute -- including through python3.withPackages.
func TestAMaintainedPackageReachesTheSuitesUsingIt(t *testing.T) {
	kind, suites, _, err := classifyChange([]string{"pkgs/hashcat.nix"})
	if err != nil {
		t.Fatal(err)
	}
	if kind != changeToolOnly {
		t.Fatalf("kind = %q, want tool-only", kind)
	}
	if len(suites) == 0 {
		t.Fatal("pkgs/hashcat.nix affects no suite; hashcat is in creds")
	}
	for _, s := range suites {
		ts, err := profileTools(s)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, tool := range ts {
			if tool == "hashcat" {
				found = true
			}
		}
		if !found {
			t.Errorf("suite %q named but does not resolve hashcat", s)
		}
	}
}

// Every shipped package under pkgs/ should be reachable from some suite, or the
// override is dead weight nothing smokes.
func TestEveryMaintainedPackageIsInASuite(t *testing.T) {
	for _, name := range overrideNames() {
		ss, err := suitesWithTool(name)
		if err != nil {
			t.Fatal(err)
		}
		if len(ss) == 0 {
			t.Errorf("pkgs/%s.nix is in no suite, so no smoke check covers it", name)
		}
	}
}

// stdout is appended straight to GITHUB_OUTPUT, so its shape is contractual.
func TestChangedReportIsGithubOutput(t *testing.T) {
	out, note, err := changedReport([]string{"profiles/osint.toml"})
	if err != nil {
		t.Fatal(err)
	}
	if out != "kind=tool-only\nsuites=[\"osint\"]\n" {
		t.Errorf("stdout = %q", out)
	}
	if note == "" {
		t.Error("nothing on stderr; the human reading the log learns nothing")
	}
	// The suites list is consumed by fromJSON. An empty one must still parse, and the
	// workflow skips on it rather than feeding GitHub an empty matrix.
	out, _, err = changedReport([]string{"README.md"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "suites=[]") {
		t.Errorf("docs-only stdout = %q, want an empty suite list", out)
	}
}

// An unknown path is the engine. This is the direction that must not drift: a file type
// nobody thought about defaults to needing review, not to merging itself.
func TestAnUnrecognisedPathNeedsAMaintainer(t *testing.T) {
	for _, p := range []string{
		"go.mod", "flake.nix", "Makefile", "profiles/notes.txt",
		"pkgs/README.txt", "templates/engagement.toml", ".github/dependabot.yml",
		"profiles/sub/dir.toml", "../outside.toml",
	} {
		kind, _, engine, err := classifyChange([]string{p})
		if err != nil {
			t.Fatal(err)
		}
		if kind != changeEngine {
			t.Errorf("%q classified %q, want engine", p, kind)
		}
		if len(engine) == 0 {
			t.Errorf("%q is an engine change but the report names no file", p)
		}
	}
}

// The classification is a string crossing into yaml, where a rename fails silently:
// a condition that matches nothing just never fires, and a tool PR would sit there
// waiting for a human forever -- the exact failure this project exists to fix.
func TestTheWorkflowsMatchTheClassification(t *testing.T) {
	am := readFile(t, ".github/workflows/auto-merge.yml")
	for _, k := range []changeKind{changeToolOnly, changeEngine, changeDocs} {
		if !strings.Contains(am, "'"+string(k)+"'") {
			t.Errorf("auto-merge.yml tests no condition for kind %q", k)
		}
	}
	if !strings.Contains(am, "__changed") {
		t.Error("auto-merge.yml does not call __changed, so it has its own rule")
	}
	if !strings.Contains(am, "pull_request_target") || strings.Contains(am, "github.head_ref") {
		t.Error("auto-merge.yml must classify from the base checkout, never the PR's code")
	}
	ci := readFile(t, ".github/workflows/ci.yml")
	for _, want := range []string{"needs.classify.outputs.kind", "needs.classify.outputs.suites"} {
		if !strings.Contains(ci, want) {
			t.Errorf("ci.yml does not consume %s, so nothing narrows", want)
		}
	}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
