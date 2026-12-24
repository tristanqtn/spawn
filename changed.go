package main

// Classifying a change, so a tool PR does not need a maintainer.
//
// M6's promise is that adding a tool merges without me. That requires a machine
// answer to one question -- "does this change only add tools, or does it touch the
// engine?" -- and the answer has to be the same for CI and for the contributor, or the
// contributor finds out what the rule was from a red build.
//
// So it lives here, in the binary, and both call it: `spawn __changed <paths...>`.
// Hidden, like `__complete`, because it is a CI hook rather than a user command.
//
// The rule is a whitelist, deliberately. Anything the list does not name is engine, so
// a new kind of file added later defaults to needing review rather than to merging
// itself.

import (
	"fmt"
	"path"
	"sort"
	"strings"
)

type changeKind string

const (
	changeToolOnly changeKind = "tool-only"
	changeEngine   changeKind = "engine"
	// changeDocs is still unattended-mergeable; it is separate so the CI log says
	// which it was, and so a docs PR does not claim to have been tool-reviewed.
	changeDocs changeKind = "docs"
)

// classifyChange reports what a set of changed paths amounts to and which shipped
// suites are affected. Paths are repository-relative, as `git diff --name-only` gives
// them.
//
// The suite list is what CI smokes. It is the transitive closure in both directions
// that matters: a changed `recon.toml` affects every suite that includes recon, and a
// changed `pkgs/hashcat.nix` affects every suite that resolves hashcat.
func classifyChange(paths []string) (changeKind, []string, []string, error) {
	kind := changeDocs
	affected := map[string]bool{}
	var engine []string

	for _, p := range paths {
		p = strings.TrimPrefix(path.Clean(strings.ReplaceAll(p, "\\", "/")), "./")
		if p == "" {
			continue
		}
		dir, file := path.Split(p)
		switch {
		case dir == "profiles/" && strings.HasSuffix(file, ".toml"):
			name := strings.TrimSuffix(file, ".toml")
			ss, err := suitesIncluding(name)
			if err != nil {
				return "", nil, nil, err
			}
			for _, s := range ss {
				affected[s] = true
			}
			if kind != changeEngine {
				kind = changeToolOnly
			}
		case dir == "pkgs/" && strings.HasSuffix(file, ".nix"):
			// A maintained package is arbitrary nix, evaluated --impure on every
			// user's machine at `spawn up`, outside any container: it can read host
			// files at eval time and fetch from anywhere, and a smoke check cannot
			// tell a backdoored hashcat from a real one. So it is engine: a human reads
			// it, and like any engine change it smokes every suite.
			ss, err := suitesWithTool(strings.TrimSuffix(file, ".nix"))
			if err != nil {
				return "", nil, nil, err
			}
			for _, s := range ss {
				affected[s] = true
			}
			kind = changeEngine
			engine = append(engine, p)
		case strings.HasSuffix(p, ".md"):
			// Docs alone change nothing that runs.
		default:
			kind = changeEngine
			engine = append(engine, p)
		}
	}

	// An engine change can reach any suite, so it gets the lot. Nothing else would be
	// honest: a one-line edit to smoke.go changes every smoke check there is.
	if kind == changeEngine {
		return kind, profileNames(), engine, nil
	}
	var out []string
	for s := range affected {
		out = append(out, s)
	}
	sort.Strings(out)
	return kind, out, nil, nil
}

// suitesIncluding returns the suite itself plus every suite that reaches it through
// `includes`. A suite that was deleted in the change still answers for itself only --
// no other suite can include it and still evaluate, and the `suites` job says so.
func suitesIncluding(name string) ([]string, error) {
	var out []string
	for _, n := range profileNames() {
		seen := map[string]bool{}
		if _, err := profileToolsSeen(n, seen); err != nil {
			return nil, fmt.Errorf("suite %q does not resolve: %w", n, err)
		}
		if seen[name] {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out, nil
}

// suitesWithTool returns every suite that resolves the given attribute.
func suitesWithTool(attr string) ([]string, error) {
	var out []string
	for _, n := range profileNames() {
		ts, err := profileToolsSeen(n, map[string]bool{})
		if err != nil {
			return nil, fmt.Errorf("suite %q does not resolve: %w", n, err)
		}
		for _, t := range ts {
			if t == attr || t == pyPrefix+attr {
				out = append(out, n)
				break
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

// changedReport writes the classification. stdout is machine-only and in
// GITHUB_OUTPUT's own `key=value` form, so CI appends it with no parsing:
//
//	./spawn __changed $(git diff --name-only base...head) >> "$GITHUB_OUTPUT"
//
// The suite list is JSON because a GitHub matrix is built with fromJSON.
func changedReport(paths []string) (string, string, error) {
	kind, suites, engine, err := classifyChange(paths)
	if err != nil {
		return "", "", err
	}
	quoted := make([]string, len(suites))
	for i, s := range suites {
		quoted[i] = `"` + s + `"`
	}
	out := fmt.Sprintf("kind=%s\nsuites=[%s]\n", kind, strings.Join(quoted, ","))

	var note strings.Builder
	switch kind {
	case changeEngine:
		fmt.Fprintf(&note, "engine change: %s\n", strings.Join(engine, ", "))
		note.WriteString("needs a maintainer, and smokes every suite.\n")
	case changeToolOnly:
		if len(suites) == 0 {
			note.WriteString("tool-only change, but no shipped suite uses it.\n")
		} else {
			fmt.Fprintf(&note, "tool-only change, affecting: %s\n", strings.Join(suites, " "))
			note.WriteString("merges itself once those suites smoke green.\n")
		}
	case changeDocs:
		note.WriteString("documentation only; nothing to build.\n")
	}
	return out, note.String(), nil
}
