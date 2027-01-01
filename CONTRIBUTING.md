# Contributing to spawn

This project exists because of one specific frustration: a tool addition is a two-line
change, and two-line changes sit in review queues for months. So the rule here is

> **a pull request that only adds tools merges itself, and nobody has to be awake.**

That is not a promise about my goodwill. It is a property of the pipeline, and the rest
of this file is how it works and how to stay on the merging side of it.

## Adding a tool

A tool *is* an attribute name in a suite. There is no registration, no manifest of
manifests, no plugin interface.

1. Find the attribute in nixpkgs, **not in a search aggregator**:

   ```sh
   nix eval --raw nixpkgs#<attr>.name
   ```

   This matters more than it looks. The spike resolved 34 tools through a third-party
   aggregator and got 6 wrong *in both directions* — an unfree package and an insecure
   one look exactly like a missing one until you ask nix itself.

2. Add it to the suite that fits, in `profiles/<suite>.toml`, in the `tools` list.
   `spawn profiles` lists the suites and what each is for. Pick the narrowest one: the
   building blocks (`recon`, `creds`, `pivot`, `wifi`, `osint`) are composed by the
   engagement suites, so a tool added to `recon` reaches `active-directory`, `web` and
   `pentest` for free.

3. Check it resolves against the pin, which downloads nothing and takes seconds:

   ```sh
   printf 'schema = 1\nname = "t"\nprofiles = ["recon"]\n' > /tmp/t.toml
   spawn check /tmp/t.toml
   ```

4. Check it **runs**, which is the part that actually matters:

   ```sh
   spawn smoke recon
   ```

That is the whole change. One line in one file.

### When the default smoke check is wrong

Every tool is smoke-checked. By default the check is `command -v <attr>`, which is
right whenever the binary is named after the attribute. When it is not — or when
"installed" and "works" genuinely differ — add an entry to the suite's `[smoke]`
table:

```toml
[smoke]
# The attribute is `thc-hydra`; the binary is `hydra`.
thc-hydra = "hydra -h"
# A python module is not usable just because its scripts are on PATH.
"python3Packages.impacket" = "python3 -c 'import impacket'"
```

Two things the smoke checks have already caught, so they are worth stating:

- A check may only use tools the suite actually installs. `grep`, `sed` and `find` are
  not in a minimal suite — `$SPAWN_PROFILE` and coreutils are all you can count on.
- No pipes. `foo --version | head -1` reports *head's* exit status, and a tool that
  printed "command not found" passed that way for a while.

### When nixpkgs is behind

If nixpkgs has an older version than the job needs, spawn can maintain the package
itself: one file, `pkgs/<attr>.nix`, holding a plain overlay fragment.

```nix
final: prev:
prev.<attr>.overrideAttrs (old: {
  version = "8.0.0";
  src = prev.fetchFromGitHub { /* ... */ };
})
```

It is applied **only** to manifests that actually resolve that attribute, so a broken
fragment cannot break an unrelated environment, and an existing manifest's build is
byte-identical. `pkgs/hashcat.nix` and `pkgs/neo4j.nix` are the two worked examples —
both have a comment saying *why* the override exists, which is the one thing a reviewer
cannot reconstruct later.

An override is debt. `spawn check` names the ones a manifest is using, out loud, on
purpose.

An override is also not on cache.nixos.org, so every machine would compile it. The
weekly `cache.yml` workflow builds every suite from `main` and pushes what it had to
build to the project's Cachix cache (`cacheURL` and `cacheKey` in `cache.go`); `spawn up`
offers that cache to nix, and `spawn doctor` says what to add to `nix.conf` if the
daemon does not trust it yet.

**An override waits for a maintainer**, unlike a suite edit. A fragment is arbitrary
nix, evaluated `--impure` on every user's machine at `spawn up`, outside any container:
it can read host files at evaluation time and fetch from anywhere, and no smoke check
can tell a backdoored `src` from a real one. So it is classified `engine`.

## What merges itself, and what does not

The pipeline classifies every pull request. You can run the same classification
locally, and it is the same code CI runs:

```sh
spawn __changed $(git diff --name-only main...HEAD)
```

| It touches | Classified | What happens |
|---|---|---|
| `profiles/*.toml` | `tool-only` | auto-merge on green |
| `*.md` | `docs` | auto-merge on green |
| anything else | `engine` | waits for a maintainer |

"Anything else" is deliberate, and it is a whitelist rather than a blacklist: a kind of
file nobody has thought about yet defaults to needing review, never to merging itself.
That includes `pkgs/*.nix` (see above). A renamed file counts under both its old and
new names, and if the pipeline cannot list every file in the pull request it treats the
change as `engine` rather than guess.

**The merge SLA.** A `tool-only` pull request merges as soon as the required checks are
green — typically under 30 minutes, with no human in the loop at any point. If it is
still open after that, the pipeline is broken and that is a bug worth reporting.

An `engine` pull request gets a human. I am one person and I make no promise about how
fast. If your change is a tool addition *plus* an engine change, split it: the tools
half merges today.

**What the pipeline needs from the repository.** Three settings, none of which live in
a file, so a fork has to set them again:

- `main` protected with every `ci` job as a required check (`build`, `classify`,
  `suites`, `engagement`, `services` and each `smoke (<suite>)`). Without it,
  `gh pr merge --auto` has nothing to wait for and merges at once.
- *Allow auto-merge* on, under Settings → General.
- `pull_request_target` allowed for `.github/workflows/auto-merge.yml` by an Actions
  policy (Settings → Actions → Policies). GitHub blocks that event on public
  repositories by default, and the workflow then ends in `startup_failure` without a
  single job running.

## The monthly nixpkgs bump

`.github/workflows/nixpkgs-bump.yml` runs on the 1st of each month (and on demand). It
moves the default pin in `main.go` to the head of `nixos-unstable`, runs `spawn check`
on every suite, drops each attribute that no longer evaluates (with its `[smoke]`
entry), and opens a pull request listing what it dropped and why, plus any suite still
failing for a reason it could not fix. The script is `.github/nixpkgs-bump.sh`, runnable
by hand from the repository root.

It is an `engine` change, so a maintainer merges it after every suite is smoked. A
pull request opened with the default `GITHUB_TOKEN` does not start CI: set a
`BUMP_TOKEN` secret (fine-grained, contents and pull-requests write) or close and
reopen the pull request.

## What CI does to your pull request

CI runs when a pull request is opened or updated, not again when it merges: every job
below is a required check, so a red one already blocks the merge. A maintainer can run
the whole thing, every suite smoked, on any branch with *Run workflow* (`workflow_dispatch`).

- **`build`** — `gofmt`, `go vet`, `go mod tidy -diff`, `go test -race -short`,
  `staticcheck`, `govulncheck` (a known vulnerability reachable from spawn's code fails
  the build), then the release itself in snapshot mode: both architectures, the archives and the `.deb`/`.rpm`, and the `.deb`
  installed and run. A packaging mistake fails on the pull request that made it.
- **`suites`** — the flake builds (unit tests in the nix sandbox), every suite is
  evaluated against the pinned nixpkgs with no licence opt-in, plus the integration
  tests against a real podman and a real store. A change to `go.mod` or `go.sum`
  changes the flake's `vendorHash`: the failing build prints the new one to paste into
  `flake.nix`.
- **`smoke`** — one job per affected suite, building the closure and running every tool
  in it. Only the suites your change can reach are built; the rest report as skipped.
  This is the "builds only the changed derivation" part, and it is why a tool PR
  finishes in minutes instead of rebuilding eleven suites.
- **`engagement`** and **`services`** — the two scripted end-to-end suites, run when the
  change can reach the `pentest` profile.

A broken tool fails its own suite's smoke job and nothing else. `fail-fast` is off for
exactly that reason: one bad package must not hide the state of the others.

## The things I will push back on

Not to be difficult — these are the properties the project is for, and each cost real
debugging to establish.

- **A tool that is not smoke-checked.** "It resolves" is not evidence. `hashcat` needed
  `pocl` and an `OCL_ICD_VENDORS` before it could crack anything, and `fping` died with
  `icmp: unknown protocol` because an environment had no `/etc/protocols`. Both resolve
  perfectly.
- **A suite that grants itself privileges.** `caps`, `devices` and `egress` live in the
  manifest, where the person running it can see them. A suite's `note` field says what
  the tool needs from the host; it never grants it.
- **A second source of truth.** There is no state file — podman labels and `podman ps`
  are it.
- **A new dependency.** The binary has one (`BurntSushi/toml`) and that is the budget.

## Reporting a tool that is packaged but does not work

This is the most useful bug report the project can get, and it has its own shape:
`spawn smoke <suite>` output, plus what the tool does when you run it by hand. The
distinction between *packaged* and *working in a container* is the whole reason the
smoke checks exist. The *Add a tool* and *Bug* issue forms ask for exactly what is
needed.

A sandbox escape, a secret leak or a way past the egress policy is not a bug report:
report it privately, as [SECURITY.md](SECURITY.md) describes.

## Releasing

A release is a signed tag on a commit that is already on `main`:

```sh
git switch main && git pull
git tag -s v0.1.0 -m "spawn 0.1.0"
git push origin v0.1.0
```

`release.yml` refuses a tag whose commit is not on `main`, runs the unit tests, and
hands over to GoReleaser. What ships is defined in `.goreleaser.yaml` alone: linux
amd64/arm64 archives (binary, completions, examples, docs), `.deb` and `.rpm` packages
that install the completions system-wide, `SHA256SUMS`, and a build provenance
attestation for each asset. A tag with a suffix, such as `v0.2.0-rc.1`, becomes a
pre-release. The release notes are GitHub's own, one line per pull request merged since
the previous tag, which is one more reason to keep pull request titles readable.

The `.deb` and `.rpm` are signed with a dedicated release key, kept as two repository
secrets: `RELEASE_GPG_KEY` (the armored private key) and `RELEASE_GPG_PASSPHRASE`.
`release.yml` refuses to run without them, and ships the public half as
`spawn-release-key.asc` with every release. To create the key, once:

```sh
gpg --quick-gen-key "spawn release <you@example.org>" rsa4096 sign 2y
gpg --armor --export-secret-keys <fingerprint>   # paste into RELEASE_GPG_KEY
```

To rotate it, generate a new key, replace both secrets, and say so in the next
release's notes: users import the new `spawn-release-key.asc` before `rpm -i`. Keep the
old public key in the notes until the releases it signed are no longer supported.

To see exactly what a release would contain without publishing anything:

```sh
goreleaser release --snapshot --clean   # everything lands in dist/
```
