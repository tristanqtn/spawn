# spawn

Declarative, disposable environments. One file describes a box; spawn builds it
reproducibly with nix and runs it in rootless podman — for you or for your agent.

```toml
# spawn.toml
schema = 1
name = "lab"
profiles = ["general", "active-directory"]
tools = ["masscan"]

env     = { LAB = "htb" }
mounts  = ["./loot:/loot", "~/.ssh:/root/.ssh:ro"]   # relative to THIS file
ports   = ["127.0.0.1:18080:8080"]
persist = ["/loot", "/root/.msf4"]                   # outlives `spawn rm`
caps    = ["NET_RAW"]

[limits]
cpus = "2"
memory = "4g"
pids = 512

[hooks]
post_start = ["echo ready > /root/.ready"]

[vpn]
kind   = "openvpn"
config = "secret:vpn"                                # kill switch on by default

[secrets]
vpn   = "age:~/secrets/htb.ovpn.age"
token = "sops:./secrets.yaml"
```

Change any of it and the next `spawn up` recreates the container to match, keeping
what the env wrote. Privileges (`caps`, `devices`) are only ever what the file says, so
you can read them off it.

## Install

You need **rootless podman** and a **multi-user nix** install on Linux or WSL2. spawn
is a single static binary with its suites built in. Take it from the
[latest release](https://github.com/tristanqtn/spawn/releases/latest) — an archive, a
`.deb` or an `.rpm`, for amd64 and arm64:

```sh
v=0.1.0 arch=amd64   # or arm64
base=https://github.com/tristanqtn/spawn/releases/download/v$v
curl -fsSLO "$base/spawn_${v}_linux_${arch}.tar.gz" -O "$base/SHA256SUMS"
sha256sum -c --ignore-missing SHA256SUMS
tar xzf "spawn_${v}_linux_${arch}.tar.gz"
install -m 0755 "spawn_${v}_linux_${arch}/spawn" ~/.local/bin/spawn
spawn doctor        # checks this host and says how to fix what is missing
```

With nix flakes, from `main` or from a release tag:

```sh
nix run github:tristanqtn/spawn -- doctor
nix profile install github:tristanqtn/spawn   # or github:tristanqtn/spawn/v<version>
```

The `.deb` and `.rpm` are signed; for the `.rpm`, import the key first:
`rpm --import https://github.com/tristanqtn/spawn/releases/latest/download/spawn-release-key.asc`.

The packages and the flake also install shell completion. Every asset has a build provenance
attestation: `gh attestation verify <file> --repo tristanqtn/spawn`. From source:
`go install github.com/tristanqtn/spawn@latest`.

On Windows, run it inside WSL2, with env directories on the Linux filesystem rather
than `/mnt/c`. macOS is unvalidated. Details: [Internals](https://github.com/tristanqtn/spawn/wiki/Internals#windows-and-wsl2).

## Use

```
spawn init                    # write a configured manifest + editable dotfiles here
spawn up [manifest|env]       # build and enter (./spawn.toml by default)
spawn exec [--timeout 5m] <env> -- <cmd>   # run one command: streamed, exits with its status
spawn ip <env>                # the env's VPN address (also $SPAWN_VPN_IP inside)
spawn check [manifest]        # evaluate it and show the effective privileges; downloads nothing
spawn ls | stop | rm [--purge]
spawn cp <file> <env>:/path    # stage a file in a running env, or pull one out (env:/path <file>)
spawn profiles                # the built-in suites
spawn smoke <suite>           # prove every tool in a suite runs
spawn diff | snapshot | snapshots | restore | fork
spawn export | import         # move an env to another host, as kilobytes
spawn audit <env>             # what the egress policy refused
spawn mcp                     # MCP server over stdio, for agents
spawn completion bash|zsh|fish
```

Run `spawn` with no arguments for the full help.

## Built-in suites

| Suite | For |
|---|---|
| `pentest` | **the daily driver** — general + recon + creds + pivot + AD + web, plus rlwrap, penelope, pwsh; 219 packages |
| `general` | the shell you actually want — git, ripgrep, jq, python3, tar/xz/zip, ps/lsof/netstat, net tools |
| `recon` | nmap, masscan, rustscan, naabu, tcpdump, tshark, snmpwalk, ldapsearch, testssl, ssh-audit, smbmap |
| `creds` | hashcat 8, john, hydra, medusa, ncrack, seclists, haiti, name-that-hash |
| `pivot` | chisel, ligolo-ng, socat, proxychains, sshuttle, gost, frp, autossh, tun2socks |
| `active-directory` | netexec, impacket, BloodHound CE + RustHound-CE, bloodyAD, certipy, lsassy, pypykatz, dploot |
| `web` | ffuf, sqlmap, nuclei, mitmproxy, commix, ghauri, dalfox, interactsh, jwt-cli, zap |
| `wifi` | aircrack-ng, hcxtools, kismet, bettercap, reaver, hashcat — needs real hardware |
| `osint` | theharvester, amass, subfinder, maigret, shodan, censys, dnstwist, ghunt — needs egress |
| `ctf` | pwntools, gdb + gef, ROPgadget, radare2, ghidra, z3, apktool/jadx, stego and crypto helpers |
| `forensics` | sleuthkit, autopsy, chainsaw, hayabusa, oletools, capa, yara, unblob |

Suites compose and deduplicate, and `tools` adds anything else from nixpkgs. Every tool
in every suite has a smoke check that CI runs inside a real env. Unfree tools (Burp
Suite, wpscan, volatility3) are left out on purpose; opt in per manifest with
`allow_unfree = true`. More: [Suites and smoke tests](https://github.com/tristanqtn/spawn/wiki/Suites-and-smoke-tests).

## What it does

- **A shell you'd choose to live in.** `spawn init` writes real dotfiles next to the
  manifest; `[shell]` wires up starship, fzf, zoxide and direnv for whatever is
  installed; `[files]` copies your own configs in, and edits land in a running env on
  the next `spawn up`. → [Shell and dotfiles](https://github.com/tristanqtn/spawn/wiki/Shell-and-dotfiles)
- **VPN with a kill switch, and egress you can audit.** The default-drop ruleset goes in
  before the tunnel starts, the env itself never holds `NET_ADMIN`, and every refused
  destination is recorded for `spawn audit`. A leak test proves the policy, not just the
  outcome. → [VPN and egress](https://github.com/tristanqtn/spawn/wiki/Networking)
- **Secrets that never touch the nix store.** `age:` and `sops:` handles are decrypted
  into tmpfs and mounted read-only at `/run/secrets/<name>`. → [Secrets](https://github.com/tristanqtn/spawn/wiki/Secrets)
- **Snapshots, forks and diffs for free.** `/nix` is mounted, not copied, so an env's own
  files are a few kilobytes: a snapshot or fork is a directory copy, and `spawn export`
  produces an archive the far side rebuilds from the pinned nixpkgs.
  → [Snapshots and export](https://github.com/tristanqtn/spawn/wiki/Snapshots-and-export)
- **A sandbox for agents.** `spawn mcp` exposes create, exec, diff, audit, snapshot,
  restore, list and destroy; agent envs are deny-by-default on egress.
  → [Agents and MCP](https://github.com/tristanqtn/spawn/wiki/Agents-and-MCP)

## How it works

No base image, no Containerfile, no registry. A nix closure brings its own glibc, so
spawn mounts the host `/nix` **read-only** over an empty rootfs and puts the built
profile on `PATH`. Every env shares one store, so the Nth env from the same manifest
costs almost no disk, and one env cannot corrupt another. nixpkgs is pinned to a
revision baked into the binary, so a manifest rebuilds identically months later.
spawn keeps no state file: an env's name, profile and manifest path are podman labels.
→ [Internals](https://github.com/tristanqtn/spawn/wiki/Internals)

## Contributing and tests

See [CONTRIBUTING.md](CONTRIBUTING.md). `go test -short ./...` runs the unit tests in
seconds; `go test ./...` adds the integration tests when podman and nix are present.
[`test/VALIDATION.md`](test/VALIDATION.md) maps every test to the feature it covers, and
a test fails if it falls behind. → [Testing](https://github.com/tristanqtn/spawn/wiki/Testing)

Found a way out of an env, past its egress policy, or to a secret? Report it privately:
[SECURITY.md](SECURITY.md).
