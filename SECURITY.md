# Security policy

spawn runs untrusted tools in rootless containers, holds encrypted secrets, and enforces
an egress policy and a VPN kill switch. A flaw in any of that should not be disclosed in
a public issue.

## Supported versions

The latest release. Fixes are not backported.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: the **Report a vulnerability** button on
the repository's [Security tab](https://github.com/tristanqtn/spawn/security), or
[this link](https://github.com/tristanqtn/spawn/security/advisories/new). Please include:

- `spawn version` and `spawn doctor` output
- the manifest, or the smallest one that reproduces it, with secrets removed
- what an env (or an archive, or a manifest) can do that it should not, and the steps

In scope, for example: escaping an env to the host, reading another env's or the host's
files, a secret reaching the nix store, disk or another env, traffic leaving an env past
its egress policy or kill switch, `spawn import` writing outside its target, and a
maintained package (`pkgs/`) or suite pulling in something it should not.

You will get an acknowledgement within a week. Once a fix is released the advisory is
published, with credit if you want it.
