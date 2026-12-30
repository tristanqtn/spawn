#!/usr/bin/env bash
# Move the default nixpkgs pin to the head of nixos-unstable, and drop whatever no
# longer evaluates there. Run by .github/workflows/nixpkgs-bump.yml; runnable by hand
# from the repository root (needs go and nix).
#
# Writes the pull request body to $BODY (default: bump-body.md) and prints
# `rev=<new rev>` and `changed=true|false` for the workflow.
set -euo pipefail
BODY=${BODY:-bump-body.md}
export NIX_CONFIG="experimental-features = nix-command flakes"

new=$(git ls-remote https://github.com/NixOS/nixpkgs refs/heads/nixos-unstable | cut -f1)
cur=$(grep -o 'github:NixOS/nixpkgs/[0-9a-f]\{40\}' main.go | head -1 | cut -d/ -f3)
echo "rev=$new"
if [ "$new" = "$cur" ]; then
	echo "changed=false"
	exit 0
fi

# The pin, the date beside it, and the test fixture that spells it out.
sed -i "s/$cur/$new/; s|^// nixos-unstable as of .*|// nixos-unstable as of $(date -u +%F).|" main.go
sed -i "s/$cur/$new/; s/\"${cur:0:7}\"/\"${new:0:7}\"/" doctor_test.go

go build -o spawn .
tmp=$(mktemp -d)
check() { # name, then the manifest body after the header
	printf 'schema = 1\nname = "%s"\n%s\n' "$1" "$2" > "$tmp/$1.toml"
	./spawn check "$tmp/$1.toml" > "$tmp/$1.log" 2>&1
}

dropped=() broken=()
for suite in $(./spawn profiles --names); do
	check "$suite" "profiles = [\"$suite\"]" && continue
	# Find the suite's own attrs that fail alone. Included suites are checked as
	# themselves, so their attrs are not tried twice here.
	before=${#dropped[@]}
	cp "profiles/$suite.toml" "$tmp/$suite.orig"
	for attr in $(python3 -c 'import sys,tomllib; print(*tomllib.load(open(sys.argv[1],"rb")).get("tools",[]))' "profiles/$suite.toml"); do
		check "attr" "tools = [\"$attr\"]" && continue
		reason=$(grep -m1 -oE "error: .*" "$tmp/attr.log" | cut -c1-160 || true)
		python3 - "profiles/$suite.toml" "$attr" <<'EOF'
import re, sys
path, attr = sys.argv[1], sys.argv[2]
q = re.escape('"' + attr + '"')
src = open(path).read()
# The attr in the tools list, with its comma.
src = re.sub(q + r",[ \t]*", "", src, count=1) if re.search(q + ",", src) else re.sub(r",?[ \t]*" + q, "", src, count=1)
# Its [smoke] entry, single-line or a multi-line string.
out, skip = [], None
for line in src.splitlines(keepends=True):
    if skip:
        if skip in line:
            skip = None
        continue
    m = re.match(r'\s*(?:"%s"|%s)\s*=\s*(.*)' % (re.escape(attr), re.escape(attr)), line)
    if m:
        v = m.group(1)
        for d in ('"""', "'''"):
            if v.startswith(d) and v.count(d) == 1:
                skip = d
        continue
    out.append(line)
open(path, "w").write("".join(out))
EOF
		dropped+=("| \`$suite\` | \`$attr\` | ${reason:-does not evaluate} |")
	done
	# Nothing to drop, or still broken after dropping: a human has to look, and the
	# drops did not help, so put the suite back as it was and say which attrs failed.
	if [ ${#dropped[@]} -eq "$before" ] || ! check "$suite" "profiles = [\"$suite\"]"; then
		cp "$tmp/$suite.orig" "profiles/$suite.toml"
		failing=()
		for d in "${dropped[@]:$before}"; do failing+=("$(cut -d'`' -f4 <<<"$d")"); done
		dropped=("${dropped[@]:0:$before}")
		broken+=("$suite${failing:+ (fail alone: ${failing[*]})}")
	fi
done

{
	echo "Moves the default nixpkgs pin from \`${cur:0:7}\` to \`${new:0:7}\` (head of \`nixos-unstable\`, $(date -u +%F))."
	echo
	echo "[Changes upstream](https://github.com/NixOS/nixpkgs/compare/$cur...$new)."
	echo
	if [ ${#dropped[@]} -gt 0 ]; then
		echo "## Dropped: no longer evaluate at the new pin"
		echo
		echo "| Suite | Attribute | Error |"
		echo "|---|---|---|"
		printf '%s\n' "${dropped[@]}"
		echo
		echo "Renamed attributes come back under their new name in a follow-up; removed, broken or insecure ones stay out until fixed upstream."
		echo
	fi
	if [ ${#broken[@]} -gt 0 ]; then
		echo "## Still failing, needs a human"
		echo
		for b in "${broken[@]}"; do
			s=${b%% *}
			echo "- \`$s\`${b#"$s"}:"
			echo '  ```'
			grep -m5 -E "error" "$tmp/$s.log" | sed 's/^/  /' || true
			echo '  ```'
		done
		echo
	fi
	echo "This changes \`main.go\`, so it is an engine change: every suite is smoked, and it waits for a maintainer."
} > "$BODY"
rm -rf "$tmp" spawn
echo "changed=true"
