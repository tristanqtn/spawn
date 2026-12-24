package main

// spawn export / spawn import.
//
// An env is a manifest plus whatever the env wrote, and both are small, so an export
// is a gzipped tar of exactly those two things. What it deliberately does NOT contain
// is the nix closure: that is gigabytes, and the manifest already names the exact
// revision to rebuild it from, which is the whole point of pinning. So an export is
// portable to any host with nix, and tiny.
//
// Shipping the closure as well -- for a host with no nix at all -- is a different
// feature with a different mechanism (dockerTools.streamLayeredImage, measured in W1),
// and it belongs with the self-contained images in M7 rather than here.

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const exportManifest = "manifest.toml"
const exportMeta = "spawn-export.toml"

// exportEnv writes the env to a .tar.gz.
func exportEnv(env, dst string) (int64, error) {
	if err := validEnvName(env); err != nil {
		return 0, err
	}
	if !dirExists(rootfsDir(env)) {
		return 0, fmt.Errorf("no env named %q", env)
	}
	mpath := inspect(env, `{{index .Config.Labels "spawn.manifest"}}`)
	manifest, err := os.ReadFile(mpath)
	if err != nil {
		return 0, fmt.Errorf("cannot read the env's manifest at %s: %w; "+
			"an export without one could not be rebuilt", mpath, err)
	}

	f, err := os.Create(dst)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)

	add := func(name string, mode int64, body []byte) error {
		if err := tw.WriteHeader(&tar.Header{
			Name: name, Mode: mode, Size: int64(len(body)), Typeflag: tar.TypeReg,
		}); err != nil {
			return err
		}
		_, err := tw.Write(body)
		return err
	}
	if err := add(exportManifest, 0o644, manifest); err != nil {
		return 0, err
	}
	meta := fmt.Sprintf("env = %q\nprofile = %q\nspawn = %q\n",
		env, inspect(env, `{{index .Config.Labels "spawn.profile"}}`), version)
	if err := add(exportMeta, 0o644, []byte(meta)); err != nil {
		return 0, err
	}

	// The rootfs, which is only what the env itself wrote. Read through a Root, for the
	// reason hashTree gives: a running env can swap a file for a link mid-walk.
	root := rootfsDir(env)
	rr, err := os.OpenRoot(root)
	if err != nil {
		return 0, err
	}
	defer rr.Close()
	err = filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			if os.IsNotExist(err) || os.IsPermission(err) {
				return nil
			}
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil || rel == "." {
			return err
		}
		name := "rootfs/" + filepath.ToSlash(rel)
		switch {
		case fi.IsDir():
			return tw.WriteHeader(&tar.Header{Name: name + "/", Mode: int64(fi.Mode().Perm()), Typeflag: tar.TypeDir})
		case fi.Mode()&os.ModeSymlink != 0:
			link, err := os.Readlink(p)
			if err != nil {
				return err
			}
			return tw.WriteHeader(&tar.Header{Name: name, Linkname: link, Typeflag: tar.TypeSymlink, Mode: 0o777})
		case !fi.Mode().IsRegular():
			// Sockets and devices cannot travel and are not state worth keeping.
			return nil
		}
		in, err := openRegular(rr, rel)
		if err != nil {
			if os.IsNotExist(err) || os.IsPermission(err) || escaped(err) {
				return nil
			}
			return err
		}
		b, err := io.ReadAll(in)
		in.Close()
		if err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{
			Name: name, Mode: int64(fi.Mode().Perm()), Size: int64(len(b)), Typeflag: tar.TypeReg,
		}); err != nil {
			return err
		}
		_, err = tw.Write(b)
		return err
	})
	if err != nil {
		return 0, err
	}
	if err := tw.Close(); err != nil {
		return 0, err
	}
	if err := gz.Close(); err != nil {
		return 0, err
	}
	fi, err := f.Stat()
	if err != nil {
		return 0, err
	}
	return fi.Size(), nil
}

// safeJoin resolves an archive member against a directory, refusing anything that
// would escape it. A tar can name "../../.ssh/authorized_keys", and an importer that
// honours it hands the archive's author the host.
func safeJoin(dir, name string) (string, error) {
	clean := filepath.ToSlash(filepath.Clean("/" + name))
	target := filepath.Join(dir, filepath.FromSlash(strings.TrimPrefix(clean, "/")))
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return "", err
	}
	if absTarget != absDir && !strings.HasPrefix(absTarget, absDir+string(os.PathSeparator)) {
		return "", fmt.Errorf("archive member %q escapes the destination", name)
	}
	return target, nil
}

// insideDir reports an error unless dir, with every symlink resolved, is dir itself
// or below base.
func insideDir(base, dir string) error {
	realBase, err := filepath.EvalSymlinks(base)
	if err != nil {
		return err
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return err
	}
	if real != realBase && !strings.HasPrefix(real, realBase+string(os.PathSeparator)) {
		return fmt.Errorf("%s resolves outside the archive, to %s", dir, real)
	}
	return nil
}

// hostReach lists everything in a manifest that reaches outside its env: host paths
// it mounts, copies or decrypts, and ports it publishes. An export is something people
// pass around, so `spawn import` stops for a human before building one with any of
// these -- a manifest that mounts ~ or copies ~/.ssh in owns whoever imports it.
func (m *Manifest) hostReach() []string {
	var out []string
	for _, mt := range m.Mounts {
		out = append(out, "mounts "+mt)
	}
	for _, p := range sortedFileKeys(m.Files) {
		if f := m.Files[p].From; f != "" {
			out = append(out, "files "+p+" copies "+f)
		}
	}
	for _, n := range sortedKeys(m.Secrets) {
		out = append(out, "secrets "+n+" reads "+m.Secrets[n])
	}
	if c := m.VPN.Conf; c != "" && !strings.HasPrefix(c, "secret:") {
		out = append(out, "vpn.config reads "+c)
	}
	for _, p := range m.Ports {
		out = append(out, "ports publishes "+p)
	}
	return out
}

// importEnv unpacks an export and returns the manifest path to build from.
func importEnv(src, name string) (string, string, error) {
	f, err := os.Open(src)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return "", "", fmt.Errorf("%s is not a spawn export: %w", src, err)
	}
	defer gz.Close()

	// Unpack to a staging directory first, so a bad archive cannot half-overwrite an
	// existing env.
	stage, err := os.MkdirTemp(filepath.Dir(dataDir()), "spawn-import-")
	if err != nil {
		return "", "", err
	}
	defer os.RemoveAll(stage)
	// Every member is written through a Root on the stage. Checking member NAMES is
	// not enough: an archive held the link rootfs/x -> <host dir> and then the file
	// rootfs/x/pwned, both names passed, and OpenFile followed the link and wrote the
	// file on the host.
	root, err := os.OpenRoot(stage)
	if err != nil {
		return "", "", err
	}
	defer root.Close()

	var manifestBody, metaBody []byte
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", "", err
		}
		switch h.Name {
		case exportManifest:
			if manifestBody, err = io.ReadAll(tr); err != nil {
				return "", "", err
			}
			continue
		case exportMeta:
			if metaBody, err = io.ReadAll(tr); err != nil {
				return "", "", err
			}
			continue
		}
		target, err := safeJoin(stage, h.Name)
		if err != nil {
			return "", "", err
		}
		rel, err := filepath.Rel(stage, target)
		if err != nil {
			return "", "", err
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := rootMkdirAll(root, rel); err != nil {
				return "", "", fmt.Errorf("archive member %q: %w", h.Name, err)
			}
		case tar.TypeSymlink:
			if err := rootMkdirAll(root, filepath.Dir(rel)); err != nil {
				return "", "", fmt.Errorf("archive member %q: %w", h.Name, err)
			}
			// The link itself is recreated as-is and not resolved: inside the env the
			// rootfs IS /, so where it points only matters there. Where it is CREATED
			// matters here, and os.Root cannot make links before Go 1.25 -- so check
			// that its directory, resolved, is still inside the stage. Nothing else
			// writes to the stage, so the answer cannot change before the Symlink.
			if err := insideDir(stage, filepath.Dir(target)); err != nil {
				return "", "", fmt.Errorf("archive member %q: %w", h.Name, err)
			}
			root.Remove(rel)
			if err := os.Symlink(h.Linkname, target); err != nil {
				return "", "", err
			}
		case tar.TypeReg:
			out, err := rootCreate(root, rel, os.FileMode(h.Mode).Perm())
			if err != nil {
				return "", "", fmt.Errorf("archive member %q: %w", h.Name, err)
			}
			if _, err := io.Copy(out, tr); err != nil {
				out.Close()
				return "", "", err
			}
			out.Close()
		}
	}
	if manifestBody == nil {
		return "", "", fmt.Errorf("%s contains no %s, so there is nothing to rebuild from", src, exportManifest)
	}

	m, err := Parse(manifestBody)
	if err != nil {
		return "", "", fmt.Errorf("the exported manifest does not parse: %w", err)
	}
	if name == "" {
		name = m.Name
	}
	if !attrRe.MatchString(name) {
		return "", "", fmt.Errorf("env name %q is not [A-Za-z0-9_.+-]", name)
	}
	if dirExists(envDir(name)) || inspect(name, "{{.Id}}") != "" {
		return "", "", fmt.Errorf("env %q already exists; pass a different name", name)
	}
	// The name in the manifest has to match the env it will be created as, or the
	// container and its manifest would disagree.
	if name != m.Name {
		manifestBody = []byte(strings.Replace(string(manifestBody),
			fmt.Sprintf("name = %q", m.Name), fmt.Sprintf("name = %q", name), 1))
		if m2, err := Parse(manifestBody); err != nil || m2.Name != name {
			return "", "", fmt.Errorf("could not rename the imported env to %q", name)
		}
	}

	if err := os.MkdirAll(envDir(name), 0o755); err != nil {
		return "", "", err
	}
	if src := filepath.Join(stage, "rootfs"); dirExists(src) {
		if err := copyDir(src, rootfsDir(name)); err != nil {
			return "", "", err
		}
	}
	mpath := filepath.Join(envDir(name), exportManifest)
	if err := os.WriteFile(mpath, manifestBody, 0o644); err != nil {
		return "", "", err
	}
	_ = metaBody // informational only; the manifest is what rebuilds the env
	return name, mpath, nil
}
