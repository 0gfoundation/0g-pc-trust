// Package archive fetches evidence bundles from gateway endpoints and stores the
// ones that pass bundle.Verify in an append-only, content-addressed directory
// tree (normally a checkout of 0g-pc-records):
//
//	evidence/<platform>/<domain>/<cert_sha256>/
//	    bundle/<file>   every bundle file, byte for byte as served
//	    meta.json       when and where it was first seen, and the bundle summary
//
// A directory is written once and never changed. meta.json is a convenience for
// readers; verifiers recompute everything from bundle/.
package archive

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/0gfoundation/0g-pc-trust/monitor/internal/bundle"
)

// Limits on what one endpoint may make us download.
const (
	maxFileBytes = 1 << 20
	maxFiles     = 16
)

// NewClient returns an HTTP client for fetching bundles. A side reached at its
// platform address (<app_id>-443s.<cluster>) routes on that name but presents
// the certificate it serves for the gateway domain, so the server certificate
// must chain to a public root and be valid for either the host dialled or
// domain. Transport security only guards the download; the bundle binds itself
// to its quote, and that binding is what bundle.Verify checks.
func NewClient(domain string, timeout time.Duration) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{
		MinVersion: tls.VersionTLS12,
		// Verification is done in VerifyConnection, against two names.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("no server certificate")
			}
			inter := x509.NewCertPool()
			for _, c := range cs.PeerCertificates[1:] {
				inter.AddCert(c)
			}
			var firstErr error
			for _, name := range []string{cs.ServerName, domain} {
				_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{DNSName: name, Intermediates: inter})
				if err == nil {
					return nil
				}
				if firstErr == nil {
					firstErr = err
				}
			}
			return firstErr
		},
	}
	return &http.Client{Transport: tr, Timeout: timeout}
}

// Fetch downloads the bundle served under base (a URL ending in /evidences/):
// the manifest, every file it names, and the quote.
func Fetch(ctx context.Context, c *http.Client, base string) (map[string][]byte, error) {
	if !strings.HasSuffix(base, "/") {
		base += "/"
	}
	files := map[string][]byte{}
	manifest, err := get(ctx, c, base+bundle.ManifestName)
	if err != nil {
		return nil, err
	}
	files[bundle.ManifestName] = manifest
	entries, err := bundle.ParseManifest(manifest)
	if err != nil {
		return nil, err
	}
	if len(entries) > maxFiles {
		return nil, fmt.Errorf("%s names %d files, limit %d", bundle.ManifestName, len(entries), maxFiles)
	}
	names := []string{bundle.QuoteName}
	for _, e := range entries {
		names = append(names, e.Name)
	}
	for _, n := range names {
		if _, done := files[n]; done {
			continue
		}
		b, err := get(ctx, c, base+n)
		if err != nil {
			return nil, err
		}
		files[n] = b
	}
	return files, nil
}

func get(ctx context.Context, c *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}
	if len(b) > maxFileBytes {
		return nil, fmt.Errorf("GET %s: larger than %d bytes", url, maxFileBytes)
	}
	return b, nil
}

// Meta is written next to a stored bundle.
type Meta struct {
	FirstSeen time.Time       `json:"first_seen"`
	Source    string          `json:"source"` // the endpoint it was fetched from
	Summary   *bundle.Summary `json:"summary"`
}

// Dir is where the bundle for s is stored under root.
func Dir(root string, s *bundle.Summary) string {
	return filepath.Join(root, "evidence", s.Platform, s.Domain, s.CertSHA256)
}

// Store writes a verified bundle under root unless it is already there. It
// reports whether it wrote anything. The bundle is written to a temporary
// directory first and renamed into place, so a crash never leaves a partial one.
func Store(root string, files map[string][]byte, s *bundle.Summary, source string, now time.Time) (bool, error) {
	dir := Dir(root, s)
	if _, err := os.Stat(dir); err == nil {
		return false, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	parent := filepath.Dir(dir)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return false, err
	}
	tmp, err := os.MkdirTemp(parent, ".incoming-")
	if err != nil {
		return false, err
	}
	defer os.RemoveAll(tmp)
	if err := os.Mkdir(filepath.Join(tmp, "bundle"), 0o755); err != nil {
		return false, err
	}
	for name, b := range files {
		if err := bundle.CheckBasename(name); err != nil {
			return false, err
		}
		if err := os.WriteFile(filepath.Join(tmp, "bundle", name), b, 0o644); err != nil {
			return false, err
		}
	}
	meta, err := json.MarshalIndent(Meta{FirstSeen: now.UTC(), Source: source, Summary: s}, "", "  ")
	if err != nil {
		return false, err
	}
	if err := os.WriteFile(filepath.Join(tmp, "meta.json"), append(meta, '\n'), 0o644); err != nil {
		return false, err
	}
	if err := os.Rename(tmp, dir); err != nil {
		return false, err
	}
	return true, nil
}

// Entry is one stored bundle, re-verified from its bytes.
type Entry struct {
	Dir     string
	Summary *bundle.Summary
}

// Load re-verifies every bundle stored under root for the given platform and
// domain. A stored bundle that no longer verifies, or whose directory name is
// not its certificate digest, is an error: the archive has been tampered with.
func Load(root, platform, domain string) ([]Entry, error) {
	base := filepath.Join(root, "evidence", platform, domain)
	dirs, err := os.ReadDir(base)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Entry
	for _, d := range dirs {
		if !d.IsDir() || strings.HasPrefix(d.Name(), ".") {
			continue
		}
		dir := filepath.Join(base, d.Name())
		files, err := readFiles(filepath.Join(dir, "bundle"))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", dir, err)
		}
		s, err := bundle.Verify(domain, files)
		if err != nil {
			return nil, fmt.Errorf("%s: stored bundle does not verify: %w", dir, err)
		}
		if s.CertSHA256 != d.Name() {
			return nil, fmt.Errorf("%s: holds certificate %s", dir, s.CertSHA256)
		}
		out = append(out, Entry{Dir: dir, Summary: s})
	}
	return out, nil
}

func readFiles(dir string) (map[string][]byte, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	files := map[string][]byte{}
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		files[e.Name()] = b
	}
	return files, nil
}
