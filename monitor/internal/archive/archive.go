// Package archive fetches evidence bundles from gateway endpoints and stores the
// ones that pass bundle.Verify in an append-only, content-addressed directory
// tree (normally a checkout of 0g-pc-records):
//
//	evidence/<platform>/<domain>/
//	    <cert_sha256>/<quote_sha256>/
//	        bundle/<file>              every bundle file, byte for byte as served
//	        collateral/<capture>.json  Intel DCAP collateral, captured when filed
//	        meta.json                  when and where it was first seen, and the bundle summary
//	    app-compose/<compose_hash>.json  the manifests records' quotes name, by SHA-256
//	    index.json                       every record, regenerated each run (see Index)
//
// Every path is computable from content a reader already holds except two: which
// quotes a certificate has, and the names of a record's collateral captures.
// index.json lists both, so a reader that can fetch by path but not list
// directories (a browser against a static host) can find everything.
//
// A certificate can have several bundles. Its certificate is public, so anyone
// can build a bundle for it that passes bundle.Verify; keying by certificate
// alone would let the first one written shut out the genuine one. Keying by the
// quote keeps every distinct bundle, and Store reports how many the certificate
// already had, so a second one can be raised.
//
// bundle/ and meta.json are written once and never changed. app-compose manifests
// and collateral captures are added later when missing, never replaced (0g-pc-e2ee
// protocol/GATEWAY-EVIDENCE.md §5). meta.json and index.json are conveniences for
// readers; verifiers recompute everything from the bytes.
package archive

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/0gfoundation/0g-pc-trust/monitor/internal/bundle"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/collateral"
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
	return filepath.Join(root, "evidence", s.Platform, s.Domain, s.CertSHA256, s.QuoteSHA256)
}

// Store writes a bundle that passed bundle.Verify under root unless it is
// already there. It reports whether it wrote anything, and how many other
// bundles the same certificate already had. The bundle is written to a temporary
// directory first and renamed into place, so a crash never leaves a partial one.
func Store(root string, files map[string][]byte, s *bundle.Summary, source string, now time.Time) (wrote bool, others int, err error) {
	dir := Dir(root, s)
	if _, err := os.Stat(dir); err == nil {
		return false, 0, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false, 0, err
	}
	parent := filepath.Dir(dir)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return false, 0, err
	}
	siblings, err := os.ReadDir(parent)
	if err != nil {
		return false, 0, err
	}
	for _, d := range siblings {
		if d.IsDir() && !strings.HasPrefix(d.Name(), ".") {
			others++
		}
	}
	tmp, err := os.MkdirTemp(parent, ".incoming-")
	if err != nil {
		return false, 0, err
	}
	defer os.RemoveAll(tmp)
	if err := os.Mkdir(filepath.Join(tmp, "bundle"), 0o755); err != nil {
		return false, 0, err
	}
	for name, b := range files {
		if err := bundle.CheckBasename(name); err != nil {
			return false, 0, err
		}
		if err := os.WriteFile(filepath.Join(tmp, "bundle", name), b, 0o644); err != nil {
			return false, 0, err
		}
	}
	meta, err := json.MarshalIndent(Meta{FirstSeen: now.UTC(), Source: source, Summary: s}, "", "  ")
	if err != nil {
		return false, 0, err
	}
	if err := os.WriteFile(filepath.Join(tmp, "meta.json"), append(meta, '\n'), 0o644); err != nil {
		return false, 0, err
	}
	if err := os.Rename(tmp, dir); err != nil {
		return false, 0, err
	}
	return true, others, nil
}

// Entry is one stored bundle, re-verified from its bytes.
type Entry struct {
	Dir     string
	Summary *bundle.Summary
}

// Load re-checks every bundle stored under root for the given platform and
// domain with bundle.Verify. A stored bundle that no longer passes, or whose
// directory names are not its certificate and quote digests, is an error: the
// archive has been changed after it was written.
func Load(root, platform, domain string) ([]Entry, error) {
	base := DomainDir(root, platform, domain)
	certDirs, err := subdirs(base)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Entry
	for _, cert := range certDirs {
		if cert == AppComposeDir {
			if err := checkAppComposes(filepath.Join(base, cert)); err != nil {
				return nil, err
			}
			continue
		}
		quoteDirs, err := subdirs(filepath.Join(base, cert))
		if err != nil {
			return nil, err
		}
		for _, quote := range quoteDirs {
			dir := filepath.Join(base, cert, quote)
			files, err := readFiles(filepath.Join(dir, "bundle"))
			if err != nil {
				return nil, fmt.Errorf("%s: %w", dir, err)
			}
			s, err := bundle.Verify(domain, files)
			if err != nil {
				return nil, fmt.Errorf("%s: stored bundle no longer passes: %w", dir, err)
			}
			if s.CertSHA256 != cert || s.QuoteSHA256 != quote {
				return nil, fmt.Errorf("%s: holds certificate %s, quote %s", dir, s.CertSHA256, s.QuoteSHA256)
			}
			out = append(out, Entry{Dir: dir, Summary: s})
		}
	}
	return out, nil
}

// CertFiles returns the certificate file of every bundle stored for the domain, by the
// SHA-256 of the certificate it is filed under. Unlike Load it checks nothing, so one
// damaged bundle does not keep a caller from the others.
func CertFiles(root, platform, domain string) (map[string][]string, error) {
	base := DomainDir(root, platform, domain)
	certDirs, err := subdirs(base)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, cert := range certDirs {
		if cert == AppComposeDir {
			continue
		}
		quoteDirs, err := subdirs(filepath.Join(base, cert))
		if err != nil {
			return nil, err
		}
		for _, quote := range quoteDirs {
			out[cert] = append(out[cert], filepath.Join(base, cert, quote, "bundle", bundle.CertName(domain)))
		}
	}
	return out, nil
}

func subdirs(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			out = append(out, e.Name())
		}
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

// Companions of the records (GATEWAY-EVIDENCE.md §4, §5).
const (
	AppComposeDir = "app-compose" // per domain, one file per compose hash
	CollateralDir = "collateral"  // per record
	TimestampDir  = "timestamps"  // per record
	// TimestampSuffix ends every timestamp file's name (GATEWAY-EVIDENCE.md §5.4).
	TimestampSuffix = ".sigstore.json"
	IndexName       = "index.json" // per domain
	appComposePath  = "/v1/gateway/app-compose"
)

// DomainDir is the directory holding every record for domain.
func DomainDir(root, platform, domain string) string {
	return filepath.Join(root, "evidence", platform, domain)
}

// AppComposeFile is where the manifest with SHA-256 h is filed for domain.
func AppComposeFile(root, platform, domain string, h [sha256.Size]byte) string {
	return filepath.Join(DomainDir(root, platform, domain), AppComposeDir, hex.EncodeToString(h[:])+".json")
}

// checkAppComposes checks that every manifest in dir is named by its SHA-256.
func checkAppComposes(dir string) error {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		if e.Name() != hex.EncodeToString(sum[:])+".json" {
			return fmt.Errorf("%s: holds a manifest with SHA-256 %x", filepath.Join(dir, e.Name()), sum)
		}
	}
	return nil
}

// AppComposeURL is where the CVM serving the bundle at evidenceURL (ending in
// /evidences/) serves its app-compose.json.
func AppComposeURL(evidenceURL string) (string, error) {
	u, err := url.Parse(evidenceURL)
	if err != nil {
		return "", err
	}
	p := strings.TrimSuffix(u.Path, "/")
	if !strings.HasSuffix(p, "/evidences") {
		return "", fmt.Errorf("%s does not end in /evidences/", evidenceURL)
	}
	u.Path = strings.TrimSuffix(p, "/evidences") + appComposePath
	u.RawQuery, u.Fragment = "", ""
	return u.String(), nil
}

// FetchAppCompose downloads the app-compose.json of the CVM serving the bundle at
// evidenceURL. It is not authenticated here: it belongs to a record only if it
// hashes to the compose hash the record's quote names.
func FetchAppCompose(ctx context.Context, c *http.Client, evidenceURL string) ([]byte, error) {
	u, err := AppComposeURL(evidenceURL)
	if err != nil {
		return nil, err
	}
	return get(ctx, c, u)
}

// HasAppCompose reports whether the manifest with SHA-256 h is on file for domain.
func HasAppCompose(root, platform, domain string, h [sha256.Size]byte) bool {
	_, err := os.Stat(AppComposeFile(root, platform, domain, h))
	return err == nil
}

// HasCollateral reports whether the record in dir has at least one collateral capture.
func HasCollateral(dir string) bool {
	ents, err := os.ReadDir(filepath.Join(dir, CollateralDir))
	if err != nil {
		return false
	}
	for _, e := range ents {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") && !strings.HasPrefix(e.Name(), ".") {
			return true
		}
	}
	return false
}

// AddAppCompose files the manifest b for domain under its own SHA-256. Whether a
// record's quote names it is the caller's question.
func AddAppCompose(root, platform, domain string, b []byte) error {
	f := AppComposeFile(root, platform, domain, sha256.Sum256(b))
	if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
		return err
	}
	return addFile(filepath.Dir(f), filepath.Base(f), b)
}

// HasTimestamp reports whether the record in dir has at least one timestamp.
func HasTimestamp(dir string) bool {
	return len(timestampNames(dir)) > 0
}

// timestampNames lists the record's timestamp files, oldest first (by name).
func timestampNames(dir string) []string {
	ents, err := os.ReadDir(filepath.Join(dir, TimestampDir))
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		if !e.IsDir() && strings.HasSuffix(e.Name(), TimestampSuffix) && !strings.HasPrefix(e.Name(), ".") {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}

// TimestampFileName is the name a timestamp obtained at t is stored under.
func TimestampFileName(t time.Time) string {
	return t.UTC().Format("20060102T150405Z") + TimestampSuffix
}

// AddTimestamp files a timestamp (a Sigstore bundle over the record's quote.json)
// obtained at now, and returns its name.
func AddTimestamp(dir string, b []byte, now time.Time) (string, error) {
	if err := os.MkdirAll(filepath.Join(dir, TimestampDir), 0o755); err != nil {
		return "", err
	}
	name := TimestampFileName(now)
	return name, addFile(dir, filepath.Join(TimestampDir, name), b)
}

// AddCollateral files a collateral capture in the record.
func AddCollateral(dir string, c *collateral.Capture) error {
	b, err := c.Marshal()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(dir, CollateralDir), 0o755); err != nil {
		return err
	}
	return addFile(dir, filepath.Join(CollateralDir, c.FileName()), b)
}

// addFile writes name under dir unless it exists, so nothing is ever replaced.
func addFile(dir, name string, b []byte) error {
	dst := filepath.Join(dir, name)
	if _, err := os.Lstat(dst); err == nil {
		return fmt.Errorf("%s already exists", dst)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return writeFile(dst, b)
}

// writeFile writes dst through a temporary file renamed into place, so a crash
// never leaves a partial file.
func writeFile(dst string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".incoming-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dst)
}

// FirstSeen returns when the record in dir was first stored, from its meta.json.
func FirstSeen(dir string) (time.Time, error) {
	b, err := os.ReadFile(filepath.Join(dir, "meta.json"))
	if err != nil {
		return time.Time{}, err
	}
	var m Meta
	if err := json.Unmarshal(b, &m); err != nil {
		return time.Time{}, fmt.Errorf("meta.json: %w", err)
	}
	return m.FirstSeen, nil
}
