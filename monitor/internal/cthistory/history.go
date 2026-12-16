// Package cthistory keeps every certificate Certificate Transparency has shown for a
// gateway domain, so that the set valid at a past moment can still be listed after
// they expire. The CT search the monitor uses (Cert Spotter) lists only unexpired
// certificates, and every certificate is unexpired for its whole life, so filing
// each one a run sees loses none issued after filing began.
//
// The records are written next to the evidence archive (normally a checkout of
// 0g-pc-records' evidence branch):
//
//	ct-history/<domain>/
//	    <cert_sha256>/
//	        cert.der                         the certificate or precertificate, byte for byte
//	        meta.json                        when it was first seen, where, and what the DER says
//	        timestamps/<time>.sigstore.json  a Sigstore timestamp over cert.der
//	    index.json                           every record, regenerated each run
//
// A record's directory is the SHA-256 of cert.der and its summary is derived from
// cert.der, so Load rejects a record that does not match its own bytes (as far as
// they fix it whoever reads them: see Load). Nothing
// here checks a CA's signature or a log's inclusion, so the records cannot show
// that one is genuine, nor that none is missing: both are checked against
// Certificate Transparency itself, which anyone can read, by looking up the
// directory names. The timestamps make a record removed after the fact
// detectable, since its transparency-log entry stays: they are over cert.der, so
// an entry's digest is the name of the directory it belongs in, and a record
// signed again (after a run that could not push it) is signed over the same bytes.
//
// A certificate and its precertificate are two records with the same tbs_sha256.
// cert.der and meta.json are written once and never changed; timestamps are added.
package cthistory

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/0gfoundation/0g-pc-trust/monitor/internal/archive"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/stamp"
)

// Names in the layout.
const (
	TopDir       = "ct-history"
	CertName     = "cert.der"
	MetaName     = "meta.json"
	IndexName    = "index.json"
	TimestampDir = "timestamps"
)

// ErrNotCovered: the certificate does not name the domain, nor a wildcard covering it.
var ErrNotCovered = errors.New("the certificate does not cover the domain")

// Summary is what a record's DER says, derived from it alone.
type Summary struct {
	CertSHA256 string `json:"cert_sha256"`
	// TBSSHA256 is shared by a certificate and its precertificate (see TBSSHA256).
	TBSSHA256  string    `json:"tbs_sha256"`
	Precert    bool      `json:"precert"`
	SPKISHA256 string    `json:"spki_sha256"`
	Serial     string    `json:"serial"`
	Issuer     string    `json:"issuer"`
	DNSNames   []string  `json:"dns_names"`
	NotBefore  time.Time `json:"not_before"`
	NotAfter   time.Time `json:"not_after"`
}

// Summarize derives a Summary from a DER certificate or precertificate.
func Summarize(der []byte) (*Summary, error) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	tbs, err := TBSSHA256(der)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(der)
	spki := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	names := append([]string{}, c.DNSNames...)
	return &Summary{
		CertSHA256: hex.EncodeToString(sum[:]),
		TBSSHA256:  tbs,
		Precert:    isPrecert(c.Extensions),
		SPKISHA256: hex.EncodeToString(spki[:]),
		Serial:     fmt.Sprintf("%x", c.SerialNumber),
		Issuer:     c.Issuer.String(),
		DNSNames:   names,
		NotBefore:  c.NotBefore.UTC(),
		NotAfter:   c.NotAfter.UTC(),
	}, nil
}

// Covers reports whether a certificate naming names is valid for domain: it names
// the domain itself, or a wildcard whose single label the domain fills.
func Covers(names []string, domain string) bool {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	for _, n := range names {
		n = strings.ToLower(strings.TrimSuffix(n, "."))
		if n == domain {
			return true
		}
		if parent, ok := strings.CutPrefix(n, "*."); ok {
			if label, rest, found := strings.Cut(domain, "."); found && label != "" && rest == parent {
				return true
			}
		}
	}
	return false
}

// Meta is written next to a record's DER.
type Meta struct {
	FirstSeen time.Time `json:"first_seen"`
	// Source says where the DER came from, e.g. the Cert Spotter issuance id.
	Source  string   `json:"source"`
	Summary *Summary `json:"summary"`
}

// DomainDir is the directory holding every record for domain.
func DomainDir(root, domain string) string {
	return filepath.Join(root, TopDir, domain)
}

// Dir is where the record of the DER with SHA-256 certSHA256 is filed.
func Dir(root, domain, certSHA256 string) string {
	return filepath.Join(DomainDir(root, domain), certSHA256)
}

// Store files der for domain unless it is on file already, and reports whether it
// wrote anything. A DER that does not cover the domain is refused with
// ErrNotCovered. The record is written to a temporary directory and renamed into
// place, so a crash never leaves a partial one.
//
// A DER on file already is found by its SHA-256 alone and not parsed again: Load
// checks it, and a Go release that parses it differently must not fail its
// filing. s is then nil if this build cannot parse it.
func Store(root, domain string, der []byte, source string, now time.Time) (s *Summary, wrote bool, err error) {
	sum := sha256.Sum256(der)
	dir := Dir(root, domain, hex.EncodeToString(sum[:]))
	if _, err := os.Stat(dir); err == nil {
		s, _ = Summarize(der)
		return s, false, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, false, err
	}
	if s, err = Summarize(der); err != nil {
		return nil, false, err
	}
	if !Covers(s.DNSNames, domain) {
		return s, false, fmt.Errorf("%w: %s names %s", ErrNotCovered, s.CertSHA256, strings.Join(s.DNSNames, ", "))
	}
	parent := filepath.Dir(dir)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return s, false, err
	}
	tmp, err := os.MkdirTemp(parent, ".incoming-")
	if err != nil {
		return s, false, err
	}
	defer os.RemoveAll(tmp)
	meta, err := json.MarshalIndent(Meta{FirstSeen: now.UTC(), Source: source, Summary: s}, "", "  ")
	if err != nil {
		return s, false, err
	}
	if err := os.WriteFile(filepath.Join(tmp, CertName), der, 0o644); err != nil {
		return s, false, err
	}
	if err := os.WriteFile(filepath.Join(tmp, MetaName), append(meta, '\n'), 0o644); err != nil {
		return s, false, err
	}
	if err := os.Rename(tmp, dir); err != nil {
		return s, false, err
	}
	return s, true, nil
}

// Entry is one record, re-derived from its bytes.
type Entry struct {
	Dir       string
	Summary   *Summary
	FirstSeen time.Time
	// Timestamps names the files in timestamps/, oldest first.
	Timestamps []string
	// Warnings are what Load could not check against this build's reading of
	// cert.der, and passed (see Load).
	Warnings []string
}

// RecordError is a record Load does not accept.
type RecordError struct {
	Dir string
	Err error
}

func (e *RecordError) Error() string { return e.Dir + ": " + e.Err.Error() }

func (e *RecordError) Unwrap() error { return e.Err }

// Load re-checks every record for domain: its directory is the SHA-256 of its DER,
// the DER covers the domain, meta.json's summary is what the DER says, and every
// timestamp is a Sigstore bundle over cert.der. A record that fails any of these
// has been changed after it was written: it is left out of entries and returned in
// bad, and the others load regardless. err is for the domain directory itself.
//
// What meta.json says was derived by the Go release that filed the record, so only
// what a DER fixes whoever reads it is checked strictly: cert_sha256, tbs_sha256,
// precert, spki_sha256, serial and the validity. issuer and dns_names are
// renderings a later release may produce differently: a difference there is only
// a warning, and the entry lists this build's. A DER this build cannot parse at
// all (Go 1.23 began refusing negative serial numbers) is listed as its meta.json
// says, with a warning, once cert_sha256, tbs_sha256 and the domain check out.
func Load(root, domain string) (entries []Entry, bad []*RecordError, err error) {
	base := DomainDir(root, domain)
	ents, err := os.ReadDir(base)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	for _, d := range ents {
		if !d.IsDir() || strings.HasPrefix(d.Name(), ".") {
			continue
		}
		dir := filepath.Join(base, d.Name())
		e, err := loadOne(dir, d.Name(), domain)
		if err != nil {
			bad = append(bad, &RecordError{Dir: dir, Err: err})
			continue
		}
		entries = append(entries, e)
	}
	return entries, bad, nil
}

func loadOne(dir, name, domain string) (Entry, error) {
	der, err := os.ReadFile(filepath.Join(dir, CertName))
	if err != nil {
		return Entry{}, err
	}
	if sum := sha256.Sum256(der); hex.EncodeToString(sum[:]) != name {
		return Entry{}, fmt.Errorf("holds a DER with SHA-256 %x", sum)
	}
	tbs, err := TBSSHA256(der)
	if err != nil {
		return Entry{}, fmt.Errorf("%s: %w", CertName, err)
	}
	mb, err := os.ReadFile(filepath.Join(dir, MetaName))
	if err != nil {
		return Entry{}, err
	}
	var m Meta
	if err := json.Unmarshal(mb, &m); err != nil {
		return Entry{}, fmt.Errorf("%s: %w", MetaName, err)
	}
	if m.Summary == nil || m.FirstSeen.IsZero() {
		return Entry{}, fmt.Errorf("%s: no summary or first_seen", MetaName)
	}
	var warnings []string
	s, err := Summarize(der)
	if err != nil {
		// Parsed when it was filed (Store parses every DER it writes), so this
		// build is stricter than that one. What the bytes alone fix is checked;
		// the rest is meta.json's word.
		if m.Summary.CertSHA256 != name || m.Summary.TBSSHA256 != tbs {
			return Entry{}, fmt.Errorf("%s: summary is not what %s says", MetaName, CertName)
		}
		warnings = append(warnings, fmt.Sprintf("%s does not parse with this build (%v); listed as %s describes it", CertName, err, MetaName))
		s = m.Summary
	} else {
		if f := strictMismatch(m.Summary, s); f != "" {
			return Entry{}, fmt.Errorf("%s: %s is not what %s says", MetaName, f, CertName)
		}
		if m.Summary.Issuer != s.Issuer || strings.Join(m.Summary.DNSNames, "\n") != strings.Join(s.DNSNames, "\n") {
			warnings = append(warnings, fmt.Sprintf("%s's issuer or dns_names are not what this build reads in %s (another Go release renders them differently?); listed as this build reads them", MetaName, CertName))
		}
	}
	if !Covers(s.DNSNames, domain) {
		return Entry{}, ErrNotCovered
	}
	e := Entry{Dir: dir, Summary: s, FirstSeen: m.FirstSeen.UTC(), Warnings: warnings}
	for _, ts := range timestampNames(dir) {
		b, err := os.ReadFile(filepath.Join(dir, TimestampDir, ts))
		if err != nil {
			return Entry{}, err
		}
		if err := stamp.Check(b, der); err != nil {
			return Entry{}, fmt.Errorf("%s/%s: %w", TimestampDir, ts, err)
		}
		e.Timestamps = append(e.Timestamps, ts)
	}
	return e, nil
}

// strictMismatch names the first field a DER fixes whoever reads it on which got
// and want differ, or returns "".
func strictMismatch(got, want *Summary) string {
	switch {
	case got.CertSHA256 != want.CertSHA256:
		return "cert_sha256"
	case got.TBSSHA256 != want.TBSSHA256:
		return "tbs_sha256"
	case got.Precert != want.Precert:
		return "precert"
	case got.SPKISHA256 != want.SPKISHA256:
		return "spki_sha256"
	case got.Serial != want.Serial:
		return "serial"
	case !got.NotBefore.Equal(want.NotBefore):
		return "not_before"
	case !got.NotAfter.Equal(want.NotAfter):
		return "not_after"
	}
	return ""
}

// timestampNames lists a record's timestamp files, oldest first (by name).
func timestampNames(dir string) []string {
	ents, err := os.ReadDir(filepath.Join(dir, TimestampDir))
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		if !e.IsDir() && strings.HasSuffix(e.Name(), archive.TimestampSuffix) && !strings.HasPrefix(e.Name(), ".") {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}

// HasTimestamp reports whether the record in dir has at least one timestamp.
func HasTimestamp(dir string) bool {
	return len(timestampNames(dir)) > 0
}

// CertPath is a record's cert.der: the file its timestamps sign.
func CertPath(dir string) string {
	return filepath.Join(dir, CertName)
}

// MetaPath is a record's meta.json.
func MetaPath(dir string) string {
	return filepath.Join(dir, MetaName)
}

// AddTimestamp files a timestamp (a Sigstore bundle over the record's cert.der)
// obtained at now, and returns its name. It never replaces a file.
func AddTimestamp(dir string, b []byte, now time.Time) (string, error) {
	if err := os.MkdirAll(filepath.Join(dir, TimestampDir), 0o755); err != nil {
		return "", err
	}
	name := archive.TimestampFileName(now)
	dst := filepath.Join(dir, TimestampDir, name)
	if _, err := os.Lstat(dst); err == nil {
		return "", fmt.Errorf("%s already exists", dst)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	return name, writeFile(dst, b)
}

// Index lists every record for one domain, so a reader that can fetch files by path
// but cannot list directories finds them all. It is derived from the records and
// rewritten whenever they change; nothing in it is evidence.
type Index struct {
	Version int           `json:"version"`
	Domain  string        `json:"domain"`
	Records []IndexRecord `json:"records"`
}

// IndexRecord is one record: <cert_sha256>/ under the domain.
type IndexRecord struct {
	Summary
	FirstSeen  time.Time `json:"first_seen"`
	Timestamps []string  `json:"timestamps,omitempty"`
	// Problem is set on a record that no longer checks (see BuildIndex): it is
	// listed as it last was, and the record itself does not match it.
	Problem string `json:"problem,omitempty"`
}

const indexVersion = 1

// BuildIndex derives the index for domain from what is on file. A record that does
// not check (see Load) keeps the listing it had in the index on file, with Problem
// set, so that damage to a meta.json or a timestamp does not hide a certificate
// from a reader of the index; whoever runs Load is the one to report it. A record
// that was never listed, or whose directory is gone, is not listed.
func BuildIndex(root, domain string) (*Index, error) {
	entries, bad, err := Load(root, domain)
	if err != nil {
		return nil, err
	}
	idx := &Index{Version: indexVersion, Domain: domain, Records: []IndexRecord{}}
	for _, e := range entries {
		idx.Records = append(idx.Records, IndexRecord{Summary: *e.Summary, FirstSeen: e.FirstSeen, Timestamps: e.Timestamps})
	}
	if len(bad) > 0 {
		last := map[string]IndexRecord{}
		if b, err := os.ReadFile(filepath.Join(DomainDir(root, domain), IndexName)); err == nil {
			var old Index
			if json.Unmarshal(b, &old) == nil {
				for _, r := range old.Records {
					last[r.CertSHA256] = r
				}
			}
		}
		for _, b := range bad {
			r, ok := last[filepath.Base(b.Dir)]
			if !ok {
				continue
			}
			// Relative to the record, so the index does not depend on where the
			// history is checked out.
			r.Problem = strings.ReplaceAll(b.Err.Error(), b.Dir+string(filepath.Separator), "")
			idx.Records = append(idx.Records, r)
		}
	}
	sort.Slice(idx.Records, func(i, j int) bool {
		a, b := idx.Records[i], idx.Records[j]
		if !a.NotBefore.Equal(b.NotBefore) {
			return a.NotBefore.Before(b.NotBefore)
		}
		return a.CertSHA256 < b.CertSHA256
	})
	return idx, nil
}

// WriteIndex rewrites the domain's index.json when it differs from what is on file,
// and reports whether it did. The same records always encode to the same bytes.
func WriteIndex(root, domain string) (changed bool, err error) {
	idx, err := BuildIndex(root, domain)
	if err != nil {
		return false, err
	}
	dst := filepath.Join(DomainDir(root, domain), IndexName)
	old, err := os.ReadFile(dst)
	if len(idx.Records) == 0 && errors.Is(err, fs.ErrNotExist) {
		return false, nil // nothing filed, nothing listed
	}
	b, merr := json.MarshalIndent(idx, "", "  ")
	if merr != nil {
		return false, merr
	}
	b = append(b, '\n')
	if err == nil && bytes.Equal(old, b) {
		return false, nil
	}
	return true, writeFile(dst, b)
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
