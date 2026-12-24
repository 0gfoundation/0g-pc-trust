// Package revocation keeps what shows that a CA revoked a gateway certificate: the CRL
// the CA signed. A CA drops a certificate from its CRL once it has expired, and after
// that only whoever kept a copy can show that it was ever revoked.
//
// The records are written next to the evidence archive (normally a checkout of
// 0g-pc-records' evidence branch):
//
//	revocations/<domain>/
//	    <cert_sha256>/<crl_sha256>/
//	        cert.der                         the certificate
//	        chain.pem                        the CA certificates above it, its issuer first, up to a root
//	        crl.der                          the CRL that lists it, byte for byte as the CA served it
//	        meta.json                        when and where the CRL was fetched
//	        timestamps/<time>.sigstore.json  a Sigstore timestamp over crl.der
//	    index.json                           every record, regenerated each run
//
// A record stands on its own: the issuer's signature on cert.der and on crl.der, and
// the certificate's serial number in the CRL, are the revocation. Load checks all of
// them. That chain.pem ends in a root the reader trusts is checked when a record is
// filed (Fetch) and is for the reader to check again: which roots are trusted changes,
// and a record must not go bad with them.
//
// A certificate has more than one record when its CA changed the reason to
// keyCompromise afterwards. Records are never changed; timestamps are added.
package revocation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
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

	"github.com/0gfoundation/0g-pc-trust/monitor/internal/archive"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/ct"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/cthistory"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/stamp"
)

// Names in the layout.
const (
	TopDir       = "revocations"
	CertName     = "cert.der"
	ChainName    = "chain.pem"
	CRLName      = "crl.der"
	MetaName     = "meta.json"
	IndexName    = "index.json"
	TimestampDir = cthistory.TimestampDir
)

const (
	// maxCRLBytes bounds a download. Let's Encrypt's are a few hundred kilobytes; a mass
	// revocation can make one much larger.
	maxCRLBytes = 16 << 20
	// fetchTimeout bounds one download.
	fetchTimeout = 20 * time.Second
	// clockSkew tolerates a clock slightly behind the CA's.
	clockSkew = 5 * time.Minute
)

// ErrNotListed: the CRL is the CA's and does not list the certificate. From Fetch it
// also means that the CRL is current and the one that would list it.
var ErrNotListed = errors.New("the CA's CRL does not list the certificate")

// oidCertificateIssuer names, in an indirect CRL, the CA whose certificates an entry and
// those after it are about.
var oidCertificateIssuer = asn1.ObjectIdentifier{2, 5, 29, 29}

// Evidence is a revocation and what shows it.
type Evidence struct {
	Cert *x509.Certificate
	// Chain is the CA certificates above Cert, its issuer first.
	Chain []*x509.Certificate
	CRL   []byte
	Summary
}

// Summary is what the certificate and the CRL say, derived from them alone.
type Summary struct {
	CertSHA256 string    `json:"cert_sha256"`
	CRLSHA256  string    `json:"crl_sha256"`
	Serial     string    `json:"serial"`
	Issuer     string    `json:"issuer"`
	NotAfter   time.Time `json:"not_after"`
	RevokedAt  time.Time `json:"revoked_at"`
	Reason     ct.Reason `json:"reason"`
	ThisUpdate time.Time `json:"this_update"`
	NextUpdate time.Time `json:"next_update"`
}

// Meta is written next to a record's files.
type Meta struct {
	FirstSeen time.Time `json:"first_seen"`
	Source    string    `json:"source"` // the URL the CRL was read from
}

// Read derives what crl says of cert, whose issuer is chain[0]. It checks every
// signature from the CRL and the certificate up to the end of chain, not whether that
// is a root anyone trusts.
func Read(cert *x509.Certificate, chain []*x509.Certificate, crl []byte) (*Evidence, error) {
	l, err := verify(cert, chain, crl)
	if err != nil {
		return nil, err
	}
	return find(cert, chain, crl, l)
}

// verify parses crl and checks that the CA that issued cert signed it.
func verify(cert *x509.Certificate, chain []*x509.Certificate, crl []byte) (*x509.RevocationList, error) {
	if len(chain) == 0 {
		return nil, errors.New("no issuer certificate")
	}
	for i, below := 0, cert; i < len(chain); i++ {
		if err := below.CheckSignatureFrom(chain[i]); err != nil {
			return nil, fmt.Errorf("%s is not signed by %s: %w", below.Subject, chain[i].Subject, err)
		}
		below = chain[i]
	}
	l, err := x509.ParseRevocationList(crl)
	if err != nil {
		return nil, fmt.Errorf("the CRL does not parse: %w", err)
	}
	if !bytes.Equal(l.RawIssuer, cert.RawIssuer) {
		return nil, fmt.Errorf("the CRL is %s's, the certificate %s's", l.Issuer, cert.Issuer)
	}
	if err := l.CheckSignatureFrom(chain[0]); err != nil {
		return nil, fmt.Errorf("the CRL is not signed by the certificate's issuer: %w", err)
	}
	return l, nil
}

// find is cert's entry in l, which is crl parsed.
func find(cert *x509.Certificate, chain []*x509.Certificate, crl []byte, l *x509.RevocationList) (*Evidence, error) {
	for _, e := range l.RevokedCertificateEntries {
		// Before the serial number: it holds for the entries after it too.
		for _, x := range e.Extensions {
			if x.Id.Equal(oidCertificateIssuer) {
				return nil, errors.New("the CRL is an indirect one: its entries can be about another CA's certificates")
			}
		}
		if e.SerialNumber == nil || e.SerialNumber.Cmp(cert.SerialNumber) != 0 {
			continue
		}
		if e.ReasonCode == 8 { // removeFromCRL
			return nil, ErrNotListed
		}
		c, s := sha256.Sum256(cert.Raw), sha256.Sum256(crl)
		return &Evidence{Cert: cert, Chain: chain, CRL: crl, Summary: Summary{
			CertSHA256: hex.EncodeToString(c[:]), CRLSHA256: hex.EncodeToString(s[:]),
			Serial: fmt.Sprintf("%x", cert.SerialNumber), Issuer: cert.Issuer.String(), NotAfter: cert.NotAfter.UTC(),
			RevokedAt: e.RevocationTime.UTC(), Reason: ct.ReasonOf(e.ReasonCode),
			ThisUpdate: l.ThisUpdate.UTC(), NextUpdate: l.NextUpdate.UTC(),
		}}, nil
	}
	return nil, fmt.Errorf("%w (issued %s)", ErrNotListed, l.ThisUpdate.UTC().Format(time.RFC3339))
}

// Fetcher reads CRLs from the CAs that issue them, each URL once.
type Fetcher struct {
	HTTP *http.Client
	// Roots are the CAs a certificate must chain to; nil means the system's.
	// The system's must not be a platform verifier (macOS, Windows), which rejects a
	// certificate it knows to be revoked: the very ones this is for.
	Roots *x509.CertPool
	read  map[string][]byte
}

// Fetch reads the CRL cert names and returns the revocation it shows, and the URL it
// was read from. chains are certificate lists that may link cert to a root, one per
// source.
//
// Nothing is fetched for a certificate that does not chain to a root: anyone can file
// a bundle, and the CRL's address is whatever the certificate's signer wrote. For the
// same reason the issuer is taken from that path and not from what merely sits beside
// the certificate, and redirects are not followed.
func (f *Fetcher) Fetch(ctx context.Context, cert *x509.Certificate, chains [][]*x509.Certificate, now time.Time) (*Evidence, string, error) {
	path, err := f.path(cert, chains, now)
	if err != nil {
		return nil, "", err
	}
	src := ""
	for _, u := range cert.CRLDistributionPoints {
		if p, err := url.Parse(u); err == nil && (p.Scheme == "http" || p.Scheme == "https") && p.Host != "" {
			src = u
			break
		}
	}
	if src == "" {
		return nil, "", errors.New("the certificate names no CRL")
	}
	der, err := f.get(ctx, src)
	if err != nil {
		return nil, src, err
	}
	l, err := verify(cert, path, der)
	if err != nil {
		return nil, src, fmt.Errorf("%s: %w", src, err)
	}
	// Before looking for the certificate: a CRL past its nextUpdate, or from the future,
	// is not what the CA says now, and what it lacks may have been revoked since.
	if l.ThisUpdate.After(now.Add(clockSkew)) || !now.Before(l.NextUpdate) {
		return nil, src, fmt.Errorf("%s: the CRL is not current: issued %s, next update by %s", src, l.ThisUpdate.UTC().Format(time.RFC3339), l.NextUpdate.UTC().Format(time.RFC3339))
	}
	ev, err := find(cert, path, der, l)
	if errors.Is(err, ErrNotListed) {
		if cerr := covers(l, src); cerr != nil {
			err = cerr
		}
	}
	if err != nil {
		return nil, src, fmt.Errorf("%s: %w", src, err)
	}
	return ev, src, nil
}

var (
	oidDeltaCRLIndicator        = asn1.ObjectIdentifier{2, 5, 29, 27}
	oidIssuingDistributionPoint = asn1.ObjectIdentifier{2, 5, 29, 28}
)

// issuingDistributionPoint is RFC 5280 §5.2.5's extension.
type issuingDistributionPoint struct {
	DistributionPoint struct {
		FullName     []asn1.RawValue `asn1:"optional,tag:0"`
		RelativeName asn1.RawValue   `asn1:"optional,tag:1"`
	} `asn1:"optional,tag:0"`
	OnlyUserCerts      bool           `asn1:"optional,tag:1"`
	OnlyCACerts        bool           `asn1:"optional,tag:2"`
	OnlySomeReasons    asn1.BitString `asn1:"optional,tag:3"`
	Indirect           bool           `asn1:"optional,tag:4"`
	OnlyAttributeCerts bool           `asn1:"optional,tag:5"`
}

// covers checks that l, read from src, would list any revoked certificate that names
// src. A CA splits its CRL into shards, all signed alike, so one that does not list a
// certificate says nothing of it unless it is the shard the certificate names. One that
// does list it shows the revocation whichever it is.
func covers(l *x509.RevocationList, src string) error {
	for _, x := range l.Extensions {
		switch {
		case x.Id.Equal(oidDeltaCRLIndicator):
			return errors.New("the CRL is a delta CRL, which does not list every revocation")
		case x.Id.Equal(oidIssuingDistributionPoint):
			var idp issuingDistributionPoint
			if rest, err := asn1.Unmarshal(x.Value, &idp); err != nil || len(rest) > 0 {
				return fmt.Errorf("the CRL's issuing distribution point does not parse: %v", err)
			}
			if idp.OnlyCACerts || idp.OnlyAttributeCerts || idp.OnlySomeReasons.BitLength > 0 {
				return errors.New("the CRL covers only some certificates or reasons")
			}
			named := false
			for _, n := range idp.DistributionPoint.FullName {
				named = named || n.Class == asn1.ClassContextSpecific && n.Tag == 6 && string(n.Bytes) == src
			}
			if !named {
				return errors.New("the CRL is another shard of the CA's, not the one the certificate names")
			}
		}
	}
	return nil
}

// path is the CA certificates above cert, up to a root.
func (f *Fetcher) path(cert *x509.Certificate, chains [][]*x509.Certificate, now time.Time) ([]*x509.Certificate, error) {
	err := errors.New("no certificate chain on file")
	for _, chain := range chains {
		pool := x509.NewCertPool()
		for _, c := range chain {
			pool.AddCert(c)
		}
		paths, verr := cert.Verify(x509.VerifyOptions{Roots: f.Roots, Intermediates: pool, CurrentTime: now,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
		if verr != nil {
			err = verr
			continue
		}
		for _, p := range paths {
			if len(p) > 1 {
				return p[1:], nil
			}
		}
	}
	return nil, err
}

func (f *Fetcher) get(ctx context.Context, src string) ([]byte, error) {
	if b, ok := f.read[src]; ok {
		return b, nil
	}
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
	if err != nil {
		return nil, err
	}
	client := http.Client{}
	if f.HTTP != nil {
		client = *f.HTTP
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", src, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxCRLBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", src, err)
	}
	if len(b) > maxCRLBytes {
		return nil, fmt.Errorf("%s: more than %d bytes", src, maxCRLBytes)
	}
	if f.read == nil {
		f.read = map[string][]byte{}
	}
	f.read[src] = b
	return b, nil
}

// DomainDir is the directory holding every record for domain.
func DomainDir(root, domain string) string { return filepath.Join(root, TopDir, domain) }

// Store files ev for domain unless it is on file already, and returns the record's
// directory and whether it wrote it. The record is written to a temporary directory and
// renamed into place, so a crash never leaves part of one.
func Store(root, domain string, ev *Evidence, source string, now time.Time) (dir string, wrote bool, err error) {
	parent := filepath.Join(DomainDir(root, domain), ev.CertSHA256)
	dir = filepath.Join(parent, ev.CRLSHA256)
	if _, err := os.Lstat(dir); err == nil {
		return dir, false, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", false, err
	}
	meta, err := json.MarshalIndent(Meta{FirstSeen: now.UTC(), Source: source}, "", "  ")
	if err != nil {
		return "", false, err
	}
	var chain bytes.Buffer
	for _, c := range ev.Chain {
		if err := pem.Encode(&chain, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}); err != nil {
			return "", false, err
		}
	}
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return "", false, err
	}
	tmp, err := os.MkdirTemp(parent, ".incoming-")
	if err != nil {
		return "", false, err
	}
	defer os.RemoveAll(tmp)
	for name, b := range map[string][]byte{CertName: ev.Cert.Raw, ChainName: chain.Bytes(), CRLName: ev.CRL, MetaName: append(meta, '\n')} {
		if err := os.WriteFile(filepath.Join(tmp, name), b, 0o644); err != nil {
			return "", false, err
		}
	}
	if err := os.Rename(tmp, dir); err != nil {
		return "", false, err
	}
	return dir, true, nil
}

// Entry is one record, re-derived from its bytes.
type Entry struct {
	Dir string
	Summary
	FirstSeen time.Time
	Source    string
	// Timestamps names the files in timestamps/, oldest first.
	Timestamps []string
	// Cert is the certificate.
	Cert *x509.Certificate
}

// Load re-checks every record for domain: its directories are the SHA-256 of its
// certificate and of its CRL, the CRL shows the revocation (Read), and every timestamp
// is a Sigstore bundle over the CRL. A record that fails any of these has been changed
// since it was written: it is left out of entries and returned in bad.
func Load(root, domain string) (entries []Entry, bad []*cthistory.RecordError, err error) {
	base := DomainDir(root, domain)
	certs, err := subdirs(base)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	for _, c := range certs {
		crls, err := subdirs(filepath.Join(base, c))
		if err != nil {
			return nil, nil, err
		}
		for _, l := range crls {
			dir := filepath.Join(base, c, l)
			e, err := loadOne(dir)
			if err != nil {
				bad = append(bad, &cthistory.RecordError{Dir: dir, Err: err})
				continue
			}
			entries = append(entries, *e)
		}
	}
	return entries, bad, nil
}

// subdirs names dir's directories, in order, without the ones a write left unfinished.
func subdirs(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	var out []string
	for _, e := range ents {
		if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			out = append(out, e.Name())
		}
	}
	return out, err
}

func loadOne(dir string) (*Entry, error) {
	files := map[string][]byte{}
	for _, n := range []string{CertName, ChainName, CRLName, MetaName} {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			return nil, err
		}
		files[n] = b
	}
	cert, err := x509.ParseCertificate(files[CertName])
	if err != nil {
		return nil, fmt.Errorf("%s: %w", CertName, err)
	}
	chain, err := ParseChain(files[ChainName])
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ChainName, err)
	}
	ev, err := Read(cert, chain, files[CRLName])
	if err != nil {
		return nil, err
	}
	if filepath.Base(dir) != ev.CRLSHA256 || filepath.Base(filepath.Dir(dir)) != ev.CertSHA256 {
		return nil, fmt.Errorf("holds certificate %s and CRL %s", ev.CertSHA256, ev.CRLSHA256)
	}
	var m Meta
	if err := json.Unmarshal(files[MetaName], &m); err != nil {
		return nil, fmt.Errorf("%s: %w", MetaName, err)
	}
	if m.FirstSeen.IsZero() {
		return nil, fmt.Errorf("%s: no first_seen", MetaName)
	}
	e := &Entry{Dir: dir, Summary: ev.Summary, FirstSeen: m.FirstSeen.UTC(), Source: m.Source, Cert: cert}
	names, err := filepath.Glob(filepath.Join(dir, TimestampDir, "[0-9]*"+archive.TimestampSuffix))
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	for _, p := range names {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		if err := stamp.Check(b, files[CRLName]); err != nil {
			return nil, fmt.Errorf("%s/%s: %w", TimestampDir, filepath.Base(p), err)
		}
		e.Timestamps = append(e.Timestamps, filepath.Base(p))
	}
	return e, nil
}

// ParseChain parses the certificates of a PEM file, in order.
func ParseChain(b []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for {
		var block *pem.Block
		if block, b = pem.Decode(b); block == nil {
			return out, nil
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
}

// index lists every record for one domain, so a reader that can fetch files by path
// but cannot list directories finds them all. Nothing in it is evidence.
type index struct {
	Version int           `json:"version"`
	Domain  string        `json:"domain"`
	Records []indexRecord `json:"records"`
}

type indexRecord struct {
	Summary
	FirstSeen  time.Time `json:"first_seen"`
	Source     string    `json:"source"`
	Timestamps []string  `json:"timestamps,omitempty"`
	// Problem is set on a record that no longer checks: it is listed as it last was, and
	// the record itself does not match it.
	Problem string `json:"problem,omitempty"`
}

// WriteIndex rewrites the domain's index.json when it differs from what the records on
// file say, and reports whether it did. A record that does not load keeps the listing it
// had, with Problem set, as in cthistory.BuildIndex: a damaged file must not hide a
// revocation from a reader of the index, least of all once the certificate has expired
// and the CRL cannot be read again. One whose directory is gone is not listed.
func WriteIndex(root, domain string) (changed bool, err error) {
	entries, bad, err := Load(root, domain)
	if err != nil {
		return false, err
	}
	dst := filepath.Join(DomainDir(root, domain), IndexName)
	old, err := os.ReadFile(dst)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	if len(entries)+len(bad) == 0 && old == nil {
		return false, nil // nothing filed, nothing listed
	}
	idx := index{Version: 1, Domain: domain, Records: []indexRecord{}}
	for _, e := range entries {
		idx.Records = append(idx.Records, indexRecord{Summary: e.Summary, FirstSeen: e.FirstSeen, Source: e.Source, Timestamps: e.Timestamps})
	}
	if len(bad) > 0 {
		var was index
		if old != nil {
			if err := json.Unmarshal(old, &was); err != nil {
				// Rewriting it would lose the listings only it still has.
				return false, fmt.Errorf("%s: %w", dst, err)
			}
		}
		last := map[string]indexRecord{}
		for _, r := range was.Records {
			last[filepath.Join(r.CertSHA256, r.CRLSHA256)] = r
		}
		for _, b := range bad {
			key := filepath.Join(filepath.Base(filepath.Dir(b.Dir)), filepath.Base(b.Dir))
			if r, ok := last[key]; ok {
				// Relative to the record: the index does not depend on where it is checked out.
				r.Problem = strings.ReplaceAll(b.Err.Error(), b.Dir+string(filepath.Separator), "")
				idx.Records = append(idx.Records, r)
			}
		}
		sort.Slice(idx.Records, func(i, j int) bool {
			a, b := idx.Records[i], idx.Records[j]
			if a.CertSHA256 != b.CertSHA256 {
				return a.CertSHA256 < b.CertSHA256
			}
			return a.CRLSHA256 < b.CRLSHA256
		})
	}
	b, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return false, err
	}
	b = append(b, '\n')
	if bytes.Equal(old, b) {
		return false, nil
	}
	tmp := filepath.Join(filepath.Dir(dst), ".incoming-"+IndexName)
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return false, err
	}
	return true, os.Rename(tmp, dst)
}
