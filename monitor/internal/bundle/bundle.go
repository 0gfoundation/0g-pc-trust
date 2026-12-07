// Package bundle checks a dstack-ingress evidence bundle, the files a gateway CVM
// serves under /evidences/:
//
//   - sha256sum.txt, the manifest: SHA-256 of every other bundle file except the
//     quote;
//   - quote.json, a TDX quote whose report_data is SHA-256(sha256sum.txt) followed
//     by 32 zero bytes;
//   - cert-<domain>.pem, the certificate chain the CVM serves, leaf first;
//   - acme-account.json, the ACME account the CVM used.
//
// Verify checks integrity and binding only: every manifest entry is present and
// matches its digest, and the quote's report_data commits to the manifest. It does
// NOT verify the quote's signature (DCAP) or the measurements in it. Those checks,
// and the registry lookups that follow, belong to `pcverify cert` and the SDKs.
// The archive's job is to keep the bytes; a bundle that passes here is worth
// keeping, not yet trusted.
//
// The manifest rules mirror client/evidence in 0g-pc-e2ee (manifest.go).
package bundle

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
)

// File names in a dstack-ingress bundle.
const (
	ManifestName = "sha256sum.txt"
	QuoteName    = "quote.json"
	AccountName  = "acme-account.json"
)

// CertName is the bundle entry holding the certificate chain served for domain.
func CertName(domain string) string { return "cert-" + domain + ".pem" }

// Entry is one manifest line.
type Entry struct {
	Name   string
	Digest [sha256.Size]byte
}

// ParseManifest decodes sha256sum.txt. It accepts the two coreutils output
// modes ("<hex>  <name>" and "<hex> *<name>") and rejects anything else,
// including escaped names, names that are not plain basenames, and duplicates.
// Names become URL path segments when fetching, so a bundle must not be able to
// point a fetch outside /evidences/.
func ParseManifest(b []byte) ([]Entry, error) {
	var entries []Entry
	seen := map[string]bool{}
	for i, line := range strings.Split(string(b), "\n") {
		n := i + 1
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if strings.HasPrefix(line, `\`) {
			return nil, fmt.Errorf("%s line %d: escaped filename", ManifestName, n)
		}
		hexDigest, rest, ok := strings.Cut(line, " ")
		if !ok {
			return nil, fmt.Errorf("%s line %d: not a sha256sum line", ManifestName, n)
		}
		name, ok := strings.CutPrefix(rest, " ")
		if !ok {
			if name, ok = strings.CutPrefix(rest, "*"); !ok {
				return nil, fmt.Errorf("%s line %d: bad separator", ManifestName, n)
			}
		}
		raw, err := hex.DecodeString(hexDigest)
		if err != nil || len(raw) != sha256.Size {
			return nil, fmt.Errorf("%s line %d: %q is not a SHA-256 digest", ManifestName, n, hexDigest)
		}
		if err := CheckBasename(name); err != nil {
			return nil, fmt.Errorf("%s line %d: %w", ManifestName, n, err)
		}
		if seen[name] {
			return nil, fmt.Errorf("%s: duplicate entry for %q", ManifestName, name)
		}
		seen[name] = true
		e := Entry{Name: name}
		copy(e.Digest[:], raw)
		entries = append(entries, e)
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("%s: no entries", ManifestName)
	}
	return entries, nil
}

// CheckBasename rejects any name that is not a single plain path component.
func CheckBasename(name string) error {
	switch {
	case name == "":
		return errors.New("empty filename")
	case strings.ContainsAny(name, "/\\"):
		return fmt.Errorf("filename %q contains a path separator", name)
	case name == "." || name == "..":
		return fmt.Errorf("filename %q is not a plain basename", name)
	case strings.HasPrefix(name, "-"), strings.HasPrefix(name, "."):
		return fmt.Errorf("filename %q starts with %q", name, name[:1])
	}
	return nil
}

// Summary describes a bundle that passed Verify.
type Summary struct {
	Platform       string    `json:"platform"`
	Domain         string    `json:"domain"`
	CertSHA256     string    `json:"cert_sha256"` // SHA-256 of the leaf certificate (DER)
	SPKISHA256     string    `json:"spki_sha256"` // SHA-256 of the leaf's SubjectPublicKeyInfo (DER)
	ManifestSHA256 string    `json:"manifest_sha256"`
	QuoteSHA256    string    `json:"quote_sha256"` // SHA-256 of quote.json as served; names the bundle
	DNSNames       []string  `json:"dns_names"`
	Issuer         string    `json:"issuer"`
	NotBefore      time.Time `json:"not_before"`
	NotAfter       time.Time `json:"not_after"`
}

// Verify checks a bundle's internal consistency: every file the manifest names
// matches its digest, the quote's report_data field holds the manifest digest,
// and the leaf certificate names domain. files maps bundle file names to their
// bytes; files the manifest does not name are ignored, except the quote.
//
// It does NOT check the quote's signature or measurements, or the certificate's
// chain. Anyone can build a bundle that passes, for any certificate: a quote is
// only bytes until its DCAP signature and its measurements are verified (by
// pcverify cert). Passing Verify proves nothing about where a certificate came
// from.
func Verify(domain string, files map[string][]byte) (*Summary, error) {
	manifest, ok := files[ManifestName]
	if !ok {
		return nil, fmt.Errorf("missing %s", ManifestName)
	}
	entries, err := ParseManifest(manifest)
	if err != nil {
		return nil, err
	}
	named := map[string]bool{}
	for _, e := range entries {
		named[e.Name] = true
		b, ok := files[e.Name]
		if !ok {
			return nil, fmt.Errorf("missing %s, named in %s", e.Name, ManifestName)
		}
		if got := sha256.Sum256(b); got != e.Digest {
			return nil, fmt.Errorf("%s: digest %x, manifest says %x", e.Name, got, e.Digest)
		}
	}
	certName := CertName(domain)
	if !named[certName] {
		return nil, fmt.Errorf("%s does not name %s", ManifestName, certName)
	}

	quote := files[QuoteName]
	rd, err := QuoteReportData(quote)
	if err != nil {
		return nil, err
	}
	want := sha256.Sum256(manifest)
	if !bytes.Equal(rd[:32], want[:]) {
		return nil, fmt.Errorf("quote report_data binds %x, manifest digest is %x", rd[:32], want)
	}
	if !bytes.Equal(rd[32:], make([]byte, 32)) {
		return nil, errors.New("quote report_data padding is not zero: not a cert-binding quote")
	}

	leaf, err := LeafCertificate(files[certName])
	if err != nil {
		return nil, fmt.Errorf("%s: %w", certName, err)
	}
	if err := leaf.VerifyHostname(domain); err != nil {
		return nil, fmt.Errorf("%s: %w", certName, err)
	}
	certSum := sha256.Sum256(leaf.Raw)
	spkiSum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	quoteSum := sha256.Sum256(quote)
	return &Summary{
		Platform:       "dstack",
		Domain:         domain,
		CertSHA256:     hex.EncodeToString(certSum[:]),
		SPKISHA256:     hex.EncodeToString(spkiSum[:]),
		ManifestSHA256: hex.EncodeToString(want[:]),
		QuoteSHA256:    hex.EncodeToString(quoteSum[:]),
		DNSNames:       leaf.DNSNames,
		Issuer:         leaf.Issuer.String(),
		NotBefore:      leaf.NotBefore.UTC(),
		NotAfter:       leaf.NotAfter.UTC(),
	}, nil
}

// QuoteReportData returns the report_data inside the raw TDX quote carried by
// quote.json (dstack's GetQuote reply: {"quote": "<hex>", "report_data": ...}).
// It is read from the quote bytes, not from the JSON's own report_data field,
// which is only cross-checked. The quote's signature is not verified here.
func QuoteReportData(quoteJSON []byte) ([]byte, error) {
	if quoteJSON == nil {
		return nil, fmt.Errorf("missing %s", QuoteName)
	}
	var q struct {
		Quote      string `json:"quote"`
		ReportData string `json:"report_data"`
	}
	if err := json.Unmarshal(quoteJSON, &q); err != nil {
		return nil, fmt.Errorf("%s: %w", QuoteName, err)
	}
	raw, err := hex.DecodeString(strings.TrimPrefix(q.Quote, "0x"))
	if err != nil {
		return nil, fmt.Errorf("%s: quote is not hex: %w", QuoteName, err)
	}
	rd, err := reportDataFromQuote(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", QuoteName, err)
	}
	if q.ReportData != "" {
		claimed, err := hex.DecodeString(strings.TrimPrefix(q.ReportData, "0x"))
		if err != nil || !bytes.Equal(claimed, rd) {
			return nil, fmt.Errorf("%s: report_data field does not match the quote", QuoteName)
		}
	}
	return rd, nil
}

// TDX quote layout (Intel TDX DCAP Quote Generation Library and Quote
// Verification Library, quote formats v4 and v5): a 48-byte header, then for v5
// a 2-byte body type and 4-byte body size, then the TD report body, in which
// report_data occupies bytes 520..584.
const (
	quoteHeaderLen     = 48
	quoteV5BodyPrefix  = 6
	reportDataInBody   = 520
	reportDataLen      = 64
	teeTypeTDX         = 0x81
	quoteVersionOffset = 0
	teeTypeOffset      = 4
)

func reportDataFromQuote(q []byte) ([]byte, error) {
	if len(q) < quoteHeaderLen {
		return nil, errors.New("quote too short")
	}
	version := binary.LittleEndian.Uint16(q[quoteVersionOffset:])
	if tee := binary.LittleEndian.Uint32(q[teeTypeOffset:]); tee != teeTypeTDX {
		return nil, fmt.Errorf("quote TEE type 0x%x, want TDX (0x%x)", tee, teeTypeTDX)
	}
	body := quoteHeaderLen
	switch version {
	case 4:
	case 5:
		body += quoteV5BodyPrefix
	default:
		return nil, fmt.Errorf("unsupported quote version %d", version)
	}
	start := body + reportDataInBody
	if len(q) < start+reportDataLen {
		return nil, errors.New("quote too short for report_data")
	}
	return append([]byte(nil), q[start:start+reportDataLen]...), nil
}

// LeafCertificate parses the first certificate in a PEM chain.
func LeafCertificate(chain []byte) (*x509.Certificate, error) {
	for rest := chain; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return nil, errors.New("no certificate in PEM data")
		}
		if block.Type == "CERTIFICATE" {
			return x509.ParseCertificate(block.Bytes)
		}
	}
}
