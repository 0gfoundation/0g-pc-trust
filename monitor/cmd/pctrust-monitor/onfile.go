package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/0gfoundation/0g-pc-trust/monitor/internal/archive"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/bundle"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/ct"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/cthistory"
)

// onFile is every certificate on file for a domain, as issuances ct.Classify takes.
type onFile struct {
	iss []ct.Issuance
	// precert and firstSeen are by cert_sha256: what an Issuance has no field for.
	precert   map[string]bool
	firstSeen map[string]time.Time
	// records and archiveOnly count where the certificates came from.
	records, archiveOnly int
	// entries and broken are cthistory.Load's, for reportLoad.
	entries []cthistory.Entry
	broken  []*cthistory.RecordError
}

// loadOnFile lists every certificate on file for domain: each record of the
// Certificate Transparency history under root that loads, and each leaf archived
// with a bundle that the history does not hold (one archived before the history
// began, and expired since). Expired or not, since what is on file is what lets a
// time in the past be checked. A history record that does not load is left out and
// returned in broken; err is for what keeps the list from being made at all.
func loadOnFile(root, domain string, archived []archive.Entry) (*onFile, error) {
	entries, broken, err := cthistory.Load(root, domain)
	if err != nil {
		return nil, fmt.Errorf("ct-history: %w", err)
	}
	f := &onFile{precert: map[string]bool{}, firstSeen: map[string]time.Time{}, entries: entries, broken: broken}
	for _, e := range entries {
		s := e.Summary
		is := ct.Issuance{
			ID:           "ct-history",
			TBSSHA256:    s.TBSSHA256,
			CertSHA256:   s.CertSHA256,
			PubkeySHA256: s.SPKISHA256,
			DNSNames:     s.DNSNames,
			NotBefore:    s.NotBefore,
			NotAfter:     s.NotAfter,
		}
		is.Issuer.Name = s.Issuer
		is.Issuer.FriendlyName = organization(s.Issuer)
		f.iss = append(f.iss, is)
		f.precert[s.CertSHA256] = s.Precert
		f.firstSeen[s.CertSHA256] = e.FirstSeen
		f.records++
	}
	// An archived leaf whose history record did not load is listed from the
	// archive, which checked it: the broken record fails the run on its own.
	listed := map[string]bool{}
	for _, is := range f.iss {
		listed[is.CertSHA256] = true
	}
	for _, e := range archived {
		sha := e.Summary.CertSHA256
		if listed[sha] {
			continue
		}
		listed[sha] = true
		leaf, tbs, err := archivedLeaf(e, domain)
		if err != nil {
			return nil, err
		}
		is := ct.Issuance{
			ID:           "archive",
			TBSSHA256:    tbs,
			CertSHA256:   sha,
			PubkeySHA256: e.Summary.SPKISHA256,
			DNSNames:     e.Summary.DNSNames,
			NotBefore:    e.Summary.NotBefore,
			NotAfter:     e.Summary.NotAfter,
		}
		is.Issuer.Name = e.Summary.Issuer
		if o := leaf.Issuer.Organization; len(o) > 0 {
			is.Issuer.FriendlyName = o[0]
		}
		f.iss = append(f.iss, is)
		f.archiveOnly++
	}
	return f, nil
}

// archivedLeaf is the leaf certificate archived with a bundle, and its tbs_sha256.
func archivedLeaf(e archive.Entry, domain string) (leaf *x509.Certificate, tbs string, err error) {
	p := filepath.Join(e.Dir, "bundle", bundle.CertName(domain))
	pemChain, err := os.ReadFile(p)
	if err != nil {
		return nil, "", err
	}
	if leaf, err = bundle.LeafCertificate(pemChain); err != nil {
		return nil, "", fmt.Errorf("%s: %w", p, err)
	}
	if sum := sha256.Sum256(leaf.Raw); hex.EncodeToString(sum[:]) != e.Summary.CertSHA256 {
		return nil, "", fmt.Errorf("%s: the leaf's SHA-256 is %x, the archive files it under %s", p, sum, e.Summary.CertSHA256)
	}
	if tbs, err = cthistory.TBSSHA256(leaf.Raw); err != nil {
		return nil, "", fmt.Errorf("%s: %w", p, err)
	}
	return leaf, tbs, nil
}

// markRevoked marks the issuances that a report in paths lists as revoked. What is on
// file does not say so, and Cert Spotter does only until a certificate expires, so the
// reports are the live check's (ctcheck -json) and an earlier one of this list. An
// issuance is matched by its tbs_sha256 too: one may list the certificate and the
// other its precertificate.
func (f *onFile) markRevoked(paths []string) error {
	revoked := map[string]*ct.Revocation{}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		var listed []ct.Issuance
		if err := json.Unmarshal(b, &listed); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		for _, is := range listed {
			if !is.Revoked {
				continue
			}
			for _, k := range []string{"cert:" + is.CertSHA256, "tbs:" + is.TBSSHA256} {
				// The first report that knows when; a compromised key over that.
				rv := is.Revocation
				if rv == nil {
					rv = &ct.Revocation{}
				}
				if was := revoked[k]; was == nil || was.Time == "" && rv.Time != "" || rv.Reason == ct.ReasonKeyCompromise {
					revoked[k] = rv
				}
			}
		}
	}
	for i, is := range f.iss {
		rv := revoked["cert:"+is.CertSHA256]
		if is.TBSSHA256 != "" {
			if same := revoked["tbs:"+is.TBSSHA256]; rv == nil || same != nil && same.Reason == ct.ReasonKeyCompromise {
				rv = same
			}
		}
		f.iss[i].Revoked, f.iss[i].Revocation = rv != nil, rv
	}
	return nil
}

// annotate sets what only the files say on each result, ahead of
// ct.OnePerIssuance.
func (f *onFile) annotate(rs []ct.Result) {
	for i := range rs {
		rs[i].Precert = f.precert[rs[i].CertSHA256]
		if t, ok := f.firstSeen[rs[i].CertSHA256]; ok {
			rs[i].FirstSeen = &t
		}
	}
}

// organization is the first O= value of a distinguished name as
// pkix.Name.String() renders it (RFC 2253: comma-separated, last RDN first,
// multi-valued RDNs joined by '+', special characters behind a backslash),
// or "" if it has none. Issuers name the CA's organization there, which is what
// Cert Spotter shows as the issuer's friendly name.
func organization(dn string) string {
	var attrs []string
	var cur strings.Builder
	for i := 0; i < len(dn); i++ {
		c := dn[i]
		switch {
		case c == '\\' && i+1 < len(dn):
			cur.WriteByte(c)
			cur.WriteByte(dn[i+1])
			i++
		case c == ',' || c == '+':
			attrs = append(attrs, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	attrs = append(attrs, cur.String())
	// RFC 2253 lists the RDNs last first; the first O= in certificate order is the
	// last one here.
	for i := len(attrs) - 1; i >= 0; i-- {
		k, v, ok := strings.Cut(attrs[i], "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "O") {
			return unescapeDN(v)
		}
	}
	return ""
}

// unescapeDN undoes pkix's escaping, a backslash before the character it escapes.
// (RFC 2253 also allows a backslash before two hex digits; pkix never writes one.)
func unescapeDN(v string) string {
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		if v[i] == '\\' && i+1 < len(v) {
			i++
		}
		b.WriteByte(v[i])
	}
	return b.String()
}
