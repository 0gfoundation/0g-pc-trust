package ct

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

// Status of one certificate.
type Status string

const (
	// Archived: its certificate, or its public key, is in a verified evidence
	// bundle in the archive.
	Archived Status = "archived"
	// Known: listed in the known-certificates file with a reason, e.g. the
	// non-TEE failover target. Shown publicly; does not fail the check.
	Known Status = "known"
	// WildcardGap: a wildcard certificate covering the domain. A documented gap
	// (docs/trust-model.md, "Known gaps"); reported, does not fail the check.
	WildcardGap Status = "wildcard_gap"
	// PreArchive: issued before archiving began, so no bundle can exist for it.
	PreArchive Status = "pre_archive"
	// Unexplained: none of the above. This is the alert.
	Unexplained Status = "unexplained"
)

// KnownCert is an entry in the known-certificates file.
type KnownCert struct {
	CertSHA256 string `json:"cert_sha256,omitempty"`
	SPKISHA256 string `json:"spki_sha256,omitempty"`
	Label      string `json:"label"`
	Note       string `json:"note"`
}

// KnownFile is the known-certificates file kept in the records repository.
type KnownFile struct {
	Certs []KnownCert `json:"certs"`
}

// LoadKnown reads a known-certificates file. A missing path means no entries.
func LoadKnown(path string) ([]KnownCert, error) {
	if path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f KnownFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for i, k := range f.Certs {
		if (k.CertSHA256 == "") == (k.SPKISHA256 == "") || k.Label == "" {
			return nil, fmt.Errorf("%s: entry %d needs exactly one of cert_sha256 / spki_sha256, and a label", path, i)
		}
	}
	return f.Certs, nil
}

// Index is what the archive holds, by certificate and by public key.
type Index struct {
	Certs map[string]bool
	SPKIs map[string]bool
}

// Result is the classification of one issuance.
type Result struct {
	Issuance
	Status Status `json:"status"`
	Reason string `json:"reason,omitempty"`
}

// Classify sorts every issuance. since is when archiving began.
func Classify(domain string, iss []Issuance, idx Index, known []KnownCert, since time.Time) []Result {
	out := make([]Result, 0, len(iss))
	for _, is := range iss {
		r := Result{Issuance: is}
		switch {
		case idx.Certs[is.CertSHA256]:
			r.Status = Archived
		case idx.SPKIs[is.PubkeySHA256]:
			r.Status, r.Reason = Archived, "same public key as an archived bundle"
		case knownLabel(is, known) != "":
			r.Status, r.Reason = Known, knownLabel(is, known)
		case !coversExactly(is.DNSNames, domain):
			r.Status, r.Reason = WildcardGap, strings.Join(is.DNSNames, ", ")
		case is.NotBefore.Before(since):
			r.Status = PreArchive
		default:
			r.Status = Unexplained
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NotBefore.After(out[j].NotBefore) })
	return out
}

func knownLabel(is Issuance, known []KnownCert) string {
	for _, k := range known {
		if (k.CertSHA256 != "" && strings.EqualFold(k.CertSHA256, is.CertSHA256)) ||
			(k.SPKISHA256 != "" && strings.EqualFold(k.SPKISHA256, is.PubkeySHA256)) {
			return k.Label
		}
	}
	return ""
}

// coversExactly reports whether the certificate names the domain itself, rather
// than covering it only through a wildcard.
func coversExactly(names []string, domain string) bool {
	for _, n := range names {
		if strings.EqualFold(n, domain) {
			return true
		}
	}
	return false
}

// Failing returns the results that should raise an alert.
func Failing(rs []Result) []Result {
	var f []Result
	for _, r := range rs {
		if r.Status == Unexplained {
			f = append(f, r)
		}
	}
	return f
}
