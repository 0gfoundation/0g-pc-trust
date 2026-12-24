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
	// BundleUnverified: the archive holds a bundle for its certificate, or for
	// its public key, that passed bundle.Verify. That check does not verify the
	// quote, so anyone who can get a bundle into the archive can produce this
	// status for any certificate: it is not evidence that the certificate came
	// from a CVM. It does not fail the check, so that the check stays usable,
	// and it becomes an attested status only once quotes are verified.
	BundleUnverified Status = "bundle_unverified"
	// Known: listed in the known-certificates file with a label, e.g. the
	// non-TEE failover target or a certificate issued before archiving began.
	// Shown publicly; does not fail the check.
	Known Status = "known"
	// WildcardGap: a wildcard certificate covering the domain. A documented gap
	// (docs/trust-model.md, "Known gaps"); reported, does not fail the check.
	WildcardGap Status = "wildcard_gap"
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

// Index is what the archive holds: the number of bundles per certificate, the
// public keys of those certificates, which archived certificates have each key, and
// each one's tbs_sha256, which it shares with its precertificate.
type Index struct {
	Certs     map[string]int
	SPKIs     map[string]bool
	SPKICerts map[string][]string
	TBS       map[string]string
}

// Result is the classification of one issuance.
type Result struct {
	Issuance
	Status Status `json:"status"`
	Reason string `json:"reason,omitempty"`
	// The rest is set only for a list taken from what is on file (ctcheck
	// -from-history; see OnePerIssuance), never from Cert Spotter's answer.

	// Precert: what is on file for this issuance is only its precertificate, whose
	// SHA-256 is not the fingerprint a browser shows.
	Precert bool `json:"precert,omitempty"`
	// Also: the other certificates on file for the same issuance (its certificate
	// or precertificate).
	Also []string `json:"also,omitempty"`
	// FirstSeen: when the Certificate Transparency history first filed the
	// issuance. Absent for one only the archive holds.
	FirstSeen *time.Time `json:"first_seen,omitempty"`

	// revocationReason is the CA's reason, for a certificate revoked itself: set by
	// ApplyVerdicts, for Warnings. Reason says it in the report.
	revocationReason string
}

// Classify sorts every issuance.
//
// There is deliberately no date cut-off: a certificate's not_before is chosen by
// the CA that issued it, which is the party this check watches, so a back-dated
// certificate would pass one. Certificates issued before archiving began are
// listed by hash in the known-certificates file instead (see Baseline).
func Classify(domain string, iss []Issuance, idx Index, known []KnownCert) []Result {
	out := make([]Result, 0, len(iss))
	for _, is := range iss {
		r := Result{Issuance: is}
		r.CertDER = "" // the report is the same whether or not the DERs were asked for
		switch n := idx.Certs[is.CertSHA256]; {
		case n == 1:
			r.Status = BundleUnverified
		case n > 1:
			r.Status, r.Reason = BundleUnverified, fmt.Sprintf("%d different bundles", n)
		case idx.SPKIs[is.PubkeySHA256]:
			r.Status, r.Reason = BundleUnverified, "same public key as an archived certificate"
		case knownLabel(is, known) != "":
			r.Status, r.Reason = Known, knownLabel(is, known)
		case !coversExactly(is.DNSNames, domain):
			r.Status, r.Reason = WildcardGap, strings.Join(is.DNSNames, ", ")
		default:
			r.Status = Unexplained
		}
		// Whatever explains it. One nothing does stays the alert it is.
		if is.compromised() && r.Status != Unexplained {
			why := string(r.Status)
			if r.Reason != "" {
				why += ": " + r.Reason
			}
			r.Status, r.Reason = KeyCompromised, is.revokedByCT().revocation()+"; "+why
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

// Failing returns the results that should raise an alert: certificates nothing
// explains, and, once verdicts are applied, bundles that do not verify and keys
// reported compromised.
func Failing(rs []Result) []Result {
	var f []Result
	for _, r := range rs {
		if r.Alert() != "" {
			f = append(f, r)
		}
	}
	return f
}

// Alert says what is wrong with a result that fails the check; "" for one that does not.
func (r Result) Alert() string {
	switch r.Status {
	case Unexplained:
		return "unexplained certificate"
	case BundleFailed:
		return "certificate whose bundles do not verify"
	case KeyCompromised:
		return "certificate whose private key is reported compromised (" + r.Reason + ")"
	}
	return ""
}

// BaselineLabel labels the certificates frozen by Baseline.
const BaselineLabel = "issued before archiving began"

// Baseline returns known-certificate entries for every unexplained result. It is
// run once, when archiving begins, and its output is reviewed and committed:
// from then on certificates that predate the archive are recognised by hash, not
// by a date the CA chose.
func Baseline(rs []Result, today string) []KnownCert {
	var out []KnownCert
	for _, r := range rs {
		// Only what nothing explains. A bundle that fails verification is not
		// "issued before archiving began", and labelling it so would silence it.
		if r.Status != Unexplained {
			continue
		}
		out = append(out, KnownCert{
			CertSHA256: r.CertSHA256,
			Label:      BaselineLabel,
			Note: fmt.Sprintf("baseline %s: not_before %s, issuer %s", today,
				r.NotBefore.UTC().Format("2006-01-02"), r.Issuer.FriendlyName),
		})
	}
	return out
}
