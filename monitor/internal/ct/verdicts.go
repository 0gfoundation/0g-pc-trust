package ct

import (
	"encoding/json"
	"fmt"
	"os"
)

// Statuses that replace BundleUnverified once pcverify's verdicts are applied
// (ApplyVerdicts). A bundle on file then counts only as far as its quote verifies.
const (
	// Attested: pcverify verified a bundle for the certificate, or for another
	// certificate with the same public key: Intel's signature, the binding to the
	// certificate, and approved code and OS image.
	Attested Status = "attested"
	// BundleFailed: the bundles on file do not verify. A bundle anyone could have
	// filed explains nothing, so this fails the check like Unexplained.
	BundleFailed Status = "bundle_failed"
	// BundleIncomplete: pcverify could not finish (an unsupported quote, a source it
	// could not read). Reported as a warning; it does not fail the check, so that a
	// passing outage does not raise an alert.
	BundleIncomplete Status = "bundle_incomplete"
)

// Verdicts is pcverify's conclusion for each archived certificate, by cert_sha256:
// attested, attestation_failed, attestation_incomplete or no_record.
type Verdicts map[string]string

// LoadVerdicts reads the report of `pcverify cert -all -json`.
func LoadVerdicts(path string) (Verdicts, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Certificates []struct {
			CertSHA256 string `json:"cert_sha256"`
			Status     string `json:"status"`
		} `json:"certificates"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	v := Verdicts{}
	for _, c := range doc.Certificates {
		if c.CertSHA256 == "" || c.Status == "" {
			return nil, fmt.Errorf("%s: a certificate without cert_sha256 or status", path)
		}
		v[c.CertSHA256] = c.Status
	}
	return v, nil
}

// ApplyVerdicts replaces every BundleUnverified result with what pcverify concluded
// about the bundles behind it. A certificate matched by its public key alone takes
// the best verdict among the archived certificates with that key: obtaining a
// certificate for a key takes its private key, so an attested certificate shows the
// key was held by an approved CVM. Other results are returned unchanged.
func ApplyVerdicts(rs []Result, idx Index, v Verdicts) []Result {
	out := make([]Result, len(rs))
	for i, r := range rs {
		out[i] = r
		if r.Status != BundleUnverified {
			continue
		}
		if s, ok := v[r.CertSHA256]; ok {
			out[i].Status, out[i].Reason = fromVerdict(s), "pcverify: "+s
			continue
		}
		best, from := Status(""), ""
		for _, c := range idx.SPKICerts[r.PubkeySHA256] {
			if s, ok := v[c]; ok && rank(fromVerdict(s)) > rank(best) {
				best, from = fromVerdict(s), c
			}
		}
		if best == "" {
			out[i].Status, out[i].Reason = BundleIncomplete, "pcverify reported nothing for its bundles"
			continue
		}
		out[i].Status, out[i].Reason = best, fmt.Sprintf("pcverify: %s for %.16s…, same public key", v[from], from)
	}
	return out
}

func fromVerdict(s string) Status {
	switch s {
	case "attested":
		return Attested
	case "attestation_failed", "no_record":
		return BundleFailed
	default: // attestation_incomplete, or a status this version does not know
		return BundleIncomplete
	}
}

func rank(s Status) int {
	switch s {
	case Attested:
		return 3
	case BundleIncomplete:
		return 2
	case BundleFailed:
		return 1
	}
	return 0
}

// Warnings returns the results to report without failing the check.
func Warnings(rs []Result) []Result {
	var w []Result
	for _, r := range rs {
		if r.Status == BundleIncomplete {
			w = append(w, r)
		}
	}
	return w
}
