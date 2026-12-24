package ct

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

// Statuses that replace BundleUnverified once pcverify's verdicts are applied
// (ApplyVerdicts). A bundle on file then counts only as far as its quote verifies.
const (
	// Attested: pcverify verified a bundle for the certificate, or for another
	// certificate with the same public key: Intel's signature, the binding to the
	// certificate, and approved code and OS image.
	Attested Status = "attested"
	// Revoked: as Attested, and its CA has since revoked the certificate, as happens
	// when the release it ran is retired (0g-pc-e2ee GATEWAY-EVIDENCE.md §6.4). Ours,
	// and dealt with: it does not fail the check. The revocation is pcverify's word or
	// Cert Spotter's, but a bundle has to verify by pcverify: whoever hijacks the domain can revoke the
	// certificate they obtained, and that must not silence the alert about it.
	// Revoked for a reason other than ReasonRoutine, it is also a warning (Warnings).
	Revoked Status = "revoked"
	// KeyCompromised: the CA revoked the certificate, or another with the same public
	// key, because its private key was reported compromised (ReasonKeyCompromise). The
	// key is supposed never to leave a CVM, and most browsers go on accepting the
	// certificate, so this fails the check, though its bundles may well verify.
	KeyCompromised Status = "key_compromised"
	// BundleFailed: the bundles on file do not verify, whether or not the CA has
	// revoked the certificate. A bundle anyone could have filed explains nothing, so
	// this fails the check like Unexplained.
	BundleFailed Status = "bundle_failed"
	// BundleIncomplete: pcverify could not finish (an unsupported quote, a source it
	// could not read), whether or not the CA has revoked the certificate. Reported as a
	// warning; it does not fail the check, so that a passing outage does not raise an
	// alert.
	BundleIncomplete Status = "bundle_incomplete"
)

// The RFC 5280 CRLReason names, as pcverify reports them, that are told apart.
const (
	// ReasonRoutine is what 0g-pc-e2ee's certrevoke revokes with, and the only reason
	// that is expected.
	ReasonRoutine = "cessationOfOperation"
	// ReasonKeyCompromise says that someone else may hold the private key.
	ReasonKeyCompromise = "keyCompromise"
)

// Verdict is pcverify's conclusion for one archived certificate.
type Verdict struct {
	// Status is attested, revoked, attestation_failed, attestation_incomplete or
	// no_record.
	Status string
	// Revoked: its CA's CRL lists it, whatever Status says; RevokedAt (RFC 3339) and
	// RevocationReason are the CRL's, the reason "unspecified" when it gives none.
	Revoked                     bool
	RevokedAt, RevocationReason string
	// passes: a bundle verifies, whatever else Status says: it is also
	// attestation_incomplete when only the CA's CRL could not be read.
	passes bool
	// pcverify is pcverify's own status, when the revocation is Cert Spotter's word.
	pcverify string
}

// Verdicts is pcverify's conclusion for each archived certificate, by cert_sha256.
type Verdicts map[string]Verdict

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
			Records    []struct {
				Outcome string `json:"outcome"`
			} `json:"records"`
			Revocation *struct {
				State     string `json:"state"`
				RevokedAt string `json:"revoked_at"`
				Reason    string `json:"reason"`
			} `json:"revocation"`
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
		vd := Verdict{Status: c.Status, passes: c.Status == "attested" || c.Status == "revoked"}
		for _, rec := range c.Records {
			vd.passes = vd.passes || rec.Outcome == "pass"
		}
		if r := c.Revocation; r != nil && r.State == "revoked" {
			vd.Revoked, vd.RevokedAt, vd.RevocationReason = true, r.RevokedAt, r.Reason
			if vd.RevocationReason == "" {
				vd.RevocationReason = "unspecified"
			}
		}
		v[c.CertSHA256] = vd
	}
	return v, nil
}

// ApplyVerdicts replaces every BundleUnverified result with what pcverify concluded
// about the bundles behind it. A certificate matched by its public key alone takes
// the best verdict among the archived certificates with that key: obtaining a
// certificate for a key takes its private key, so an attested certificate shows the
// key was held by an approved CVM. Other results are returned unchanged.
//
// A result that is the same issuance as an archived certificate (its precertificate:
// idx.TBS) takes that certificate's verdict, whatever others share the key.
//
// A revocation is of one certificate, not of its key, so one with the key of a revoked
// certificate is BundleIncomplete, for someone to look at: what ended the first most
// likely ends it too. Unless it is over already: expired by now, or revoked itself,
// which makes it Revoked if a bundle for its key verifies. A compromise is of the key,
// so it makes every certificate with that key KeyCompromised, archived or not, whatever
// its own verdict.
//
// What is revoked is what pcverify or Cert Spotter (Issuance.Revoked) says is: either
// may read a CA's CRL before the other, or fail to, and only Cert Spotter looks at a
// certificate that is not archived.
func ApplyVerdicts(rs []Result, idx Index, v Verdicts, now time.Time) []Result {
	v = v.withRevocations(rs, idx)
	leaks := v.leaks(rs, idx)
	out := make([]Result, len(rs))
	for i, r := range rs {
		if r.Status == BundleUnverified {
			r = judge(r, idx, v, leaks, now)
		}
		out[i] = r
	}
	return out
}

// revokedByCT is what Cert Spotter says of an issuance that is Revoked, as a Verdict's.
func (is Issuance) revokedByCT() Verdict {
	vd := Verdict{Revoked: true, RevocationReason: "unspecified", pcverify: "not archived"}
	if is.Revocation != nil {
		vd.RevokedAt = is.Revocation.Time
		if is.Revocation.Reason != "" {
			vd.RevocationReason = string(is.Revocation.Reason)
		}
	}
	return vd
}

// withRevocations is v with the revocations Cert Spotter knows of and pcverify does not,
// and with its reason where that is a compromised key.
func (v Verdicts) withRevocations(rs []Result, idx Index) Verdicts {
	byTBS := map[string][]string{}
	for c, tbs := range idx.TBS {
		byTBS[tbs] = append(byTBS[tbs], c)
	}
	out := make(Verdicts, len(v))
	for c, vd := range v {
		out[c] = vd
	}
	for _, r := range rs {
		if !r.Revoked {
			continue
		}
		same := []string{r.CertSHA256}
		if r.TBSSHA256 != "" {
			same = append(same, byTBS[r.TBSSHA256]...)
		}
		is := r.revokedByCT()
		for _, c := range same {
			vd, ok := out[c]
			if !ok || vd.Revoked && (vd.keyCompromised() || !is.keyCompromised()) {
				continue
			}
			is.Status, is.passes, is.pcverify = vd.Status, vd.passes, v[c].Status
			if vd.passes {
				is.Status = "revoked"
			}
			out[c] = is
		}
	}
	return out
}

// leak is a certificate revoked because its key was compromised, and how it is known.
type leak struct{ cert, how string }

// leaks finds one for each public key that has any.
func (v Verdicts) leaks(rs []Result, idx Index) map[string]leak {
	out := map[string]leak{}
	for key, certs := range idx.SPKICerts {
		for _, c := range certs {
			if v[c].keyCompromised() {
				out[key] = leak{c, v[c].revocation()}
			}
		}
	}
	for _, r := range rs {
		if _, ok := out[r.PubkeySHA256]; ok || !r.Revoked || r.Status != BundleUnverified {
			continue
		}
		if is := r.revokedByCT(); is.keyCompromised() {
			out[r.PubkeySHA256] = leak{r.CertSHA256, is.revocation()}
		}
	}
	return out
}

func judge(r Result, idx Index, v Verdicts, leaks map[string]leak, now time.Time) Result {
	// Its own verdict: under its own hash, or under that of the certificate it is the
	// precertificate of.
	own, why := v[r.CertSHA256], ""
	for _, c := range idx.SPKICerts[r.PubkeySHA256] {
		if own.Status == "" && r.TBSSHA256 != "" && idx.TBS[c] == r.TBSSHA256 {
			own, why = v[c], fmt.Sprintf(" for %.16s…, the same certificate", c)
		}
	}
	lk, compromised := leaks[r.PubkeySHA256]
	switch s := own.status(); {
	case own.Status != "" && (s == KeyCompromised || s == BundleFailed || !compromised):
		r.Status, r.Reason, r.revocationReason = s, "pcverify: "+own.String()+why, own.RevocationReason
	case compromised && lk.cert == r.CertSHA256:
		r.Status, r.Reason = KeyCompromised, lk.how+"; same public key as an archived certificate"
	case compromised:
		r.Status, r.Reason = KeyCompromised, fmt.Sprintf("same public key as %.16s…, which is %s", lk.cert, lk.how)
	default:
		r.Status, r.Reason = byKey(r, idx, v, now)
		if r.Status == Revoked && r.Revoked {
			r.revocationReason = r.revokedByCT().RevocationReason
		}
	}
	return r
}

// byKey judges a certificate that is not archived itself by the archived ones with
// its public key, none of which was revoked for a compromised key.
func byKey(r Result, idx Index, v Verdicts, now time.Time) (Status, string) {
	best, from, revoked := Status(""), "", ""
	for _, c := range idx.SPKICerts[r.PubkeySHA256] {
		vd, ok := v[c]
		if !ok {
			continue
		}
		if vd.Revoked {
			revoked = c
		}
		if s := vd.status(); rank(s) > rank(best) {
			best, from = s, c
		}
	}
	expired := !r.NotAfter.IsZero() && r.NotAfter.Before(now)
	switch {
	case best == "":
		return BundleIncomplete, "pcverify reported nothing for its bundles"
	case r.Revoked && rank(best) >= rank(Revoked):
		// Only a bundle that verifies makes the key ours, and the revocation expected.
		return Revoked, fmt.Sprintf("%s; pcverify: %s for %.16s…, same public key", r.revokedByCT().revocation(), v[from], from)
	case revoked != "" && best != BundleFailed && !r.Revoked && !expired:
		return BundleIncomplete, fmt.Sprintf("same public key as %.16s…, which is %s; this certificate is not known to be revoked", revoked, v[revoked].revocation())
	}
	return best, fmt.Sprintf("pcverify: %s for %.16s…, same public key", v[from], from)
}

// String is the verdict as a report shows it.
func (v Verdict) String() string {
	switch {
	case !v.Revoked:
		return v.Status
	case v.pcverify != "":
		return v.pcverify + "; " + v.revocation()
	case v.Status == "revoked":
		return v.revocation()
	}
	return v.Status + ", and " + v.revocation()
}

// revocation is the CA's revocation, for a Verdict that is Revoked.
func (v Verdict) revocation() string {
	s := "revoked by its CA"
	if day, _, ok := strings.Cut(v.RevokedAt, "T"); ok {
		s += " on " + day
	}
	if v.RevocationReason != "" {
		s += " (" + v.RevocationReason + ")"
	}
	if v.pcverify != "" {
		s += ", as Cert Spotter reports"
	}
	return s
}

func (v Verdict) keyCompromised() bool {
	return v.Revoked && v.RevocationReason == ReasonKeyCompromise
}

func (v Verdict) status() Status {
	switch v.Status {
	case "attestation_failed", "no_record":
		// Not ours, as far as anyone can tell: that says more than why it was revoked.
		return BundleFailed
	}
	if v.keyCompromised() {
		return KeyCompromised
	}
	switch v.Status {
	case "attested":
		return Attested
	case "revoked":
		return Revoked
	}
	// attestation_incomplete, or a status this version does not know.
	return BundleIncomplete
}

func rank(s Status) int {
	switch s {
	case Attested:
		return 4
	case Revoked:
		return 3
	case BundleIncomplete:
		return 2
	case BundleFailed:
		return 1
	}
	return 0
}

// Warnings returns the results to report without failing the check: those pcverify
// could not finish, and those revoked for a reason nobody here revokes with.
func Warnings(rs []Result) []Result {
	var w []Result
	for _, r := range rs {
		unexpected := r.Status == Revoked && r.revocationReason != "" && r.revocationReason != ReasonRoutine
		if r.Status == BundleIncomplete || unexpected {
			w = append(w, r)
		}
	}
	return w
}
