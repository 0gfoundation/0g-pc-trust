package ct

import (
	"os"
	"path/filepath"
	"testing"
)

func TestApplyVerdicts(t *testing.T) {
	iss := []Issuance{
		{CertSHA256: "c-ok", PubkeySHA256: "k1", DNSNames: []string{domain}, NotBefore: day("2026-12-08")},
		{CertSHA256: "c-bad", PubkeySHA256: "k2", DNSNames: []string{domain}, NotBefore: day("2026-12-08")},
		{CertSHA256: "c-partial", PubkeySHA256: "k3", DNSNames: []string{domain}, NotBefore: day("2026-12-08")},
		{CertSHA256: "c-gone", PubkeySHA256: "k4", DNSNames: []string{domain}, NotBefore: day("2026-12-08")},
		// Renewed with an archived key: judged by the archived certificate's verdict.
		{CertSHA256: "c-renewed", PubkeySHA256: "k1", DNSNames: []string{domain}, NotBefore: day("2026-12-09")},
		{CertSHA256: "c-renewed-bad", PubkeySHA256: "k2", DNSNames: []string{domain}, NotBefore: day("2026-12-09")},
		{CertSHA256: "c-failover", PubkeySHA256: "k5", DNSNames: []string{domain}, NotBefore: day("2026-12-10")},
		{CertSHA256: "c-rogue", PubkeySHA256: "k6", DNSNames: []string{domain}, NotBefore: day("2026-12-12")},
	}
	idx := Index{
		Certs:     map[string]int{"c-ok": 1, "c-bad": 1, "c-partial": 1, "c-gone": 1},
		SPKIs:     map[string]bool{"k1": true, "k2": true, "k3": true, "k4": true},
		SPKICerts: map[string][]string{"k1": {"c-ok"}, "k2": {"c-bad"}, "k3": {"c-partial"}, "k4": {"c-gone"}},
	}
	known := []KnownCert{{CertSHA256: "c-failover", Label: "failover (non-TEE)"}}
	v := Verdicts{"c-ok": {Status: "attested"}, "c-bad": {Status: "attestation_failed"}, "c-partial": {Status: "attestation_incomplete"}}

	rs := ApplyVerdicts(Classify(domain, iss, idx, known), idx, v, day("2026-12-25"))
	want := map[string]Status{
		"c-ok": Attested, "c-bad": BundleFailed, "c-partial": BundleIncomplete, "c-gone": BundleIncomplete,
		"c-renewed": Attested, "c-renewed-bad": BundleFailed, "c-failover": Known, "c-rogue": Unexplained,
	}
	for _, r := range rs {
		if r.Status != want[r.CertSHA256] {
			t.Errorf("%s: %s (%s), want %s", r.CertSHA256, r.Status, r.Reason, want[r.CertSHA256])
		}
	}
	if f := Failing(rs); len(f) != 3 {
		t.Errorf("failing = %d, want c-bad, c-renewed-bad, c-rogue", len(f))
	}
	if w := Warnings(rs); len(w) != 2 {
		t.Errorf("warnings = %d, want c-partial, c-gone", len(w))
	}
	// A baseline excuses only what nothing explains, never a bundle that fails.
	if base := Baseline(rs, "2026-12-10"); len(base) != 1 || base[0].CertSHA256 != "c-rogue" {
		t.Errorf("baseline = %+v, want only c-rogue", base)
	}
}

// A revoked certificate of ours is reported without an alert; one its evidence does
// not account for raises it, revoked or not.
func TestApplyVerdictsRevoked(t *testing.T) {
	revoked := func(status string) Verdict {
		return Verdict{Status: status, Revoked: true, RevokedAt: "2026-12-24T03:27:18Z", RevocationReason: "cessationOfOperation"}
	}
	v := Verdicts{
		"ours": revoked("revoked"), "failed": revoked("attestation_failed"), "partial": revoked("attestation_incomplete"),
		"live": {Status: "attested"}, "failed-too": {Status: "attestation_failed"},
	}
	idx := Index{
		Certs: map[string]int{"ours": 1, "failed": 1, "partial": 1, "live": 1, "failed-too": 1},
		SPKIs: map[string]bool{"k1": true, "k2": true, "k3": true, "k4": true},
		SPKICerts: map[string][]string{
			"k1": {"ours"}, "k2": {"failed"}, "k3": {"partial"}, "k4": {"live", "ours", "failed-too"},
		},
		TBS: map[string]string{"ours": "t1", "failed": "t2", "partial": "t3", "live": "t4", "failed-too": "t5"},
	}
	const on = "revoked by its CA on 2026-12-24 (cessationOfOperation)"
	for _, c := range []struct {
		name, cert, key, tbs string
		status               Status
		reason               string
	}{
		{"ours", "ours", "k1", "t1", Revoked, "pcverify: " + on},
		{"its evidence fails", "failed", "k2", "t2", BundleFailed, "pcverify: attestation_failed, and " + on},
		// A registry that could not be read must not turn a retired certificate into an alert.
		{"its evidence is incomplete", "partial", "k3", "t3", BundleIncomplete, "pcverify: attestation_incomplete, and " + on},
		{"the precertificate of ours", "ours-pre", "k1", "t1", Revoked, "pcverify: " + on + " for ours…, the same certificate"},
		{"the precertificate of a live one, beside a revoked one", "live-pre", "k4", "t4", Attested, "pcverify: attested for live…, the same certificate"},
		{"the precertificate of a failing one, beside a live one", "failed-pre", "k4", "t5", BundleFailed, "pcverify: attestation_failed for failed-too…, the same certificate"},
		{"another certificate for a revoked one's key", "sibling", "k1", "t9", BundleIncomplete, "same public key as ours…, which is " + on + "; this certificate is not known to be revoked"},
		{"the same beside a live one", "sibling4", "k4", "t9", BundleIncomplete, "same public key as ours…, which is " + on + "; this certificate is not known to be revoked"},
		{"no tbs_sha256 matches none", "no-tbs", "k1", "", BundleIncomplete, "same public key as ours…, which is " + on + "; this certificate is not known to be revoked"},
		{"another certificate for a failing one's key", "sibling2", "k2", "t9", BundleFailed, "pcverify: attestation_failed, and " + on + " for failed…, same public key"},
	} {
		iss := []Issuance{{CertSHA256: c.cert, PubkeySHA256: c.key, TBSSHA256: c.tbs, DNSNames: []string{domain}, NotBefore: day("2026-12-08")}}
		rs := ApplyVerdicts(Classify(domain, iss, idx, nil), idx, v, day("2026-12-25"))
		if rs[0].Status != c.status || rs[0].Reason != c.reason {
			t.Errorf("%s: %s (%s), want %s (%s)", c.name, rs[0].Status, rs[0].Reason, c.status, c.reason)
		}
		if got := len(Failing(rs)) > 0; got != (c.status == BundleFailed) {
			t.Errorf("%s: fails the check = %v", c.name, got)
		}
		if got := len(Warnings(rs)) > 0; got != (c.status == BundleIncomplete) {
			t.Errorf("%s: warns = %v", c.name, got)
		}
	}
}

// The reason decides how a revocation is reported: only the one certrevoke gives is
// expected, and a compromised key is an alert for every certificate that has it.
func TestApplyVerdictsRevocationReason(t *testing.T) {
	revoked := func(status, reason string) Verdict {
		return Verdict{Status: status, Revoked: true, RevokedAt: "2026-12-24T03:27:18Z", RevocationReason: reason}
	}
	v := Verdicts{
		"routine": revoked("revoked", "cessationOfOperation"), "unspecified": revoked("revoked", "unspecified"), "superseded": revoked("revoked", "superseded"),
		"leaked": revoked("revoked", "keyCompromise"), "leaked-partial": revoked("attestation_incomplete", "keyCompromise"), "leaked-failed": revoked("attestation_failed", "keyCompromise"),
		"same-key": {Status: "attested"}, "same-key-failed": {Status: "attestation_failed"},
	}
	idx := Index{Certs: map[string]int{}, SPKIs: map[string]bool{}, SPKICerts: map[string][]string{}, TBS: map[string]string{}}
	for c, key := range map[string]string{
		"routine": "k1", "unspecified": "k2", "superseded": "k3", "leaked": "k4", "same-key": "k4", "same-key-failed": "k4", "leaked-partial": "k5", "leaked-failed": "k6",
	} {
		idx.Certs[c], idx.SPKIs[key], idx.TBS[c] = 1, true, "t-"+c
		idx.SPKICerts[key] = append(idx.SPKICerts[key], c)
	}
	const leak = "revoked by its CA on 2026-12-24 (keyCompromise)"
	for _, c := range []struct {
		cert, key, tbs string
		status         Status
		reason         string
		fails, warns   bool
	}{
		{"routine", "k1", "", Revoked, "pcverify: revoked by its CA on 2026-12-24 (cessationOfOperation)", false, false},
		{"unspecified", "k2", "", Revoked, "pcverify: revoked by its CA on 2026-12-24 (unspecified)", false, true},
		{"superseded", "k3", "", Revoked, "pcverify: revoked by its CA on 2026-12-24 (superseded)", false, true},
		{"superseded-pre", "k3", "t-superseded", Revoked, "pcverify: revoked by its CA on 2026-12-24 (superseded) for superseded…, the same certificate", false, true},
		{"leaked", "k4", "", KeyCompromised, "pcverify: " + leak, true, false},
		{"leaked-pre", "k4", "t-leaked", KeyCompromised, "pcverify: " + leak + " for leaked…, the same certificate", true, false},
		{"leaked-partial", "k5", "", KeyCompromised, "pcverify: attestation_incomplete, and " + leak, true, false},
		// Its evidence fails: that it is not ours is the alert.
		{"leaked-failed", "k6", "", BundleFailed, "pcverify: attestation_failed, and " + leak, true, false},
		// Others with the leaked key: not archived, archived and verified, or failing.
		{"sibling", "k4", "t9", KeyCompromised, "same public key as leaked…, which is " + leak, true, false},
		{"same-key", "k4", "", KeyCompromised, "same public key as leaked…, which is " + leak, true, false},
		{"same-key-failed", "k4", "", BundleFailed, "pcverify: attestation_failed", true, false},
		{"sibling-of-failed", "k6", "t9", KeyCompromised, "same public key as leaked-failed…, which is " + leak, true, false},
	} {
		iss := []Issuance{{CertSHA256: c.cert, PubkeySHA256: c.key, TBSSHA256: c.tbs, DNSNames: []string{domain}, NotBefore: day("2026-12-08")}}
		rs := ApplyVerdicts(Classify(domain, iss, idx, nil), idx, v, day("2026-12-25"))
		if rs[0].Status != c.status || rs[0].Reason != c.reason {
			t.Errorf("%s: %s (%s), want %s (%s)", c.cert, rs[0].Status, rs[0].Reason, c.status, c.reason)
		}
		if f, w := len(Failing(rs)) > 0, len(Warnings(rs)) > 0; f != c.fails || w != c.warns {
			t.Errorf("%s: fails %v, warns %v, want %v, %v", c.cert, f, w, c.fails, c.warns)
		}
	}
	// The alert names the compromise, not evidence that does not verify.
	r := Result{Status: KeyCompromised, Reason: "why"}
	if got := r.Alert(); got != "certificate whose private key is reported compromised (why)" {
		t.Errorf("alert %q", got)
	}
}

// A certificate with a revoked one's key is worth a look only while it is in force.
func TestApplyVerdictsRevokedKeyOver(t *testing.T) {
	gone := Verdict{Status: "revoked", Revoked: true, RevokedAt: "2026-12-24T03:27:18Z", RevocationReason: "cessationOfOperation"}
	idx := Index{
		Certs: map[string]int{"gone": 1, "live": 1, "part": 1, "bad": 1}, SPKIs: map[string]bool{"k1": true, "k2": true, "k3": true, "k4": true, "k5": true},
		SPKICerts: map[string][]string{"k1": {"gone"}, "k2": {"gone", "live"}, "k3": {"part"}, "k4": {"bad"}, "k5": {"live"}}, TBS: map[string]string{},
	}
	v := Verdicts{
		"gone": gone, "live": {Status: "attested"}, "bad": {Status: "attestation_failed", Revoked: true, RevocationReason: "unspecified"},
		"part": {Status: "attestation_incomplete", Revoked: true, RevokedAt: "2026-12-24T03:27:18Z", RevocationReason: "cessationOfOperation"},
	}
	now := day("2026-12-25")
	for _, c := range []struct {
		name     string
		key      string
		revoked  bool
		notAfter string
		status   Status
	}{
		{"in force", "k1", false, "2027-03-01", BundleIncomplete},
		{"revoked itself", "k1", true, "2027-03-01", Revoked},
		// Revoked, but nothing verified shows its key is ours.
		{"revoked itself, the evidence incomplete", "k3", true, "2027-03-01", BundleIncomplete},
		{"revoked itself, the evidence failing", "k4", true, "2027-03-01", BundleFailed},
		{"revoked itself, beside a live one", "k5", true, "2027-03-01", Revoked},
		{"expired", "k1", false, "2026-12-24", Revoked},
		{"expired, beside a live one", "k2", false, "2026-12-24", Attested},
	} {
		iss := []Issuance{{CertSHA256: "sibling", PubkeySHA256: c.key, DNSNames: []string{domain}, Revoked: c.revoked, NotBefore: day("2026-12-01"), NotAfter: day(c.notAfter)}}
		rs := ApplyVerdicts(Classify(domain, iss, idx, nil), idx, v, now)
		if rs[0].Status != c.status {
			t.Errorf("%s: %s (%s), want %s", c.name, rs[0].Status, rs[0].Reason, c.status)
		}
		if got := len(Warnings(rs)) > 0; got != (c.status == BundleIncomplete) || (len(Failing(rs)) > 0) != (c.status == BundleFailed) {
			t.Errorf("%s: warns %v, fails %v", c.name, got, len(Failing(rs)) > 0)
		}
	}
}

func TestLoadVerdicts(t *testing.T) {
	p := filepath.Join(t.TempDir(), "r.json")
	os.WriteFile(p, []byte(`{"status":"attested","certificates":[{"cert_sha256":"aa","status":"attested"},{"cert_sha256":"bb","status":"no_record"}]}`), 0o644)
	v, err := LoadVerdicts(p)
	if err != nil || v["aa"].Status != "attested" || v["bb"].Status != "no_record" {
		t.Fatalf("%v %v", v, err)
	}
	os.WriteFile(p, []byte(`{"certificates":[
		{"cert_sha256":"aa","status":"revoked","revocation":{"state":"revoked","revoked_at":"2026-12-24T03:27:18Z","reason":"superseded","detail":"d"}},
		{"cert_sha256":"bb","status":"attested","revocation":{"state":"not_revoked","detail":"d"}}]}`), 0o644)
	v, err = LoadVerdicts(p)
	if err != nil || v["aa"] != (Verdict{"revoked", true, "2026-12-24T03:27:18Z", "superseded"}) || v["bb"] != (Verdict{Status: "attested"}) {
		t.Fatalf("%+v %v", v, err)
	}
	os.WriteFile(p, []byte(`{"certificates":[{"cert_sha256":"aa"}]}`), 0o644)
	if _, err := LoadVerdicts(p); err == nil {
		t.Fatal("accepted a certificate without a status")
	}
}
