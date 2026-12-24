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

	rs := ApplyVerdicts(Classify(domain, iss, idx, known), idx, v)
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
		{"its evidence is incomplete", "partial", "k3", "t3", BundleFailed, "pcverify: attestation_incomplete, and " + on},
		{"the precertificate of ours", "ours-pre", "k1", "t1", Revoked, "pcverify: " + on + " for ours…, the same certificate"},
		{"the precertificate of a live one, beside a revoked one", "live-pre", "k4", "t4", Attested, "pcverify: attested for live…, the same certificate"},
		{"the precertificate of a failing one, beside a live one", "failed-pre", "k4", "t5", BundleFailed, "pcverify: attestation_failed for failed-too…, the same certificate"},
		{"another certificate for a revoked one's key", "sibling", "k1", "t9", BundleIncomplete, "same public key as ours…, which is " + on + "; this certificate is not known to be revoked"},
		{"the same beside a live one", "sibling4", "k4", "t9", BundleIncomplete, "same public key as ours…, which is " + on + "; this certificate is not known to be revoked"},
		{"no tbs_sha256 matches none", "no-tbs", "k1", "", BundleIncomplete, "same public key as ours…, which is " + on + "; this certificate is not known to be revoked"},
		{"another certificate for a failing one's key", "sibling2", "k2", "t9", BundleFailed, "pcverify: attestation_failed, and " + on + " for failed…, same public key"},
	} {
		iss := []Issuance{{CertSHA256: c.cert, PubkeySHA256: c.key, TBSSHA256: c.tbs, DNSNames: []string{domain}, NotBefore: day("2026-12-08")}}
		rs := ApplyVerdicts(Classify(domain, iss, idx, nil), idx, v)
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
