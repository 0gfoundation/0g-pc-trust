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
	v := Verdicts{"c-ok": "attested", "c-bad": "attestation_failed", "c-partial": "attestation_incomplete"}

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

func TestLoadVerdicts(t *testing.T) {
	p := filepath.Join(t.TempDir(), "r.json")
	os.WriteFile(p, []byte(`{"status":"attested","certificates":[{"cert_sha256":"aa","status":"attested"},{"cert_sha256":"bb","status":"no_record"}]}`), 0o644)
	v, err := LoadVerdicts(p)
	if err != nil || v["aa"] != "attested" || v["bb"] != "no_record" {
		t.Fatalf("%v %v", v, err)
	}
	os.WriteFile(p, []byte(`{"certificates":[{"cert_sha256":"aa"}]}`), 0o644)
	if _, err := LoadVerdicts(p); err == nil {
		t.Fatal("accepted a certificate without a status")
	}
}
