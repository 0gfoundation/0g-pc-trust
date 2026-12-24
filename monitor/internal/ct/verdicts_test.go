package ct

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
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
		// A registry that could not be read must not turn a retired certificate into an alert.
		{"its evidence is incomplete", "partial", "k3", "t3", BundleIncomplete, "pcverify: attestation_incomplete, and " + on},
		{"the precertificate of ours", "ours-pre", "k1", "t1", Revoked, "pcverify: " + on + " for ours…, the same certificate"},
		{"the precertificate of a live one, beside a revoked one", "live-pre", "k4", "t4", Attested, "pcverify: attested for live…, the same certificate"},
		{"the precertificate of a failing one, beside a live one", "failed-pre", "k4", "t5", BundleFailed, "pcverify: attestation_failed for failed-too…, the same certificate"},
		// The bundle shows whose the key is; the revocation is the other certificate's.
		{"another certificate for a revoked one's key", "sibling", "k1", "t9", Attested, "pcverify: " + on + " for ours…, same public key"},
		{"the same beside a live one", "sibling4", "k4", "t9", Attested, "pcverify: attested for live…, same public key"},
		{"no tbs_sha256 matches none", "no-tbs", "k1", "", Attested, "pcverify: " + on + " for ours…, same public key"},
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

// The reason decides how a revocation is reported: only the one certrevoke gives is
// expected, and a compromised key is an alert.
func TestApplyVerdictsRevocationReason(t *testing.T) {
	revoked := func(status, reason string) Verdict {
		return Verdict{Status: status, Revoked: true, RevokedAt: "2026-12-24T03:27:18Z", RevocationReason: reason}
	}
	v := Verdicts{
		"routine": revoked("revoked", "cessationOfOperation"), "unspecified": revoked("revoked", "unspecified"), "superseded": revoked("revoked", "superseded"),
		"leaked": revoked("revoked", "keyCompromise"), "leaked-partial": revoked("attestation_incomplete", "keyCompromise"), "leaked-failed": revoked("attestation_failed", "keyCompromise"),
	}
	idx := Index{Certs: map[string]int{}, SPKIs: map[string]bool{}, SPKICerts: map[string][]string{}, TBS: map[string]string{}}
	for c, key := range map[string]string{
		"routine": "k1", "unspecified": "k2", "superseded": "k3", "leaked": "k4", "leaked-partial": "k5", "leaked-failed": "k6",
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
	} {
		iss := []Issuance{{CertSHA256: c.cert, PubkeySHA256: c.key, TBSSHA256: c.tbs, DNSNames: []string{domain}, NotBefore: day("2026-12-08")}}
		rs := ApplyVerdicts(Classify(domain, iss, idx, nil), idx, v)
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

// A certificate that is not archived and was revoked itself is as good as the bundles
// for its key: only one that verifies makes it ours, and the revocation expected.
func TestApplyVerdictsRevokedByKey(t *testing.T) {
	idx := Index{
		Certs: map[string]int{"gone": 1, "live": 1, "unread": 1, "part": 1, "bad": 1}, SPKIs: map[string]bool{"k1": true, "k2": true, "k3": true, "k4": true, "k5": true, "k6": true},
		SPKICerts: map[string][]string{"k1": {"gone"}, "k2": {"live"}, "k3": {"part"}, "k4": {"bad"}, "k5": {"unread"}, "k6": {"unreported"}}, TBS: map[string]string{},
	}
	v := Verdicts{
		"gone": {Status: "revoked", passes: true, Revoked: true, RevocationReason: ReasonRoutine}, "live": {Status: "attested", passes: true},
		"unread": {Status: "attestation_incomplete", passes: true}, "part": {Status: "attestation_incomplete"}, "bad": {Status: "attestation_failed"},
	}
	for _, c := range []struct {
		name, key, reason string
		status            Status
	}{
		{"beside a revoked one", "k1", ReasonRoutine, Revoked},
		{"beside a live one", "k2", ReasonRoutine, Revoked},
		{"the evidence incomplete", "k3", ReasonRoutine, BundleIncomplete},
		{"the evidence failing", "k4", ReasonRoutine, BundleFailed},
		{"only the CRL of the archived one unread", "k5", ReasonRoutine, Revoked},
		{"no verdict", "k6", ReasonRoutine, BundleIncomplete},
		{"its key compromised", "k2", ReasonKeyCompromise, KeyCompromised},
		{"its key compromised, the evidence incomplete", "k3", ReasonKeyCompromise, KeyCompromised},
		{"its key compromised, the evidence failing", "k4", ReasonKeyCompromise, BundleFailed},
		{"its key compromised, no verdict", "k6", ReasonKeyCompromise, KeyCompromised},
	} {
		iss := []Issuance{{CertSHA256: "sibling", PubkeySHA256: c.key, DNSNames: []string{domain}, Revoked: true, Revocation: &Revocation{Reason: Reason(c.reason)}, NotBefore: day("2026-12-01")}}
		rs := ApplyVerdicts(Classify(domain, iss, idx, nil), idx, v)
		if rs[0].Status != c.status {
			t.Errorf("%s: %s (%s), want %s", c.name, rs[0].Status, rs[0].Reason, c.status)
		}
	}
}

// A certificate revoked for a compromised key is an alert whatever else accounts for
// it, with verdicts or without: most browsers go on accepting it.
func TestKeyCompromisedWhateverExplainsIt(t *testing.T) {
	idx := Index{Certs: map[string]int{"ours": 1}, SPKIs: map[string]bool{"k1": true}, SPKICerts: map[string][]string{"k1": {"ours"}}, TBS: map[string]string{}}
	known := []KnownCert{{CertSHA256: "failover", Label: "failover (non-TEE)"}}
	v := Verdicts{"ours": {Status: "attested", passes: true}}
	const how = "revoked by its CA on 2026-12-24 (keyCompromise), as Cert Spotter reports; "
	for _, c := range []struct {
		cert, key, name string
		// Not revoked for that: without verdicts and with them.
		plain, verified Status
		// Revoked for it: the reason without verdicts and with them. Unexplained is an alert as it is.
		reason, verifiedReason string
	}{
		{"ours", "k1", domain, BundleUnverified, Revoked, how + "bundle_unverified", "pcverify: attested; revoked by its CA on 2026-12-24 (keyCompromise), as Cert Spotter reports"},
		{"failover", "k2", domain, Known, Known, how + "known: failover (non-TEE)", how + "known: failover (non-TEE)"},
		{"wild", "k3", "*.0g.ai", WildcardGap, WildcardGap, how + "wildcard_gap: *.0g.ai", how + "wildcard_gap: *.0g.ai"},
		{"rogue", "k4", domain, Unexplained, Unexplained, "", ""},
	} {
		run := func(reason Reason) (plain, verified Result) {
			rs := Classify(domain, []Issuance{{CertSHA256: c.cert, PubkeySHA256: c.key, DNSNames: []string{c.name}, Revoked: true, Revocation: &Revocation{Time: "2026-12-24T03:27:18Z", Reason: reason}}}, idx, known)
			return rs[0], ApplyVerdicts(rs, idx, v)[0]
		}
		if p, w := run(ReasonRoutine); p.Status != c.plain || w.Status != c.verified {
			t.Errorf("%s, routine: %s, %s, want %s, %s", c.cert, p.Status, w.Status, c.plain, c.verified)
		}
		want := KeyCompromised
		if c.plain == Unexplained {
			want = Unexplained
		}
		p, w := run(ReasonKeyCompromise)
		if p.Status != want || p.Reason != c.reason || w.Status != want || w.Reason != c.verifiedReason {
			t.Errorf("%s, its key compromised: %s (%s), %s (%s)", c.cert, p.Status, p.Reason, w.Status, w.Reason)
		}
		if len(Failing([]Result{p, w})) != 2 {
			t.Errorf("%s, its key compromised: no alert", c.cert)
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
	if err != nil || v["aa"] != (Verdict{Status: "revoked", Revoked: true, RevokedAt: "2026-12-24T03:27:18Z", RevocationReason: "superseded", passes: true}) || v["bb"] != (Verdict{Status: "attested", passes: true}) {
		t.Fatalf("%+v %v", v, err)
	}
	os.WriteFile(p, []byte(`{"certificates":[{"cert_sha256":"aa"}]}`), 0o644)
	if _, err := LoadVerdicts(p); err == nil {
		t.Fatal("accepted a certificate without a status")
	}
}

// What Cert Spotter says is revoked counts as what pcverify says does: the only word
// there is for a certificate that is not archived, and one more for one that is.
func TestApplyVerdictsCertSpotterRevocation(t *testing.T) {
	idx := Index{
		Certs: map[string]int{"a": 1, "b": 1, "part": 1, "unread": 1, "bad": 1}, SPKIs: map[string]bool{"k": true, "k2": true, "k3": true, "k4": true},
		SPKICerts: map[string][]string{"k": {"a", "b"}, "k2": {"part"}, "k3": {"unread"}, "k4": {"bad"}},
		TBS:       map[string]string{"a": "tbs-a", "b": "tbs-b"},
	}
	v := Verdicts{
		"a": {Status: "attested", passes: true}, "b": {Status: "attested", passes: true}, "part": {Status: "attestation_incomplete"},
		"unread": {Status: "attestation_incomplete", passes: true}, "bad": {Status: "attestation_failed"},
	}
	keys := map[string]string{"a": "k", "b": "k", "sib": "k", "pre-a": "k", "part": "k2", "unread": "k3", "bad": "k4"}
	run := func(revoked string, rv *Revocation) map[string]Result {
		var iss []Issuance
		for c, k := range keys {
			is := Issuance{CertSHA256: c, PubkeySHA256: k, DNSNames: []string{domain}, NotAfter: day("2027-03-01"), TBSSHA256: "tbs-" + c}
			if c == "pre-a" {
				is.TBSSHA256 = "tbs-a"
			}
			if c == revoked {
				is.Revoked, is.Revocation = true, rv
			}
			iss = append(iss, is)
		}
		out := map[string]Result{}
		for _, r := range ApplyVerdicts(Classify(domain, iss, idx, nil), idx, v) {
			out[r.CertSHA256] = r
		}
		return out
	}
	at := "2026-12-24T03:27:18Z"
	leaked := &Revocation{Time: at, Reason: ReasonKeyCompromise}

	// The same issuance is compromised with it, and no other.
	for c, same := range map[string][]string{"sib": {"sib"}, "a": {"a", "pre-a"}, "pre-a": {"a", "pre-a"}} {
		for x, r := range run(c, leaked) {
			if want := slices.Contains(same, x); (r.Status == KeyCompromised) != want {
				t.Errorf("%s revoked for keyCompromise: %s is %s (%s)", c, x, r.Status, r.Reason)
			}
		}
	}
	if got := run("sib", leaked)["sib"].Reason; !strings.HasPrefix(got, "revoked by its CA on 2026-12-24 (keyCompromise), as Cert Spotter reports; pcverify: attested for ") {
		t.Errorf("reason %q", got)
	}

	for _, c := range []struct {
		name, cert string
		rv         *Revocation
		status     Status
		warns      bool
	}{
		{"not archived, routine", "sib", &Revocation{Time: at, Reason: ReasonRoutine}, Revoked, false},
		{"not archived, another reason", "sib", &Revocation{Time: at, Reason: "unspecified"}, Revoked, true},
		{"not archived, no reason known", "sib", nil, Revoked, true},
		{"archived, routine", "a", &Revocation{Time: at, Reason: ReasonRoutine}, Revoked, false},
		{"archived, no reason known", "a", nil, Revoked, true},
		// The bundle verifies: only the CRL could not be read.
		{"archived, its CRL unread", "unread", &Revocation{Time: at, Reason: ReasonRoutine}, Revoked, false},
		{"archived, the evidence incomplete", "part", &Revocation{Time: at, Reason: ReasonRoutine}, BundleIncomplete, true},
		{"archived, the evidence failing", "bad", leaked, BundleFailed, false},
	} {
		r := run(c.cert, c.rv)[c.cert]
		if r.Status != c.status || (len(Warnings([]Result{r})) > 0) != c.warns {
			t.Errorf("%s: %s (%s), warns %v", c.name, r.Status, r.Reason, len(Warnings([]Result{r})) > 0)
		}
	}
	if got := run("a", nil)["pre-a"]; got.Status != Revoked {
		t.Errorf("the precertificate of a revoked certificate: %+v", got)
	}
}
