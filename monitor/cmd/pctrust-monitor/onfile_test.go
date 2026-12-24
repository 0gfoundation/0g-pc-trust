package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-trust/monitor/internal/bundle"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/ct"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/cthistory"
)

// issuancePair is one issuance's precertificate and certificate (RFC 6962 §3.1):
// the same TBSCertificate, with the poison extension or the SCT list.
func issuancePair(t *testing.T) (pre, cert []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(7),
		// Self-signed: the subject is the issuer.
		Subject:   pkix.Name{CommonName: domain, Organization: []string{"Test CA, Inc."}},
		DNSNames:  []string{domain},
		NotBefore: time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:  time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC),
	}
	build := func(ext pkix.Extension) []byte {
		c := tmpl
		c.ExtraExtensions = []pkix.Extension{ext}
		b, err := x509.CreateCertificate(rand.Reader, &c, &c, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	poison := pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 3}, Critical: true, Value: []byte{0x05, 0x00}}
	scts := pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}, Value: []byte{0x04, 0x02, 0x00, 0x00}}
	return build(poison), build(scts)
}

func sha(der []byte) string {
	s := sha256.Sum256(der)
	return hex.EncodeToString(s[:])
}

func readReport(t *testing.T, path string) []ct.Result {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rs []ct.Result
	if err := json.Unmarshal(b, &rs); err != nil {
		t.Fatal(err)
	}
	return rs
}

// ctcheck -from-history lists what is on file, expired or not: each history record
// and each archived leaf the history lacks, one per issuance, classified as the
// live check classifies, without asking Cert Spotter anything.
func TestCTCheckFromHistory(t *testing.T) {
	root := t.TempDir()
	storeSide(t, root, "side-b")
	leafPEM := readSide(t, "side-b")[bundle.CertName(domain)]
	leaf, err := bundle.LeafCertificate(leafPEM)
	if err != nil {
		t.Fatal(err)
	}
	pre, cert := issuancePair(t)
	// The precertificate is filed first, the certificate once Cert Spotter knew it.
	for i, der := range [][]byte{pre, cert} {
		if _, _, err := cthistory.Store(root, domain, der, "test", historyNow.Add(time.Duration(i)*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	known := filepath.Join(t.TempDir(), "known.json")
	kb, _ := json.Marshal(ct.KnownFile{Certs: []ct.KnownCert{{CertSHA256: sha(pre), Label: "test"}}})
	if err := os.WriteFile(known, kb, 0o644); err != nil {
		t.Fatal(err)
	}
	report := filepath.Join(t.TempDir(), "history.json")
	// No Cert Spotter: an endpoint that cannot answer would fail the run.
	args := []string{"-from-history", "-domain", domain, "-archive", root, "-known", known, "-json", report, "-certspotter", "http://127.0.0.1:1"}
	if code := runCTCheck(args); code != 0 {
		t.Fatalf("exit %d, want 0", code)
	}
	rs := readReport(t, report)
	if len(rs) != 2 {
		t.Fatalf("%d results, want 2: %+v", len(rs), rs)
	}
	byID := map[string]ct.Result{}
	for _, r := range rs {
		byID[r.CertSHA256] = r
	}
	// The known file lists the precertificate, which Cert Spotter listed before it
	// knew the certificate: the issuance is listed as that, naming the certificate.
	pair, ok := byID[sha(pre)]
	if !ok || pair.Status != ct.Known || !pair.Precert || len(pair.Also) != 1 || pair.Also[0] != sha(cert) ||
		pair.FirstSeen == nil || !pair.FirstSeen.Equal(historyNow) || pair.Issuer.FriendlyName != "Test CA, Inc." {
		t.Fatalf("the pair is listed as %+v", pair)
	}
	arch, ok := byID[sha(leaf.Raw)]
	if !ok || arch.Status != ct.BundleUnverified || arch.FirstSeen != nil || arch.ID != "archive" {
		t.Fatalf("the archived leaf is listed as %+v", arch)
	}
	if tbs, _ := cthistory.TBSSHA256(leaf.Raw); arch.TBSSHA256 != tbs || len(leaf.Issuer.Organization) == 0 ||
		arch.Issuer.FriendlyName != leaf.Issuer.Organization[0] {
		t.Fatalf("the archived leaf is listed as %+v", arch)
	}

	// Once the history holds the archived leaf too, it is listed from there, once.
	if _, _, err := cthistory.Store(root, domain, leaf.Raw, "test", historyNow); err != nil {
		t.Fatal(err)
	}
	if code := runCTCheck(args); code != 0 {
		t.Fatalf("exit %d, want 0", code)
	}
	rs = readReport(t, report)
	if len(rs) != 2 {
		t.Fatalf("%d results, want 2", len(rs))
	}
	for _, r := range rs {
		if r.CertSHA256 == sha(leaf.Raw) && (r.ID != "ct-history" || r.FirstSeen == nil || r.Status != ct.BundleUnverified) {
			t.Fatalf("the archived leaf is listed as %+v", r)
		}
	}

	// A record that does not load fails the run, and the report lists the rest. The
	// archived leaf whose record it is is still listed, from the archive.
	if err := os.WriteFile(cthistory.CertPath(cthistory.Dir(root, domain, sha(leaf.Raw))), cert, 0o644); err != nil {
		t.Fatal(err)
	}
	os.Remove(report)
	if code := runCTCheck(args); code != 1 {
		t.Fatalf("exit %d with a broken record, want 1", code)
	}
	rs = readReport(t, report)
	if len(rs) != 2 {
		t.Fatalf("%d results with a broken record, want 2", len(rs))
	}
	for _, r := range rs {
		if r.CertSHA256 == sha(leaf.Raw) && (r.ID != "archive" || r.Status != ct.BundleUnverified) {
			t.Fatalf("the archived leaf is listed as %+v", r)
		}
		if r.CertSHA256 == sha(pre) && r.Status != ct.Known {
			t.Fatalf("the pair is listed as %+v", r)
		}
	}
}

// What is on file does not say what is revoked: -listed does, so that the list says
// the same of a certificate as the live check, and goes on saying it once expired.
func TestCTCheckFromHistoryListed(t *testing.T) {
	root := t.TempDir()
	pre, cert := issuancePair(t)
	if _, _, err := cthistory.Store(root, domain, pre, "test", historyNow); err != nil {
		t.Fatal(err)
	}
	tbs, err := cthistory.TBSSHA256(cert)
	if err != nil {
		t.Fatal(err)
	}
	write := func(rs ...ct.Issuance) string {
		p := filepath.Join(t.TempDir(), "listed.json")
		b, _ := json.Marshal(rs)
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	other := write(ct.Issuance{CertSHA256: "other", TBSSHA256: "other", Revoked: true}, ct.Issuance{CertSHA256: sha(pre)})
	for name, c := range map[string]struct {
		listed []string
		want   bool
	}{
		"nothing":                   {nil, false},
		"others":                    {[]string{other}, false},
		"it":                        {[]string{other, write(ct.Issuance{CertSHA256: sha(pre), Revoked: true})}, true},
		"it, by the certificate":    {[]string{write(ct.Issuance{CertSHA256: sha(cert), TBSSHA256: tbs, Revoked: true}), other}, true},
		"an empty list (null, too)": {[]string{write()}, false},
	} {
		report := filepath.Join(t.TempDir(), "history.json")
		args := []string{"-from-history", "-domain", domain, "-archive", root, "-json", report}
		for _, p := range c.listed {
			args = append(args, "-listed", p)
		}
		runCTCheck(args)
		if rs := readReport(t, report); len(rs) != 1 || rs[0].Revoked != c.want {
			t.Errorf("%s: %+v, want revoked %v", name, rs, c.want)
		}
	}
	// When and why comes along; a compromised key whichever report says so.
	at := "2026-12-24T03:27:18Z"
	report := filepath.Join(t.TempDir(), "history.json")
	runCTCheck([]string{"-from-history", "-domain", domain, "-archive", root, "-json", report,
		"-listed", write(ct.Issuance{CertSHA256: sha(pre), Revoked: true, Revocation: &ct.Revocation{Time: at, Reason: ct.ReasonRoutine}}),
		"-listed", write(ct.Issuance{CertSHA256: sha(pre), Revoked: true, Revocation: &ct.Revocation{Time: at, Reason: ct.ReasonKeyCompromise}}),
		"-listed", write(ct.Issuance{CertSHA256: sha(pre), Revoked: true})})
	if rs := readReport(t, report); len(rs) != 1 || rs[0].Revocation == nil || *rs[0].Revocation != (ct.Revocation{Time: at, Reason: ct.ReasonKeyCompromise}) {
		t.Errorf("%+v", rs)
	}
	// Also when one report lists the precertificate and the other the certificate, which is
	// the one on file.
	root2 := t.TempDir()
	if _, _, err := cthistory.Store(root2, domain, cert, "test", historyNow); err != nil {
		t.Fatal(err)
	}
	lists := []string{
		write(ct.Issuance{CertSHA256: sha(pre), TBSSHA256: tbs, Revoked: true, Revocation: &ct.Revocation{Time: at, Reason: ct.ReasonKeyCompromise}}),
		write(ct.Issuance{CertSHA256: sha(cert), TBSSHA256: tbs, Revoked: true, Revocation: &ct.Revocation{Time: at, Reason: ct.ReasonRoutine}}),
	}
	for _, order := range [][]string{{lists[0], lists[1]}, {lists[1], lists[0]}} {
		runCTCheck([]string{"-from-history", "-domain", domain, "-archive", root2, "-json", report, "-listed", order[0], "-listed", order[1]})
		if rs := readReport(t, report); len(rs) != 1 || rs[0].Revocation == nil || rs[0].Revocation.Reason != ct.ReasonKeyCompromise {
			t.Errorf("listed by the precertificate and by the certificate: %+v", rs)
		}
	}
	if code := runCTCheck([]string{"-from-history", "-domain", domain, "-archive", root, "-listed", filepath.Join(root, "none.json")}); code != 1 {
		t.Errorf("a report that is not there: exit %d, want 1", code)
	}
	if code := runCTCheck([]string{"-domain", domain, "-archive", root, "-listed", other}); code != 2 {
		t.Errorf("-listed without -from-history: exit %d, want 2", code)
	}
}

func TestCTCheckFromHistoryUsage(t *testing.T) {
	root := t.TempDir()
	for _, extra := range [][]string{{"-history", t.TempDir()}, {"-write-baseline", filepath.Join(t.TempDir(), "b.json")}} {
		args := append([]string{"-from-history", "-domain", domain, "-archive", root}, extra...)
		if code := runCTCheck(args); code != 2 {
			t.Fatalf("%v: exit %d, want 2", extra, code)
		}
	}
}

func TestOrganization(t *testing.T) {
	for dn, want := range map[string]string{
		"CN=R11,O=Let's Encrypt,C=US":                               "Let's Encrypt",
		`CN=Aliyun RSA TLS DV G1,O=Aliyun Computing Co\, Ltd.,C=CN`: "Aliyun Computing Co, Ltd.",
		`CN=x,O=a\+b\\c\;d,C=US`:                                    `a+b\c;d`,
		"CN=x+O=Inner,O=Outer":                                      "Outer",
		"CN=R11,C=US":                                               "",
		"":                                                          "",
	} {
		if got := organization(dn); got != want {
			t.Errorf("organization(%q) = %q, want %q", dn, got, want)
		}
	}
	// What pkix itself renders comes back.
	n := pkix.Name{CommonName: "CA 1", Organization: []string{`One, "Two" + <Three>; \Four`}, Country: []string{"US"}}
	if got := organization(n.String()); got != n.Organization[0] {
		t.Fatalf("organization(%q) = %q", n.String(), got)
	}
}
