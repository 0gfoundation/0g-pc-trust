package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-trust/monitor/internal/bundle"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/ct"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/cthistory"
)

var historyNow = time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)

// loadHistory is cthistory.Load for a history where every record must check.
func loadHistory(t *testing.T, root, d string) ([]cthistory.Entry, error) {
	t.Helper()
	entries, bad, err := cthistory.Load(root, d)
	for _, b := range bad {
		t.Errorf("record does not check: %v", b)
	}
	return entries, err
}

// fixtureIssuances is Cert Spotter's answer for router-api.0g.ai on 2026-12-16,
// with every certificate's DER.
func fixtureIssuances(t *testing.T) []ct.Issuance {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "internal", "cthistory", "testdata", "certspotter-router-api.0g.ai.json"))
	if err != nil {
		t.Fatal(err)
	}
	var iss []ct.Issuance
	if err := json.Unmarshal(b, &iss); err != nil {
		t.Fatal(err)
	}
	if len(iss) < 3 {
		t.Fatalf("fixture has %d issuances", len(iss))
	}
	return iss
}

func TestRecordHistoryFilesAndTimestampsEveryIssuance(t *testing.T) {
	root := t.TempDir()
	iss := fixtureIssuances(t)
	s := &fakeSigner{}
	if bad := recordHistory(context.Background(), root, domain, iss, s, historyNow); bad != 0 {
		t.Fatalf("%d errors", bad)
	}
	entries, err := loadHistory(t, root, domain)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(iss) {
		t.Fatalf("%d records for %d issuances", len(entries), len(iss))
	}
	for _, e := range entries {
		if len(e.Timestamps) != 1 {
			t.Errorf("%s: %d timestamps", e.Dir, len(e.Timestamps))
		}
	}
	if s.calls != len(iss) {
		t.Fatalf("%d signings for %d records", s.calls, len(iss))
	}
	// What is signed is the certificate itself, so a timestamp's digest is its
	// record's directory name, and signing it again after a lost push signs the
	// same bytes.
	for _, p := range s.paths {
		if filepath.Base(p) != cthistory.CertName {
			t.Fatalf("signed %s, want the record's %s", p, cthistory.CertName)
		}
	}
	if _, err := os.Stat(filepath.Join(cthistory.DomainDir(root, domain), cthistory.IndexName)); err != nil {
		t.Fatalf("no index: %v", err)
	}

	// The next run files nothing new, signs nothing, and keeps the first sighting.
	if bad := recordHistory(context.Background(), root, domain, iss, s, historyNow.Add(15*time.Minute)); bad != 0 {
		t.Fatalf("second run: %d errors", bad)
	}
	if s.calls != len(iss) {
		t.Fatalf("second run signed again: %d calls", s.calls)
	}
	again, err := loadHistory(t, root, domain)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range again {
		if !e.FirstSeen.Equal(historyNow) {
			t.Fatalf("%s: first seen moved to %s", e.Dir, e.FirstSeen)
		}
	}
}

// An issuance that cannot be filed fails the run, and does not keep the others
// from being filed.
func TestRecordHistoryFailsOnWhatItCannotFile(t *testing.T) {
	root := t.TempDir()
	iss := fixtureIssuances(t)
	iss[0].CertDER = ""
	iss[1].CertDER = "not base64!"
	if bad := recordHistory(context.Background(), root, domain, iss, nil, historyNow); bad != 2 {
		t.Fatalf("%d errors, want 2", bad)
	}
	entries, err := loadHistory(t, root, domain)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(iss)-2 {
		t.Fatalf("%d records, want %d", len(entries), len(iss)-2)
	}
}

// A certificate that does not cover the domain is not filed, and only warns.
func TestRecordHistorySkipsWhatDoesNotCoverTheDomain(t *testing.T) {
	root := t.TempDir()
	if bad := recordHistory(context.Background(), root, "other.example.com", fixtureIssuances(t), nil, historyNow); bad != 0 {
		t.Fatalf("%d errors", bad)
	}
	if entries, err := loadHistory(t, root, "other.example.com"); err != nil || len(entries) != 0 {
		t.Fatalf("%d records, %v", len(entries), err)
	}
}

// A signing failure fails the run for a new record, and stops signing for the run.
func TestRecordHistorySigningFailure(t *testing.T) {
	root := t.TempDir()
	s := &fakeSigner{fail: true}
	if bad := recordHistory(context.Background(), root, domain, fixtureIssuances(t), s, historyNow); bad != 1 {
		t.Fatalf("%d errors, want 1", bad)
	}
	if s.calls != 1 {
		t.Fatalf("%d signing attempts after a failure, want 1", s.calls)
	}
	// Past the window, the same failure only warns.
	if bad := recordHistory(context.Background(), root, domain, fixtureIssuances(t), s, historyNow.Add(historyStampWindow+time.Hour)); bad != 0 {
		t.Fatalf("old records: %d errors, want 0", bad)
	}
}

// A deadline that comes before signing leaves the records for the next run and
// does not fail this one.
func TestRecordHistoryDeadlineOnlyWarns(t *testing.T) {
	root := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := &fakeSigner{}
	if bad := recordHistory(ctx, root, domain, fixtureIssuances(t), s, historyNow); bad != 0 {
		t.Fatalf("%d errors", bad)
	}
	if s.calls != 0 {
		t.Fatalf("%d signing attempts after the deadline", s.calls)
	}
	entries, err := loadHistory(t, root, domain)
	if err != nil || len(entries) == 0 {
		t.Fatalf("records were not filed before signing: %d, %v", len(entries), err)
	}
}

// ctcheck -history files the certificates even when the check raises an alert, and
// fails a run that raises none when the history could not be filed.
func TestCTCheckHistory(t *testing.T) {
	iss := fixtureIssuances(t)
	var answer []ct.Issuance
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("after") != "" {
			w.Write([]byte("[]"))
			return
		}
		json.NewEncoder(w).Encode(answer)
	}))
	defer srv.Close()

	// Nothing explains these certificates: an alert, and every one is filed.
	answer = iss
	root, history := t.TempDir(), t.TempDir()
	if code := runCTCheck([]string{"-domain", domain, "-archive", root, "-certspotter", srv.URL, "-history", history}); code != 1 {
		t.Fatalf("exit %d, want 1 (unexplained certificates)", code)
	}
	if entries, err := loadHistory(t, history, domain); err != nil || len(entries) != len(iss) {
		t.Fatalf("%d records, %v; want %d", len(entries), err, len(iss))
	}

	// Every certificate explained: green, unless one could not be filed.
	known := ct.KnownFile{}
	for _, is := range iss {
		known.Certs = append(known.Certs, ct.KnownCert{CertSHA256: is.CertSHA256, Label: "test"})
	}
	kb, _ := json.Marshal(known)
	knownPath := filepath.Join(t.TempDir(), "known.json")
	if err := os.WriteFile(knownPath, kb, 0o644); err != nil {
		t.Fatal(err)
	}
	args := []string{"-domain", domain, "-archive", root, "-certspotter", srv.URL, "-known", knownPath, "-history", t.TempDir()}
	if code := runCTCheck(args); code != 0 {
		t.Fatalf("exit %d, want 0", code)
	}
	answer = append([]ct.Issuance{}, iss...)
	answer[0].CertDER = ""
	args[len(args)-1] = t.TempDir()
	if code := runCTCheck(args); code != 1 {
		t.Fatalf("exit %d with a certificate the history lacks, want 1", code)
	}
}

// A bundle on file explains its certificate only if pcverify finished with it: whoever
// files one can see to it that pcverify does not.
func TestCTCheckFailsWhatPcverifyCouldNotFinish(t *testing.T) {
	root := t.TempDir()
	s, err := bundle.Verify(domain, readSide(t, "side-b"))
	if err != nil {
		t.Fatal(err)
	}
	storeSide(t, root, "side-b")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("after") != "" {
			w.Write([]byte("[]"))
			return
		}
		json.NewEncoder(w).Encode([]ct.Issuance{{ID: "1", CertSHA256: s.CertSHA256, PubkeySHA256: s.SPKISHA256, DNSNames: []string{domain}}})
	}))
	defer srv.Close()
	for report, want := range map[string]int{
		`{"certificates":[{"cert_sha256":"` + s.CertSHA256 + `","status":"attested"}]}`:               0,
		`{"certificates":[{"cert_sha256":"` + s.CertSHA256 + `","status":"attestation_incomplete"}]}`: 1,
		`{"certificates":[]}`: 1, // pcverify said nothing of it
	} {
		p := filepath.Join(t.TempDir(), "verified.json")
		if err := os.WriteFile(p, []byte(report), 0o644); err != nil {
			t.Fatal(err)
		}
		if code := runCTCheck([]string{"-domain", domain, "-archive", root, "-certspotter", srv.URL, "-verified", p}); code != want {
			t.Errorf("%s: exit %d, want %d", report, code, want)
		}
	}
}

// A DER that is not the certificate Cert Spotter lists under that SHA-256 is not
// filed, and fails the run: nothing vouches for it. A tbs_sha256 that differs only
// warns, since the DER is then the certificate Cert Spotter lists.
func TestRecordHistoryRefusesADERCertSpotterDoesNotList(t *testing.T) {
	root := t.TempDir()
	iss := fixtureIssuances(t)
	iss[0].CertDER = iss[1].CertDER // another real certificate for the domain
	iss[2].TBSSHA256 = "00" + iss[2].TBSSHA256[2:]
	if bad := recordHistory(context.Background(), root, domain, iss, nil, historyNow); bad != 1 {
		t.Fatalf("%d errors, want 1", bad)
	}
	entries, err := loadHistory(t, root, domain)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(iss)-1 {
		t.Fatalf("%d records, want %d", len(entries), len(iss)-1)
	}
	for _, e := range entries {
		if e.Summary.CertSHA256 == iss[0].CertSHA256 {
			t.Fatalf("filed %s under issuance %s", e.Dir, iss[0].ID)
		}
	}
}

// The history is filed even when the run cannot load what it judges against:
// otherwise a broken file elsewhere would keep certificates off it until fixed, and
// one that expires in the meantime would be missing for good.
func TestCTCheckFilesHistoryWhateverElseFails(t *testing.T) {
	iss := fixtureIssuances(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("after") != "" {
			w.Write([]byte("[]"))
			return
		}
		json.NewEncoder(w).Encode(iss)
	}))
	defer srv.Close()
	broken := filepath.Join(t.TempDir(), "broken.json")
	if err := os.WriteFile(broken, []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, extra := range map[string][]string{
		"known file":    {"-known", broken},
		"verdicts file": {"-verified", broken},
	} {
		t.Run(name, func(t *testing.T) {
			history := t.TempDir()
			args := append([]string{"-domain", domain, "-archive", t.TempDir(), "-certspotter", srv.URL, "-history", history}, extra...)
			if code := runCTCheck(args); code != 1 {
				t.Fatalf("exit %d, want 1", code)
			}
			if entries, err := loadHistory(t, history, domain); err != nil || len(entries) != len(iss) {
				t.Fatalf("%d records, %v; want %d", len(entries), err, len(iss))
			}
		})
	}
}

// A record that no longer checks fails the run on its own; the others are still
// timestamped and indexed, rather than waiting until someone repairs it.
func TestRecordHistoryGoesOnPastABadRecord(t *testing.T) {
	root := t.TempDir()
	iss := fixtureIssuances(t)
	if bad := recordHistory(context.Background(), root, domain, iss, nil, historyNow); bad != 0 {
		t.Fatalf("first run: %d errors", bad)
	}
	broken := cthistory.Dir(root, domain, iss[0].CertSHA256)
	if err := os.WriteFile(cthistory.MetaPath(broken), []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := &fakeSigner{}
	if bad := recordHistory(context.Background(), root, domain, iss, s, historyNow.Add(15*time.Minute)); bad != 1 {
		t.Fatalf("%d errors, want 1 (the broken record)", bad)
	}
	if s.calls != len(iss)-1 {
		t.Fatalf("%d records timestamped, want %d", s.calls, len(iss)-1)
	}
	for _, p := range s.paths {
		if filepath.Dir(p) == broken {
			t.Fatalf("timestamped the broken record %s", p)
		}
	}
	b, err := os.ReadFile(filepath.Join(cthistory.DomainDir(root, domain), cthistory.IndexName))
	if err != nil {
		t.Fatal(err)
	}
	var idx cthistory.Index
	if err := json.Unmarshal(b, &idx); err != nil {
		t.Fatal(err)
	}
	// The broken record keeps its last listing, marked, so a reader of the index
	// still sees the certificate; every other one is listed with its timestamp.
	stamped, marked := 0, 0
	for _, r := range idx.Records {
		switch {
		case r.CertSHA256 == iss[0].CertSHA256:
			if r.Problem == "" || strings.Contains(r.Problem, root) {
				t.Fatalf("broken record listed with problem %q", r.Problem)
			}
			marked++
		case r.Problem != "":
			t.Fatalf("%s marked: %s", r.CertSHA256, r.Problem)
		case len(r.Timestamps) == 1:
			stamped++
		}
	}
	if len(idx.Records) != len(iss) || marked != 1 || stamped != len(iss)-1 {
		t.Fatalf("index: %d records, %d marked, %d with a timestamp; want %d, 1, %d", len(idx.Records), marked, stamped, len(iss), len(iss)-1)
	}
}

// -history asks Cert Spotter for every DER, for the history; the -json report is
// the same with or without it, and carries none.
func TestCTCheckJSONReportCarriesNoDER(t *testing.T) {
	iss := fixtureIssuances(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("after") != "" {
			w.Write([]byte("[]"))
			return
		}
		json.NewEncoder(w).Encode(iss)
	}))
	defer srv.Close()
	report := filepath.Join(t.TempDir(), "report.json")
	runCTCheck([]string{"-domain", domain, "-archive", t.TempDir(), "-certspotter", srv.URL,
		"-history", t.TempDir(), "-json", report})
	b, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	var results []map[string]any
	if err := json.Unmarshal(b, &results); err != nil || len(results) != len(iss) {
		t.Fatalf("%d results, %v", len(results), err)
	}
	for _, r := range results {
		if _, ok := r["cert_der"]; ok {
			t.Fatalf("the report carries %s's DER", r["cert_sha256"])
		}
	}
}

// After a Go upgrade that renders an issuer differently, every record filed before
// it reads differently from its meta.json. That is not damage: the run passes, and
// no record in the index is marked.
func TestRecordHistoryPassesWhenAnotherGoRendersRecordsDifferently(t *testing.T) {
	root := t.TempDir()
	iss := fixtureIssuances(t)
	if bad := recordHistory(context.Background(), root, domain, iss, nil, historyNow); bad != 0 {
		t.Fatalf("%d errors filing", bad)
	}
	entries, err := loadHistory(t, root, domain)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		b, err := os.ReadFile(cthistory.MetaPath(e.Dir))
		if err != nil {
			t.Fatal(err)
		}
		var m cthistory.Meta
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		m.Summary.Issuer = "an older rendering of " + m.Summary.Issuer
		b, _ = json.MarshalIndent(m, "", "  ")
		if err := os.WriteFile(cthistory.MetaPath(e.Dir), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if bad := recordHistory(context.Background(), root, domain, iss, nil, historyNow.Add(time.Hour)); bad != 0 {
		t.Fatalf("%d errors after an issuer rendered otherwise, want 0", bad)
	}
	b, err := os.ReadFile(filepath.Join(cthistory.DomainDir(root, domain), cthistory.IndexName))
	if err != nil {
		t.Fatal(err)
	}
	var idx cthistory.Index
	if err := json.Unmarshal(b, &idx); err != nil {
		t.Fatal(err)
	}
	for _, r := range idx.Records {
		if r.Problem != "" || strings.HasPrefix(r.Issuer, "an older rendering") {
			t.Fatalf("index lists %s with problem %q, issuer %q", r.CertSHA256, r.Problem, r.Issuer)
		}
	}
	if len(idx.Records) != len(entries) {
		t.Fatalf("%d records in the index, want %d", len(idx.Records), len(entries))
	}
}
