package main

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-trust/monitor/internal/archive"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/bundle"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/ct"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/cthistory"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/revocation"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/revocation/revtest"
)

type noNetwork struct{}

func (noNetwork) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("tests do not reach the network")
}

func TestMain(m *testing.M) {
	newFetcher = func() *revocation.Fetcher {
		return &revocation.Fetcher{HTTP: &http.Client{Transport: noNetwork{}}}
	}
	os.Exit(m.Run())
}

// archived files leaf's chain in the archive under root, as a bundle of nothing else:
// one that archive.Load refuses. It returns the certificate's SHA-256 and the file.
func archived(t *testing.T, root string, leaf *x509.Certificate, chain ...*x509.Certificate) (sha, file string) {
	t.Helper()
	sum := sha256.Sum256(leaf.Raw)
	sha = hex.EncodeToString(sum[:])
	file = filepath.Join(archive.DomainDir(root, "dstack", domain), sha, "0a", "bundle", bundle.CertName(domain))
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, revtest.PEM(append([]*x509.Certificate{leaf}, chain...)...), 0o644); err != nil {
		t.Fatal(err)
	}
	return sha, file
}

func TestRecordRevocations(t *testing.T) {
	now := historyNow
	ca := revtest.New(t, now)
	leaf, clear := ca.Leaf(domain, 7), ca.Leaf(domain, 8)
	root, s := t.TempDir(), &fakeSigner{}
	sha, _ := archived(t, root, leaf, ca.Intermediate)
	_, clearFile := archived(t, root, clear, ca.Intermediate)
	run := func(at time.Time, want int) []revocation.Entry {
		t.Helper()
		if bad := recordRevocations(context.Background(), root, root, domain, nil, &revocation.Fetcher{Roots: ca.Roots}, s, at); bad != want {
			t.Fatalf("%d errors, want %d", bad, want)
		}
		entries, bad, err := revocation.Load(root, domain)
		if err != nil || len(bad) != 0 {
			t.Fatal(bad, err)
		}
		return entries
	}

	// Nothing revoked: nothing is written.
	ca.Body = ca.CRL(now)
	if e := run(now, 0); len(e) != 0 {
		t.Fatalf("filed %+v", e)
	}
	if _, err := os.Stat(filepath.Join(root, revocation.TopDir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("wrote something: %v", err)
	}

	// Revoked: filed once, with a timestamp over the CRL, whatever later CRLs say.
	ca.Body = ca.CRL(now, ca.Entry(leaf, 5))
	e := run(now, 0)
	if len(e) != 1 || e[0].CertSHA256 != sha || e[0].Reason != ct.ReasonRoutine || len(e[0].Timestamps) != 1 {
		t.Fatalf("filed %+v", e)
	}
	if s.calls != 1 || filepath.Base(s.paths[0]) != revocation.CRLName {
		t.Fatalf("signed %v", s.paths)
	}
	if _, err := os.Stat(filepath.Join(revocation.DomainDir(root, domain), revocation.IndexName)); err != nil {
		t.Fatal(err)
	}
	ca.Body = ca.CRL(now.Add(6*time.Hour), ca.Entry(leaf, 5))
	if e := run(now.Add(6*time.Hour), 0); len(e) != 1 {
		t.Fatalf("%d records after a new CRL with the same reason", len(e))
	}

	// The CA changes the reason to keyCompromise: that is filed too, and is the last word.
	ca.Body = ca.CRL(now.Add(12*time.Hour), ca.Entry(leaf, 1))
	if e := run(now.Add(12*time.Hour), 0); len(e) != 2 {
		t.Fatalf("%d records after keyCompromise", len(e))
	}
	if err := os.RemoveAll(filepath.Dir(filepath.Dir(filepath.Dir(clearFile)))); err != nil {
		t.Fatal(err)
	}
	ca.Hits = 0
	if run(now.Add(13*time.Hour), 0); ca.Hits != 0 {
		t.Fatal("read the CRL of a certificate with nothing left to file")
	}
}

// What a run cannot read, the next one can, until the certificate expires. So it fails
// the run only when something else says the certificate is revoked.
func TestRecordRevocationsThatCannotBeFiled(t *testing.T) {
	now := historyNow
	ca := revtest.New(t, now)
	leaf := ca.Leaf(domain, 7)
	root := t.TempDir()
	sha, _ := archived(t, root, leaf, ca.Intermediate)
	tbs, err := cthistory.TBSSHA256(leaf.Raw)
	if err != nil {
		t.Fatal(err)
	}
	revoked := func(is ct.Issuance, r ct.Reason) []ct.Issuance {
		is.Revoked, is.Revocation = true, &ct.Revocation{Reason: r}
		return []ct.Issuance{is}
	}
	run := func(at time.Time, iss []ct.Issuance) int {
		return recordRevocations(context.Background(), root, root, domain, iss, &revocation.Fetcher{Roots: ca.Roots}, nil, at)
	}
	check := func(what string, got, want int) {
		t.Helper()
		if got != want {
			t.Errorf("%s: %d errors, want %d", what, got, want)
		}
	}
	unreadable := []byte(nil)
	for _, body := range [][]byte{unreadable, ca.CRL(now)} {
		ca.Body = body
		check("nothing says it is revoked", run(now, []ct.Issuance{{CertSHA256: sha, TBSSHA256: tbs}}), 0)
		check("Cert Spotter lists it as revoked", run(now, revoked(ct.Issuance{CertSHA256: sha}, ct.ReasonRoutine)), 1)
		check("Cert Spotter lists its precertificate as revoked", run(now, revoked(ct.Issuance{CertSHA256: "ab", TBSSHA256: tbs}, "")), 1)
	}
	// The old reason is filed all the same.
	old := t.TempDir()
	ca.Body = ca.CRL(now, ca.Entry(leaf, 5))
	check("filed with the old reason in the same run", recordRevocations(context.Background(), old, root, domain,
		revoked(ct.Issuance{CertSHA256: sha}, ct.ReasonKeyCompromise), &revocation.Fetcher{Roots: ca.Roots}, nil, now), 1)
	if e, _, err := revocation.Load(old, domain); err != nil || len(e) != 1 || e[0].Reason != ct.ReasonRoutine {
		t.Errorf("filed %+v, %v", e, err)
	}
	check("expired", run(leaf.NotAfter, revoked(ct.Issuance{CertSHA256: sha}, ct.ReasonRoutine)), 0)

	ca.Body = ca.CRL(now, ca.Entry(leaf, 5))
	check("filed", run(now, nil), 0)
	ca.Body = unreadable
	check("on file", run(now, revoked(ct.Issuance{CertSHA256: sha}, ct.ReasonRoutine)), 0)
	check("on file with another reason than keyCompromise", run(now, revoked(ct.Issuance{CertSHA256: sha}, ct.ReasonKeyCompromise)), 1)

	// The CRL is still the one from before the reason changed.
	ca.Body = ca.CRL(now, ca.Entry(leaf, 5))
	check("the CRL gives the old reason", run(now, revoked(ct.Issuance{CertSHA256: sha}, ct.ReasonKeyCompromise)), 1)
	check("the CRL gives the old reason, and Cert Spotter the precertificate", run(now, revoked(ct.Issuance{TBSSHA256: tbs}, ct.ReasonKeyCompromise)), 1)
	check("the CRL gives another reason than Cert Spotter", run(now, revoked(ct.Issuance{CertSHA256: sha}, "superseded")), 0)

	// A record that no longer checks fails every run.
	entries, _, err := revocation.Load(root, domain)
	if err != nil || len(entries) != 1 {
		t.Fatal(entries, err)
	}
	if err := os.WriteFile(filepath.Join(entries[0].Dir, revocation.CRLName), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	check("a changed record", run(now, nil), 1)
}

// Nothing else that is wrong keeps a revocation from being filed: it cannot be once the
// certificate has expired.
func TestCTCheckFilesRevocationsWhateverElseFails(t *testing.T) {
	now := time.Now()
	ca := revtest.New(t, now)
	was := newFetcher
	defer func() { newFetcher = was }()
	newFetcher = func() *revocation.Fetcher { return &revocation.Fetcher{Roots: ca.Roots} }
	leaf, other := ca.Leaf(domain, 7), ca.Leaf(domain, 8)
	ca.Body = ca.CRL(now, ca.Entry(leaf, 5), ca.Entry(other, 5))

	status := 200
	certspotter := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		w.Write([]byte("[]"))
	}))
	defer certspotter.Close()
	for name, c := range map[string]struct {
		status int
		damage func(root, file string)
	}{
		// archive.Load refuses the bundles of every case.
		"a damaged bundle":     {200, func(string, string) {}},
		"Cert Spotter is down": {500, func(string, string) {}},
		"the certificate's own file, with a copy in the history": {200, func(root, file string) {
			if _, _, err := cthistory.Store(root, domain, leaf.Raw, "test", now); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, []byte("damaged"), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		"the certificate's own file is gone, with a copy in the history": {200, func(root, file string) {
			if _, _, err := cthistory.Store(root, domain, leaf.Raw, "test", now); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(file); err != nil {
				t.Fatal(err)
			}
		}},
		"a damaged certificate above it": {200, func(root, file string) {
			b := append(revtest.PEM(leaf), []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")...)
			if err := os.WriteFile(file, append(b, revtest.PEM(ca.Intermediate)...), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		root := t.TempDir()
		_, file := archived(t, root, leaf, ca.Intermediate)
		archived(t, root, other, ca.Intermediate)
		c.damage(root, file)
		status = c.status
		if code := runCTCheck([]string{"-domain", domain, "-archive", root, "-certspotter", certspotter.URL, "-history", root}); code != 1 {
			t.Errorf("%s: exit %d, want 1", name, code)
		}
		if e, bad, err := revocation.Load(root, domain); err != nil || len(bad) != 0 || len(e) != 2 {
			t.Errorf("%s: %d revocations on file, want 2 (%v, %v)", name, len(e), bad, err)
		}
	}
}

// A certificate no copy of which can be read fails the run, and only it.
func TestRecordRevocationsOfAnUnreadableCertificate(t *testing.T) {
	ca := revtest.New(t, historyNow)
	leaf, other := ca.Leaf(domain, 7), ca.Leaf(domain, 8)
	ca.Body = ca.CRL(historyNow, ca.Entry(leaf, 5), ca.Entry(other, 5))
	root := t.TempDir()
	_, file := archived(t, root, leaf, ca.Intermediate)
	sha, _ := archived(t, root, other, ca.Intermediate)
	if err := os.WriteFile(file, []byte("damaged"), 0o644); err != nil {
		t.Fatal(err)
	}
	if bad := recordRevocations(context.Background(), root, root, domain, nil, &revocation.Fetcher{Roots: ca.Roots}, nil, historyNow); bad != 1 {
		t.Errorf("%d errors, want 1", bad)
	}
	if e, _, err := revocation.Load(root, domain); err != nil || len(e) != 1 || e[0].CertSHA256 != sha {
		t.Errorf("filed %+v, %v", e, err)
	}
}
