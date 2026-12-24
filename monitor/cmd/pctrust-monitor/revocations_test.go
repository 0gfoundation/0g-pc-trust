package main

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-trust/monitor/internal/archive"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/bundle"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/ct"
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

// archived files leaf's chain as archive.Load would list its bundle.
func archived(t *testing.T, leaf *x509.Certificate, chain ...*x509.Certificate) archive.Entry {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "bundle"), 0o755); err != nil {
		t.Fatal(err)
	}
	b := revtest.PEM(append([]*x509.Certificate{leaf}, chain...)...)
	if err := os.WriteFile(filepath.Join(dir, "bundle", bundle.CertName(domain)), b, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(leaf.Raw)
	return archive.Entry{Dir: dir, Summary: &bundle.Summary{CertSHA256: hex.EncodeToString(sum[:]), NotAfter: leaf.NotAfter}}
}

func TestRecordRevocations(t *testing.T) {
	now := historyNow
	ca := revtest.New(t, now)
	leaf, clear := ca.Leaf(domain, 7), ca.Leaf(domain, 8)
	arch := []archive.Entry{archived(t, leaf, ca.Intermediate), archived(t, clear, ca.Intermediate)}
	root, s := t.TempDir(), &fakeSigner{}
	run := func(at time.Time, want int) []revocation.Entry {
		t.Helper()
		if bad := recordRevocations(context.Background(), root, domain, arch, nil, &revocation.Fetcher{Roots: ca.Roots}, s, at); bad != want {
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
	if len(e) != 1 || e[0].CertSHA256 != arch[0].Summary.CertSHA256 || e[0].Reason != ct.ReasonRoutine || len(e[0].Timestamps) != 1 {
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
	arch, ca.Hits = arch[:1], 0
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
	arch := []archive.Entry{archived(t, leaf, ca.Intermediate)}
	_, tbs, err := archivedLeaf(arch[0], domain)
	if err != nil {
		t.Fatal(err)
	}
	sha := arch[0].Summary.CertSHA256
	revoked := func(is ct.Issuance, r ct.Reason) []ct.Issuance {
		is.Revoked, is.Revocation = true, &ct.Revocation{Reason: r}
		return []ct.Issuance{is}
	}
	root := t.TempDir()
	run := func(at time.Time, iss []ct.Issuance) int {
		return recordRevocations(context.Background(), root, domain, arch, iss, &revocation.Fetcher{Roots: ca.Roots}, nil, at)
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
	check("filed with the old reason in the same run", recordRevocations(context.Background(), old, domain, arch,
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
