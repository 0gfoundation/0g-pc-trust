package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/stamp"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-trust/monitor/internal/archive"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/bundle"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/collateral"
)

const domain = "router-api.0g.ai"

// fixtureNow is when the collateral fixture is current.
var fixtureNow = time.Date(2026, 12, 7, 6, 0, 0, 0, time.UTC)

// replayTransport serves a real collateral capture (testdata, taken from Intel PCS
// for side-b's platform) by URL, the way a verifier replays one.
type replayTransport struct {
	pages map[string]collateral.Response
	calls int
}

func newReplay(t *testing.T) *replayTransport {
	t.Helper()
	b, err := os.ReadFile("../../internal/collateral/testdata/collateral-20a06f000000-platform.json")
	if err != nil {
		t.Fatal(err)
	}
	var c collateral.Capture
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	r := &replayTransport{pages: map[string]collateral.Response{}}
	for _, x := range c.Responses {
		r.pages[x.URL] = x
	}
	return r
}

func (r *replayTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r.calls++
	x, ok := r.pages[req.URL.String()]
	if !ok {
		return &http.Response{StatusCode: 404, Status: "404 Not Found", Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
	}
	h := http.Header{}
	for k, v := range x.Headers {
		h.Set(k, v)
	}
	return &http.Response{StatusCode: 200, Status: "200 OK", Header: h, Body: io.NopCloser(strings.NewReader(string(x.Body))), Request: req}, nil
}

// storeSide files a testdata side's bundle, first seen at fixtureNow, and returns
// its record directory.
func storeSide(t *testing.T, root, side string) string {
	t.Helper()
	return storeFiles(t, root, readSide(t, side), fixtureNow)
}

func readSide(t *testing.T, side string) map[string][]byte {
	t.Helper()
	dir := filepath.Join("..", "..", "internal", "bundle", "testdata", side)
	files := map[string][]byte{}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		files[e.Name()] = b
	}
	return files
}

func storeFiles(t *testing.T, root string, files map[string][]byte, firstSeen time.Time) string {
	t.Helper()
	s, err := bundle.Verify(domain, files)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := archive.Store(root, files, s, "test", firstSeen); err != nil {
		t.Fatal(err)
	}
	return archive.Dir(root, s)
}

func sideBCompose(t *testing.T) map[[sha256.Size]byte][]byte {
	t.Helper()
	ac, err := os.ReadFile("testdata/app-compose-side-b.json")
	if err != nil {
		t.Fatal(err)
	}
	return map[[sha256.Size]byte][]byte{sha256.Sum256(ac): ac}
}

// sideBHash is the compose hash side-b's quote names.
func sideBHash(t *testing.T) [sha256.Size]byte {
	return [sha256.Size]byte(mustHex(t, "3f1c0132576848e2a482ff609b88029adf4b48bc121924cdf10a9d166429c09d"))
}

func TestCompleteRecordsAddsCompanionsOnce(t *testing.T) {
	root := t.TempDir()
	dir := storeSide(t, root, "side-b")
	rt := newReplay(t)
	f := &collateral.Fetcher{HTTP: &http.Client{Transport: rt}}
	now := time.Date(2026, 12, 7, 6, 0, 0, 0, time.UTC)

	if bad := completeRecords(context.Background(), root, domain, sideBCompose(t), map[string]bool{dir: true}, f, nil, now); bad != 0 {
		t.Fatalf("completeRecords reported %d errors", bad)
	}
	want, _ := os.ReadFile("testdata/app-compose-side-b.json")
	got, err := os.ReadFile(archive.AppComposeFile(root, "dstack", domain, sideBHash(t)))
	if err != nil || string(got) != string(want) {
		t.Fatalf("app-compose not filed verbatim under its hash: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, archive.CollateralDir, "20261207T060000Z.json")); err != nil {
		t.Fatalf("collateral capture not filed: %v", err)
	}
	if rt.calls != 4 {
		t.Errorf("fetched %d collateral items, want 4", rt.calls)
	}

	// A second run finds both present, fetches nothing and replaces nothing.
	calls := rt.calls
	if bad := completeRecords(context.Background(), root, domain, nil, nil, f, nil, now.Add(time.Hour)); bad != 0 {
		t.Fatalf("second run reported %d errors", bad)
	}
	if rt.calls != calls {
		t.Error("second run fetched collateral again")
	}
	if ents, _ := os.ReadDir(filepath.Join(dir, archive.CollateralDir)); len(ents) != 1 {
		t.Errorf("collateral/ holds %d files after the second run, want 1", len(ents))
	}
}

func TestCompleteRecordsRefusesAnAppComposeThatDoesNotMatch(t *testing.T) {
	root := t.TempDir()
	dir := storeSide(t, root, "side-c") // compose hash 777e1d…, not side-b's
	f := &collateral.Fetcher{HTTP: &http.Client{Transport: newReplay(t)}}

	// Written this run, and no side served its manifest: that is an error.
	bad := completeRecords(context.Background(), root, domain, sideBCompose(t), map[string]bool{dir: true}, f, nil, fixtureNow)
	if _, err := os.Stat(filepath.Join(archive.DomainDir(root, "dstack", domain), archive.AppComposeDir)); err == nil {
		t.Fatal("filed an app-compose that no record's quote names")
	}
	// Two errors: the missing manifest, and collateral for side-c's platform
	// (fmspc 90c06f…), which the side-b replay does not hold.
	if bad != 2 {
		t.Errorf("completeRecords reported %d errors, want 2", bad)
	}

	// After that run neither is an error: no side serving the manifest is a CVM
	// that is gone, and Intel not knowing the platform will not change.
	if bad := completeRecords(context.Background(), root, domain, nil, nil, f, nil, fixtureNow); bad != 0 {
		t.Errorf("later run: %d errors, want 0", bad)
	}
}

// A record is filed after a consistency check only, so its quote may be one this
// code cannot read. That fails the run that writes it, once; a record is never
// removed, so failing every later run would leave the job red for good.
func TestCompleteRecordsFailsAnUnreadableQuoteOnce(t *testing.T) {
	root := t.TempDir()
	files := readSide(t, "side-b")
	var q map[string]any
	if err := json.Unmarshal(files[bundle.QuoteName], &q); err != nil {
		t.Fatal(err)
	}
	// Cut the quote inside its signature data: report_data, all bundle.Verify
	// reads, is intact, but the PCK chain is gone.
	q["quote"] = q["quote"].(string)[:2*(48+584+4+200)]
	files[bundle.QuoteName], _ = json.Marshal(q)
	dir := storeFiles(t, root, files, fixtureNow)
	f := &collateral.Fetcher{HTTP: &http.Client{Transport: newReplay(t)}}

	if bad := completeRecords(context.Background(), root, domain, sideBCompose(t), map[string]bool{dir: true}, f, nil, fixtureNow); bad != 1 {
		t.Errorf("run that writes it: %d errors, want 1", bad)
	}
	for i := 0; i < 2; i++ {
		if bad := completeRecords(context.Background(), root, domain, sideBCompose(t), nil, f, nil, fixtureNow.Add(time.Duration(i)*time.Minute)); bad != 0 {
			t.Errorf("later run %d: %d errors, want 0", i, bad)
		}
	}
}

type failingTransport struct{}

func (failingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 503, Status: "503 Service Unavailable", Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
}

// A failure that may pass on retry keeps failing the run while the capture is
// still worth having, and stops failing it after collateralWindow.
func TestCompleteRecordsRetriesATransientFailureWithinTheWindow(t *testing.T) {
	f := &collateral.Fetcher{HTTP: &http.Client{Transport: failingTransport{}}}
	for _, tc := range []struct {
		name      string
		firstSeen time.Time
		want      int
	}{
		{"seen an hour ago", fixtureNow.Add(-time.Hour), 1},
		{"seen eight days ago", fixtureNow.Add(-8 * 24 * time.Hour), 0},
		{"first seen in the future", fixtureNow.Add(time.Hour), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			dir := storeFiles(t, root, readSide(t, "side-b"), tc.firstSeen)
			// Give it its app-compose so that only collateral is missing.
			if err := archive.AddAppCompose(root, "dstack", domain, sideBCompose(t)[sideBHash(t)]); err != nil {
				t.Fatal(err)
			}
			if bad := completeRecords(context.Background(), root, domain, nil, nil, f, nil, fixtureNow); bad != tc.want {
				t.Errorf("%d errors, want %d", bad, tc.want)
			}
			if archive.HasCollateral(dir) {
				t.Error("filed collateral although every fetch failed")
			}
		})
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestIndexListsWhatIsOnFile(t *testing.T) {
	root := t.TempDir()
	b := storeSide(t, root, "side-b")
	c := storeSide(t, root, "side-c")
	f := &collateral.Fetcher{HTTP: &http.Client{Transport: newReplay(t)}}
	completeRecords(context.Background(), root, domain, sideBCompose(t), nil, f, nil, fixtureNow)

	changed, err := archive.WriteIndex(root, "dstack", domain)
	if err != nil || !changed {
		t.Fatalf("WriteIndex = %v, %v; want a new index", changed, err)
	}
	path := filepath.Join(archive.DomainDir(root, "dstack", domain), archive.IndexName)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var idx archive.Index
	if err := json.Unmarshal(raw, &idx); err != nil {
		t.Fatal(err)
	}
	if idx.Version != 1 || idx.Platform != "dstack" || idx.Domain != domain || len(idx.Records) != 2 {
		t.Fatalf("index = %+v", idx)
	}
	byDir := map[string]archive.IndexRecord{}
	for i, r := range idx.Records {
		if i > 0 && r.NotBefore.Before(idx.Records[i-1].NotBefore) {
			t.Error("records are not in not_before order")
		}
		byDir[filepath.Join(archive.DomainDir(root, "dstack", domain), r.CertSHA256, r.QuoteSHA256)] = r
	}
	rb, rc := byDir[b], byDir[c]
	if rb.ComposeHash != "3f1c0132576848e2a482ff609b88029adf4b48bc121924cdf10a9d166429c09d" ||
		len(rb.Collateral) != 1 || rb.Collateral[0] != "20261207T060000Z.json" || !rb.FirstSeen.Equal(fixtureNow) {
		t.Errorf("side-b record = %+v", rb)
	}
	// side-c's platform is not in the replay, so it has no collateral yet.
	if !strings.HasPrefix(rc.ComposeHash, "777e1dad") || len(rc.Collateral) != 0 {
		t.Errorf("side-c record = %+v", rc)
	}
	if len(idx.AppCompose) != 1 || idx.AppCompose[0] != rb.ComposeHash {
		t.Errorf("app_compose = %v", idx.AppCompose)
	}
	// Every path the index leads to exists.
	for _, r := range idx.Records {
		for _, name := range r.Collateral {
			if _, err := os.Stat(filepath.Join(archive.DomainDir(root, "dstack", domain), r.CertSHA256, r.QuoteSHA256, archive.CollateralDir, name)); err != nil {
				t.Error(err)
			}
		}
	}

	// Nothing changed: the index is not rewritten.
	if changed, err := archive.WriteIndex(root, "dstack", domain); err != nil || changed {
		t.Fatalf("second WriteIndex = %v, %v; want unchanged", changed, err)
	}
	// A new capture changes it.
	if err := archive.AddCollateral(c, &collateral.Capture{CapturedAt: fixtureNow}); err != nil {
		t.Fatal(err)
	}
	if changed, err := archive.WriteIndex(root, "dstack", domain); err != nil || !changed {
		t.Fatalf("WriteIndex after a capture = %v, %v; want rewritten", changed, err)
	}
}

func TestIndexIsNotWrittenOverABrokenArchive(t *testing.T) {
	root := t.TempDir()
	dir := storeSide(t, root, "side-b")
	if _, err := archive.WriteIndex(root, "dstack", domain); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(archive.DomainDir(root, "dstack", domain), archive.IndexName)
	before, _ := os.ReadFile(path)
	if err := os.WriteFile(filepath.Join(dir, "bundle", bundle.QuoteName), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := archive.WriteIndex(root, "dstack", domain); err == nil {
		t.Fatal("indexed an archive whose bundle no longer verifies")
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Error("index changed")
	}
}

// fakeSigner returns a bundle-shaped document over whatever it is asked to sign, or
// fails, counting calls.
type fakeSigner struct {
	fail  bool
	hang  bool // wait for the context to end, as cosign in a device flow does
	calls int
	paths []string
}

func (s *fakeSigner) Sign(ctx context.Context, path string) ([]byte, error) {
	s.calls++
	s.paths = append(s.paths, path)
	if s.hang {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if s.fail {
		return nil, errors.New("no OIDC token")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	d := sha256.Sum256(b)
	return json.Marshal(map[string]any{
		"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": map[string]any{
			"certificate": map[string]any{"rawBytes": "MIIC"},
			"tlogEntries": []any{map[string]any{"logIndex": "1", "integratedTime": "1796630000"}},
		},
		"messageSignature": map[string]any{
			"messageDigest": map[string]any{"algorithm": "SHA2_256", "digest": base64.StdEncoding.EncodeToString(d[:])},
			"signature":     "MEUC",
		},
	})
}

// Every record gets a timestamp over its quote.json, once (GATEWAY-EVIDENCE.md §5.4),
// and the index names it.
func TestCompleteRecordsTimestampsOnce(t *testing.T) {
	root := t.TempDir()
	dir := storeSide(t, root, "side-b")
	f := &collateral.Fetcher{HTTP: &http.Client{Transport: newReplay(t)}}
	s := &fakeSigner{}
	if bad := completeRecords(context.Background(), root, domain, sideBCompose(t), map[string]bool{dir: true}, f, s, fixtureNow); bad != 0 {
		t.Fatalf("completeRecords reported %d errors", bad)
	}
	name := archive.TimestampFileName(fixtureNow)
	b, err := os.ReadFile(filepath.Join(dir, archive.TimestampDir, name))
	if err != nil {
		t.Fatalf("timestamp not filed: %v", err)
	}
	quote, _ := os.ReadFile(filepath.Join(dir, "bundle", bundle.QuoteName))
	if err := stamp.Check(b, quote); err != nil {
		t.Fatalf("the filed timestamp is not over quote.json: %v", err)
	}

	if bad := completeRecords(context.Background(), root, domain, nil, nil, f, s, fixtureNow.Add(time.Hour)); bad != 0 || s.calls != 1 {
		t.Fatalf("second run: %d errors, %d signing calls, want 0 and 1", bad, s.calls)
	}

	if _, err := archive.WriteIndex(root, "dstack", domain); err != nil {
		t.Fatal(err)
	}
	idx, _ := os.ReadFile(filepath.Join(archive.DomainDir(root, "dstack", domain), archive.IndexName))
	if !strings.Contains(string(idx), `"timestamps": [`+"\n"+`        "`+name+`"`) {
		t.Errorf("index.json does not list the timestamp:\n%s", idx)
	}
}

// A timestamp that cannot be obtained fails the run while the record is new, and is
// retried on every run after; a record past the window only warns.
func TestCompleteRecordsTimestampFailure(t *testing.T) {
	root := t.TempDir()
	dir := storeSide(t, root, "side-b")
	f := &collateral.Fetcher{HTTP: &http.Client{Transport: newReplay(t)}}
	s := &fakeSigner{fail: true}
	if bad := completeRecords(context.Background(), root, domain, sideBCompose(t), map[string]bool{dir: true}, f, s, fixtureNow); bad != 1 {
		t.Fatalf("new record: %d errors, want 1", bad)
	}
	if archive.HasTimestamp(dir) {
		t.Fatal("a failed signing left a timestamp")
	}
	late := fixtureNow.Add(collateralWindow + time.Hour)
	if bad := completeRecords(context.Background(), root, domain, nil, nil, f, s, late); bad != 0 {
		t.Fatalf("record past the window: %d errors, want 0", bad)
	}
	if s.calls != 2 {
		t.Fatalf("%d signing attempts, want one per run", s.calls)
	}
	s.fail = false
	if bad := completeRecords(context.Background(), root, domain, nil, nil, f, s, late); bad != 0 || !archive.HasTimestamp(dir) {
		t.Fatalf("retry: %d errors, timestamp filed %v", bad, archive.HasTimestamp(dir))
	}
}

// A signer that hangs until the run's deadline is tried once, after every record's
// collateral, so it cannot cost a record its capture. The deadline is not the
// records' fault: those it kept from a timestamp only warn, and the next run takes
// them up.
func TestCompleteRecordsSigningStopsAtTheRunDeadline(t *testing.T) {
	root := t.TempDir()
	b := storeSide(t, root, "side-b")
	c := storeSide(t, root, "side-c")
	f := &collateral.Fetcher{HTTP: &http.Client{Transport: newReplay(t)}}
	s := &fakeSigner{hang: true}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	bad := completeRecords(ctx, root, domain, nil, nil, f, s, fixtureNow)
	if s.calls != 1 {
		t.Fatalf("%d signing attempts, want 1", s.calls)
	}
	if bad != 0 {
		t.Fatalf("%d errors, want none: a record the deadline kept from a timestamp only warns", bad)
	}
	// The replay serves side-b's platform only, so side-c has no capture either way.
	if !archive.HasCollateral(b) {
		t.Error("side-b: no collateral; signing must not cost a record its capture")
	}
	for _, dir := range []string{b, c} {
		if archive.HasTimestamp(dir) {
			t.Errorf("%s: a timestamp was filed", dir)
		}
	}
}

// A record written this run is timestamped first, and the deadline keeping it from
// one fails the run: otherwise a run that always runs out would never say so.
func TestCompleteRecordsTimestampsNewRecordsFirst(t *testing.T) {
	root := t.TempDir()
	b := storeSide(t, root, "side-b")
	c := storeSide(t, root, "side-c")
	f := &collateral.Fetcher{HTTP: &http.Client{Transport: newReplay(t)}}
	for _, newDir := range []string{b, c} {
		s := &fakeSigner{fail: true}
		completeRecords(context.Background(), root, domain, nil, map[string]bool{newDir: true}, f, s, fixtureNow)
		if len(s.paths) != 1 || !strings.HasPrefix(s.paths[0], newDir) {
			t.Errorf("new record %s: signed %v first", filepath.Base(newDir), s.paths)
		}
	}

	s := &fakeSigner{hang: true}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	// As a new record side-c already fails twice (no side served its app-compose, and
	// the replay has no collateral for its platform); its timestamp makes the third.
	if bad := completeRecords(ctx, root, domain, nil, map[string]bool{c: true}, f, s, fixtureNow); bad != 3 {
		t.Errorf("new record cut off by the deadline: %d errors, want 3", bad)
	}
}

// A signer that fails on its own, not at the deadline, fails the run once while the
// record is young; the records it kept from being tried only warn.
func TestCompleteRecordsSignerFailureFailsOnce(t *testing.T) {
	root := t.TempDir()
	storeSide(t, root, "side-b")
	storeSide(t, root, "side-c")
	f := &collateral.Fetcher{HTTP: &http.Client{Transport: newReplay(t)}}
	s := &fakeSigner{fail: true}
	if bad := completeRecords(context.Background(), root, domain, nil, nil, f, s, fixtureNow); bad != 1 || s.calls != 1 {
		t.Fatalf("%d errors, %d signing attempts; want 1 and 1", bad, s.calls)
	}
}
