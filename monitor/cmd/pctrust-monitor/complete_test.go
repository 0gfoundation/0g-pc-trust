package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

func TestCompleteRecordsAddsCompanionsOnce(t *testing.T) {
	root := t.TempDir()
	dir := storeSide(t, root, "side-b")
	rt := newReplay(t)
	f := &collateral.Fetcher{HTTP: &http.Client{Transport: rt}}
	now := time.Date(2026, 12, 7, 6, 0, 0, 0, time.UTC)

	if bad := completeRecords(context.Background(), root, domain, sideBCompose(t), map[string]bool{dir: true}, f, now); bad != 0 {
		t.Fatalf("completeRecords reported %d errors", bad)
	}
	want, _ := os.ReadFile("testdata/app-compose-side-b.json")
	got, err := os.ReadFile(filepath.Join(dir, archive.AppComposeName))
	if err != nil || string(got) != string(want) {
		t.Fatalf("app-compose.json not filed verbatim: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, archive.CollateralDir, "20261207T060000Z.json")); err != nil {
		t.Fatalf("collateral capture not filed: %v", err)
	}
	if rt.calls != 4 {
		t.Errorf("fetched %d collateral items, want 4", rt.calls)
	}

	// A second run finds both present, fetches nothing and replaces nothing.
	calls := rt.calls
	if bad := completeRecords(context.Background(), root, domain, nil, nil, f, now.Add(time.Hour)); bad != 0 {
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
	bad := completeRecords(context.Background(), root, domain, sideBCompose(t), map[string]bool{dir: true}, f, fixtureNow)
	if archive.HasAppCompose(dir) {
		t.Fatal("filed an app-compose.json that does not hash to the record's compose hash")
	}
	// Two errors: the missing manifest, and collateral for side-c's platform
	// (fmspc 90c06f…), which the side-b replay does not hold.
	if bad != 2 {
		t.Errorf("completeRecords reported %d errors, want 2", bad)
	}

	// After that run neither is an error: no side serving the manifest is a CVM
	// that is gone, and Intel not knowing the platform will not change.
	if bad := completeRecords(context.Background(), root, domain, nil, nil, f, fixtureNow); bad != 0 {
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

	if bad := completeRecords(context.Background(), root, domain, sideBCompose(t), map[string]bool{dir: true}, f, fixtureNow); bad != 1 {
		t.Errorf("run that writes it: %d errors, want 1", bad)
	}
	for i := 0; i < 2; i++ {
		if bad := completeRecords(context.Background(), root, domain, sideBCompose(t), nil, f, fixtureNow.Add(time.Duration(i)*time.Minute)); bad != 0 {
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
			if err := archive.AddAppCompose(dir, sideBCompose(t)[[sha256.Size]byte(mustHex(t, "3f1c0132576848e2a482ff609b88029adf4b48bc121924cdf10a9d166429c09d"))]); err != nil {
				t.Fatal(err)
			}
			if bad := completeRecords(context.Background(), root, domain, nil, nil, f, fixtureNow); bad != tc.want {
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
