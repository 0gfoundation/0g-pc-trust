package archive

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/0gfoundation/0g-pc-trust/monitor/internal/bundle"
)

const domain = "router-api.0g.ai"

func serveTestdata(t *testing.T, side string) *httptest.Server {
	t.Helper()
	dir := filepath.Join("..", "bundle", "testdata", side)
	return httptest.NewServer(http.StripPrefix("/evidences/", http.FileServer(http.Dir(dir))))
}

func TestFetchStoreLoad(t *testing.T) {
	root := t.TempDir()
	for _, side := range []string{"side-b", "side-c"} {
		srv := serveTestdata(t, side)
		files, err := Fetch(context.Background(), srv.Client(), srv.URL+"/evidences/")
		srv.Close()
		if err != nil {
			t.Fatalf("%s: fetch: %v", side, err)
		}
		s, err := bundle.Verify(domain, files)
		if err != nil {
			t.Fatalf("%s: verify: %v", side, err)
		}
		now := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
		wrote, others, err := Store(root, files, s, side, now)
		if err != nil || !wrote || others != 0 {
			t.Fatalf("%s: store: wrote=%v others=%d err=%v", side, wrote, others, err)
		}
		// Write-once: storing again changes nothing.
		if wrote, _, err := Store(root, files, s, "elsewhere", now.Add(time.Hour)); err != nil || wrote {
			t.Fatalf("%s: second store: wrote=%v err=%v", side, wrote, err)
		}
	}
	got, err := Load(root, "dstack", domain)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("loaded %d bundles, want 2", len(got))
	}

	// Tampering with a stored file makes Load fail.
	f := filepath.Join(got[0].Dir, "bundle", bundle.AccountName)
	if err := os.WriteFile(f, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(root, "dstack", domain); err == nil {
		t.Fatal("loaded a tampered archive")
	}
}

// A forged bundle written first for a public certificate must not shut out the
// genuine one: both are kept, and the second is reported.
func TestStoreKeepsEveryBundleForACertificate(t *testing.T) {
	root := t.TempDir()
	genuine := readSide(t, "side-b")
	s, err := bundle.Verify(domain, genuine)
	if err != nil {
		t.Fatal(err)
	}
	forged := forgeQuote(t, genuine)
	fs, err := bundle.Verify(domain, forged)
	if err != nil {
		t.Fatalf("forged bundle should pass the structural checks: %v", err)
	}
	if fs.CertSHA256 != s.CertSHA256 || fs.QuoteSHA256 == s.QuoteSHA256 {
		t.Fatal("forgery should share the certificate and differ in the quote")
	}
	now := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	if wrote, others, err := Store(root, forged, fs, "attacker", now); err != nil || !wrote || others != 0 {
		t.Fatalf("forged store: %v %d %v", wrote, others, err)
	}
	wrote, others, err := Store(root, genuine, s, "side-b", now)
	if err != nil || !wrote || others != 1 {
		t.Fatalf("genuine store: wrote=%v others=%d err=%v", wrote, others, err)
	}
	got, err := Load(root, "dstack", domain)
	if err != nil || len(got) != 2 {
		t.Fatalf("loaded %d, %v", len(got), err)
	}
}

func readSide(t *testing.T, side string) map[string][]byte {
	t.Helper()
	dir := filepath.Join("..", "bundle", "testdata", side)
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		files[e.Name()] = b
	}
	return files
}

// forgeQuote replaces the quote with a zero-filled one that carries only the
// header and the right report_data: no signature, no measurements.
func forgeQuote(t *testing.T, files map[string][]byte) map[string][]byte {
	t.Helper()
	rd, err := bundle.QuoteReportData(files[bundle.QuoteName])
	if err != nil {
		t.Fatal(err)
	}
	q := make([]byte, 632)
	binary.LittleEndian.PutUint16(q[0:], 4)    // version
	binary.LittleEndian.PutUint32(q[4:], 0x81) // TEE type: TDX
	copy(q[48+520:], rd)                       // report_data
	doc, _ := json.Marshal(map[string]string{"quote": hex.EncodeToString(q), "report_data": hex.EncodeToString(rd)})
	out := map[string][]byte{}
	for k, v := range files {
		out[k] = v
	}
	out[bundle.QuoteName] = doc
	return out
}

func TestFetchRefusesPathTraversal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("abababababababababababababababababababababababababababababababab  ../secret\n"))
	}))
	defer srv.Close()
	if _, err := Fetch(context.Background(), srv.Client(), srv.URL+"/evidences/"); err == nil {
		t.Fatal("followed a manifest entry outside /evidences/")
	}
}

func TestLoadMissingArchive(t *testing.T) {
	got, err := Load(t.TempDir(), "dstack", domain)
	if err != nil || got != nil {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestAppComposeURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://9a2ad9-443s.dstack-pha1-prod5.phala.network/evidences/": "https://9a2ad9-443s.dstack-pha1-prod5.phala.network/v1/gateway/app-compose",
		"https://h.example/evidences":                                    "https://h.example/v1/gateway/app-compose",
		"https://h.example/x/evidences/?q=1":                             "https://h.example/x/v1/gateway/app-compose",
	} {
		got, err := AppComposeURL(in)
		if err != nil || got != want {
			t.Errorf("AppComposeURL(%s) = %s, %v; want %s", in, got, err, want)
		}
	}
	if _, err := AppComposeURL("https://h.example/other/"); err == nil {
		t.Error("accepted a URL that is not an evidence directory")
	}
}

func TestAddAppComposeFilesByHash(t *testing.T) {
	root := t.TempDir()
	b := []byte("manifest")
	h := sha256.Sum256(b)
	if HasAppCompose(root, "dstack", "d.example", h) {
		t.Fatal("empty archive reports an app-compose")
	}
	if err := AddAppCompose(root, "dstack", "d.example", b); err != nil {
		t.Fatal(err)
	}
	if err := AddAppCompose(root, "dstack", "d.example", b); err == nil {
		t.Fatal("wrote an app-compose that was already on file")
	}
	f := AppComposeFile(root, "dstack", "d.example", h)
	if got, _ := os.ReadFile(f); string(got) != "manifest" || !HasAppCompose(root, "dstack", "d.example", h) {
		t.Fatalf("%s = %q", f, got)
	}
	if filepath.Base(f) != hex.EncodeToString(h[:])+".json" {
		t.Errorf("filed as %s", f)
	}
	if ents, _ := os.ReadDir(filepath.Dir(f)); len(ents) != 1 {
		t.Errorf("app-compose/ holds %d entries, want 1 (temporary file left behind?)", len(ents))
	}
}

func TestLoadRefusesAMisnamedAppCompose(t *testing.T) {
	root := t.TempDir()
	if err := AddAppCompose(root, "dstack", "d.example", []byte("manifest")); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(root, "dstack", "d.example"); err != nil {
		t.Fatalf("Load: %v", err)
	}
	other := sha256.Sum256([]byte("other"))
	if err := os.WriteFile(AppComposeFile(root, "dstack", "d.example", other), []byte("manifest"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(root, "dstack", "d.example"); err == nil {
		t.Fatal("Load accepted an app-compose not named by its SHA-256")
	}
}
