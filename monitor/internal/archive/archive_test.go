package archive

import (
	"context"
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
		wrote, err := Store(root, files, s, side, now)
		if err != nil || !wrote {
			t.Fatalf("%s: store: wrote=%v err=%v", side, wrote, err)
		}
		// Write-once: storing again changes nothing.
		if wrote, err := Store(root, files, s, "elsewhere", now.Add(time.Hour)); err != nil || wrote {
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
