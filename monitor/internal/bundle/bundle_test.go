package bundle

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const domain = "router-api.0g.ai"

// The testdata bundles were served by the two live mainnet sides on 2026-12-07.
func load(t *testing.T, side string) map[string][]byte {
	t.Helper()
	dir := filepath.Join("testdata", side)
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

func TestVerifyLiveBundles(t *testing.T) {
	// cert_sha256 / spki_sha256 for side b are the values Certificate Transparency
	// (Cert Spotter) reports for the 2026-12-03 Let's Encrypt issuance.
	want := map[string][2]string{
		"side-b": {"0a1cf742c3c1403b45b738afd0bcea352a9cd991d71afd967be48eab25e37982", "336ddeae304fe5296ed617d155f026ac6bda8f2e3854dad4456a8e3e7da5eacf"},
	}
	for _, side := range []string{"side-b", "side-c"} {
		s, err := Verify(domain, load(t, side))
		if err != nil {
			t.Fatalf("%s: %v", side, err)
		}
		if s.Platform != "dstack" || len(s.CertSHA256) != 64 || len(s.SPKISHA256) != 64 {
			t.Fatalf("%s: bad summary %+v", side, s)
		}
		if w, ok := want[side]; ok && (s.CertSHA256 != w[0] || s.SPKISHA256 != w[1]) {
			t.Fatalf("%s: got cert %s spki %s, want %v", side, s.CertSHA256, s.SPKISHA256, w)
		}
	}
}

func TestVerifyRejects(t *testing.T) {
	cases := map[string]func(f map[string][]byte){
		"missing manifest": func(f map[string][]byte) { delete(f, ManifestName) },
		"missing quote":    func(f map[string][]byte) { delete(f, QuoteName) },
		"missing cert":     func(f map[string][]byte) { delete(f, CertName(domain)) },
		"tampered cert": func(f map[string][]byte) {
			f[CertName(domain)] = append(f[CertName(domain)], '\n')
		},
		"tampered account": func(f map[string][]byte) { f[AccountName] = []byte("{}") },
		"manifest rewritten to match tampered files": func(f map[string][]byte) {
			// Every digest matches again, but the quote does not bind this manifest.
			f[AccountName] = []byte(`{"tampered":true}`)
			var b strings.Builder
			for _, n := range []string{AccountName, CertName(domain)} {
				sum := sha256.Sum256(f[n])
				b.WriteString(hex.EncodeToString(sum[:]) + "  " + n + "\n")
			}
			f[ManifestName] = []byte(b.String())
		},
		"json report_data disagrees with quote": func(f map[string][]byte) {
			var q map[string]any
			_ = json.Unmarshal(f[QuoteName], &q)
			q["report_data"] = strings.Repeat("00", 64)
			f[QuoteName], _ = json.Marshal(q)
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := load(t, "side-b")
			mutate(f)
			if _, err := Verify(domain, f); err == nil {
				t.Fatal("verified a broken bundle")
			}
		})
	}
	t.Run("wrong domain", func(t *testing.T) {
		f := load(t, "side-b")
		f[CertName("example.com")] = f[CertName(domain)]
		if _, err := Verify("example.com", f); err == nil {
			t.Fatal("verified a bundle for a domain its manifest does not name")
		}
	})
}

func TestParseManifest(t *testing.T) {
	d := strings.Repeat("ab", 32)
	good := []string{d + "  a.pem\n", d + " *a.pem\r\n", "\n" + d + "  a.pem\n\n"}
	for _, m := range good {
		if _, err := ParseManifest([]byte(m)); err != nil {
			t.Errorf("%q: %v", m, err)
		}
	}
	bad := []string{
		"",
		`\` + d + "  a\\nb\n",
		d + "  ../x\n",
		d + "  /etc/passwd\n",
		d + "  .hidden\n",
		d + " a.pem\n",
		"zz  a.pem\n",
		d + "  a.pem\n" + d + "  a.pem\n",
	}
	for _, m := range bad {
		if _, err := ParseManifest([]byte(m)); err == nil {
			t.Errorf("%q: accepted", m)
		}
	}
}
