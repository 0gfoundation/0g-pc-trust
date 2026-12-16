package cthistory

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const domain = "router-api.0g.ai"

// fixture is what Cert Spotter answered for router-api.0g.ai on 2026-12-16
// (match_wildcards, expand=dns_names,issuer,cert_der): certificates and
// precertificates from four CAs, for the domain and for *.0g.ai.
type fixtureIssuance struct {
	ID         string   `json:"id"`
	TBSSHA256  string   `json:"tbs_sha256"`
	CertSHA256 string   `json:"cert_sha256"`
	DNSNames   []string `json:"dns_names"`
	CertDER    string   `json:"cert_der"`
}

func loadFixture(t *testing.T) []fixtureIssuance {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "certspotter-router-api.0g.ai.json"))
	if err != nil {
		t.Fatal(err)
	}
	var iss []fixtureIssuance
	if err := json.Unmarshal(b, &iss); err != nil {
		t.Fatal(err)
	}
	if len(iss) == 0 {
		t.Fatal("empty fixture")
	}
	return iss
}

func der(t *testing.T, is fixtureIssuance) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(is.CertDER)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// pick returns the first fixture issuance with the given kind and exact names.
func pick(t *testing.T, precert bool, names string) []byte {
	t.Helper()
	for _, is := range loadFixture(t) {
		b := der(t, is)
		s, err := Summarize(b)
		if err != nil {
			t.Fatal(err)
		}
		if s.Precert == precert && strings.Join(s.DNSNames, ",") == names {
			return b
		}
	}
	t.Fatalf("no fixture with precert=%v names=%s", precert, names)
	return nil
}

func TestTBSMatchesCertSpotter(t *testing.T) {
	kinds := map[bool]int{}
	for _, is := range loadFixture(t) {
		b := der(t, is)
		s, err := Summarize(b)
		if err != nil {
			t.Fatalf("%s: %v", is.ID, err)
		}
		kinds[s.Precert]++
		if s.CertSHA256 != is.CertSHA256 {
			t.Errorf("%s: cert sha256 %s, Cert Spotter says %s", is.ID, s.CertSHA256, is.CertSHA256)
		}
		if s.TBSSHA256 != is.TBSSHA256 {
			t.Errorf("%s (precert %v): tbs sha256 %s, Cert Spotter says %s", is.ID, s.Precert, s.TBSSHA256, is.TBSSHA256)
		}
	}
	if kinds[true] == 0 || kinds[false] == 0 {
		t.Fatalf("fixture should hold both certificates and precertificates: %v", kinds)
	}
}

// selfSigned makes a certificate from tmpl with extra extensions, signed by key.
func selfSigned(t *testing.T, key *ecdsa.PrivateKey, tmpl x509.Certificate, extra ...pkix.Extension) []byte {
	t.Helper()
	tmpl.ExtraExtensions = extra
	b, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestTBSSharedByCertificateAndPrecertificate(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     []string{domain},
		NotBefore:    time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC),
	}
	poison := pkix.Extension{Id: oidPoison, Critical: true, Value: []byte{0x05, 0x00}}
	scts := pkix.Extension{Id: oidSCTList, Value: []byte{0x04, 0x02, 0x00, 0x00}}

	pre, err := Summarize(selfSigned(t, key, tmpl, poison))
	if err != nil {
		t.Fatal(err)
	}
	final, err := Summarize(selfSigned(t, key, tmpl, scts))
	if err != nil {
		t.Fatal(err)
	}
	if !pre.Precert || final.Precert {
		t.Fatalf("precert flags: %v, %v", pre.Precert, final.Precert)
	}
	if pre.TBSSHA256 != final.TBSSHA256 {
		t.Fatalf("a certificate and its precertificate differ: %s, %s", pre.TBSSHA256, final.TBSSHA256)
	}
	if pre.CertSHA256 == final.CertSHA256 {
		t.Fatal("two different DERs with one SHA-256")
	}
	other := tmpl
	other.SerialNumber = big.NewInt(43)
	o, err := Summarize(selfSigned(t, key, other, scts))
	if err != nil {
		t.Fatal(err)
	}
	if o.TBSSHA256 == final.TBSSHA256 {
		t.Fatal("another issuance has the same tbs sha256")
	}
}

// With no extension but the poison, the extensions field goes altogether: the
// result is the TBSCertificate of the same certificate issued with none.
func TestTBSWithNoExtensionLeft(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: domain},
		NotBefore:    time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC),
	}
	bare := selfSigned(t, key, tmpl)
	c, err := x509.ParseCertificate(bare)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Extensions) != 0 {
		t.Fatalf("test certificate has %d extensions", len(c.Extensions))
	}
	want := sha256.Sum256(c.RawTBSCertificate)
	got, err := TBSSHA256(selfSigned(t, key, tmpl, pkix.Extension{Id: oidPoison, Critical: true, Value: []byte{0x05, 0x00}}))
	if err != nil {
		t.Fatal(err)
	}
	if got != hex.EncodeToString(want[:]) {
		t.Fatalf("got %s, want %x", got, want)
	}
}

func TestCovers(t *testing.T) {
	for _, c := range []struct {
		names  []string
		domain string
		want   bool
	}{
		{[]string{"router-api.0g.ai"}, "router-api.0g.ai", true},
		{[]string{"ROUTER-API.0g.ai."}, "router-api.0g.ai", true},
		{[]string{"*.0g.ai", "0g.ai"}, "router-api.0g.ai", true},
		{[]string{"0g.ai"}, "router-api.0g.ai", false},
		{[]string{"*.0g.ai"}, "a.router-api.0g.ai", false}, // a wildcard covers one label
		{[]string{"*.router-api.0g.ai"}, "router-api.0g.ai", false},
		{[]string{"*.ai"}, "0g.ai", true},
		{[]string{"other.0g.ai"}, "router-api.0g.ai", false},
		{nil, "router-api.0g.ai", false},
	} {
		if got := Covers(c.names, c.domain); got != c.want {
			t.Errorf("Covers(%v, %s) = %v, want %v", c.names, c.domain, got, c.want)
		}
	}
}

var now = time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)

func TestStoreLoadIndex(t *testing.T) {
	root := t.TempDir()
	cert := pick(t, false, domain)
	wild := pick(t, true, "*.0g.ai,0g.ai")

	s, wrote, err := Store(root, domain, cert, "test", now)
	if err != nil || !wrote {
		t.Fatalf("Store: wrote %v, %v", wrote, err)
	}
	if _, wrote, err := Store(root, domain, cert, "test", now.Add(time.Hour)); err != nil || wrote {
		t.Fatalf("second Store: wrote %v, %v", wrote, err)
	}
	if _, wrote, err := Store(root, domain, wild, "test", now); err != nil || !wrote {
		t.Fatalf("Store of a covering wildcard precertificate: wrote %v, %v", wrote, err)
	}

	got, err := os.ReadFile(filepath.Join(Dir(root, domain, s.CertSHA256), CertName))
	if err != nil || string(got) != string(cert) {
		t.Fatalf("cert.der is not the DER byte for byte (%v)", err)
	}
	entries, _, err := Load(root, domain)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("%d entries", len(entries))
	}
	for _, e := range entries {
		if !e.FirstSeen.Equal(now) {
			t.Errorf("%s: first seen %s; a second Store must not rewrite it", e.Dir, e.FirstSeen)
		}
	}

	changed, err := WriteIndex(root, domain)
	if err != nil || !changed {
		t.Fatalf("WriteIndex: %v, %v", changed, err)
	}
	if changed, err := WriteIndex(root, domain); err != nil || changed {
		t.Fatalf("WriteIndex over unchanged records: %v, %v", changed, err)
	}
	b, err := os.ReadFile(filepath.Join(DomainDir(root, domain), IndexName))
	if err != nil {
		t.Fatal(err)
	}
	var idx Index
	if err := json.Unmarshal(b, &idx); err != nil {
		t.Fatal(err)
	}
	if idx.Domain != domain || len(idx.Records) != 2 || !idx.Records[0].NotBefore.Before(idx.Records[1].NotBefore) {
		t.Fatalf("index: %+v", idx)
	}
	if !strings.Contains(string(b), `"first_seen"`) || !strings.Contains(string(b), `"precert": true`) {
		t.Fatalf("index lacks fields:\n%s", b)
	}
}

func TestStoreRefusesWhatDoesNotCoverTheDomain(t *testing.T) {
	root := t.TempDir()
	_, wrote, err := Store(root, "router-api.example.com", pick(t, false, domain), "test", now)
	if !errors.Is(err, ErrNotCovered) || wrote {
		t.Fatalf("wrote %v, err %v; want ErrNotCovered", wrote, err)
	}
	if _, err := os.Stat(DomainDir(root, "router-api.example.com")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("something was written for the domain: %v", err)
	}
}

func TestLoadRejectsChangedRecords(t *testing.T) {
	cert := pick(t, false, domain)
	other := pick(t, true, "*.0g.ai,0g.ai")
	for name, change := range map[string]func(t *testing.T, root, dir string){
		"meta summary edited": func(t *testing.T, root, dir string) {
			p := filepath.Join(dir, MetaName)
			b, _ := os.ReadFile(p)
			var m Meta
			json.Unmarshal(b, &m)
			m.Summary.NotAfter = m.Summary.NotAfter.Add(-30 * 24 * time.Hour)
			b, _ = json.Marshal(m)
			os.WriteFile(p, b, 0o644)
		},
		"DER replaced": func(t *testing.T, root, dir string) {
			os.WriteFile(filepath.Join(dir, CertName), other, 0o644)
		},
		"directory renamed": func(t *testing.T, root, dir string) {
			os.Rename(dir, filepath.Join(filepath.Dir(dir), strings.Repeat("0", 64)))
		},
		"meta missing first_seen": func(t *testing.T, root, dir string) {
			p := filepath.Join(dir, MetaName)
			b, _ := os.ReadFile(p)
			var m Meta
			json.Unmarshal(b, &m)
			m.FirstSeen = time.Time{}
			b, _ = json.Marshal(m)
			os.WriteFile(p, b, 0o644)
		},
		"timestamp over another file": func(t *testing.T, root, dir string) {
			if _, err := AddTimestamp(dir, fakeBundle([]byte("something else")), now); err != nil {
				t.Fatal(err)
			}
		},
		"timestamp over meta.json, not cert.der": func(t *testing.T, root, dir string) {
			meta, err := os.ReadFile(filepath.Join(dir, MetaName))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := AddTimestamp(dir, fakeBundle(meta), now); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			s, _, err := Store(root, domain, cert, "test", now)
			if err != nil {
				t.Fatal(err)
			}
			kept, _, err := Store(root, domain, other, "test", now)
			if err != nil {
				t.Fatal(err)
			}
			if entries, bad, err := Load(root, domain); err != nil || len(bad) != 0 || len(entries) != 2 {
				t.Fatalf("before the change: %d records, bad %v, %v", len(entries), bad, err)
			}
			if _, err := WriteIndex(root, domain); err != nil {
				t.Fatal(err)
			}
			change(t, root, Dir(root, domain, s.CertSHA256))
			entries, bad, err := Load(root, domain)
			if err != nil {
				t.Fatal(err)
			}
			if len(bad) != 1 {
				t.Fatalf("Load accepted a changed record: bad %v", bad)
			}
			// The record that was not changed still loads.
			if len(entries) != 1 || entries[0].Summary.CertSHA256 != kept.CertSHA256 {
				t.Fatalf("the unchanged record did not load: %+v", entries)
			}
			// The changed one keeps its last listing in the index, marked, unless its
			// directory is gone (renamed): then there is no record of it to list.
			if changed, err := WriteIndex(root, domain); err != nil || !changed {
				t.Fatalf("WriteIndex: changed %v, %v", changed, err)
			}
			idx, err := BuildIndex(root, domain)
			if err != nil {
				t.Fatal(err)
			}
			listed := map[string]string{}
			for _, r := range idx.Records {
				listed[r.CertSHA256] = r.Problem
			}
			if p, ok := listed[kept.CertSHA256]; !ok || p != "" {
				t.Fatalf("unchanged record: listed %v, problem %q", ok, p)
			}
			p, ok := listed[s.CertSHA256]
			if name == "directory renamed" {
				if ok || len(idx.Records) != 1 {
					t.Fatalf("index: %+v", idx.Records)
				}
			} else if !ok || p == "" || strings.Contains(p, root) || len(idx.Records) != 2 {
				t.Fatalf("changed record: listed %v, problem %q; index %+v", ok, p, idx.Records)
			}
			// A second run with nothing changed writes the same index.
			if changed, err := WriteIndex(root, domain); err != nil || changed {
				t.Fatalf("WriteIndex again: changed %v, %v", changed, err)
			}
		})
	}
}

// fakeBundle has the shape stamp.Check wants, over artifact.
func fakeBundle(artifact []byte) []byte {
	sum := sha256.Sum256(artifact)
	b, _ := json.Marshal(map[string]any{
		"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": map[string]any{
			"certificate": map[string]any{"rawBytes": "MIIB"},
			"tlogEntries": []any{map[string]any{"integratedTime": "1765872000"}},
		},
		"messageSignature": map[string]any{
			"messageDigest": map[string]any{"algorithm": "SHA2_256", "digest": base64.StdEncoding.EncodeToString(sum[:])},
			"signature":     "MEUC",
		},
	})
	return b
}

func TestTimestamps(t *testing.T) {
	root := t.TempDir()
	s, _, err := Store(root, domain, pick(t, false, domain), "test", now)
	if err != nil {
		t.Fatal(err)
	}
	dir := Dir(root, domain, s.CertSHA256)
	if HasTimestamp(dir) {
		t.Fatal("a new record has a timestamp")
	}
	der, err := os.ReadFile(filepath.Join(dir, CertName))
	if err != nil {
		t.Fatal(err)
	}
	name, err := AddTimestamp(dir, fakeBundle(der), now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AddTimestamp(dir, fakeBundle(der), now); err == nil {
		t.Fatal("a timestamp file was replaced")
	}
	if !HasTimestamp(dir) {
		t.Fatal("HasTimestamp after AddTimestamp")
	}
	entries, _, err := Load(root, domain)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || len(entries[0].Timestamps) != 1 || entries[0].Timestamps[0] != name {
		t.Fatalf("entries: %+v", entries)
	}
}
