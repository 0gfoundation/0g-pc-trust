package cthistory

import (
	"crypto/sha256"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// What meta.json says was derived by the Go release that filed the record. A later
// release may format the issuer differently, or refuse to parse a certificate at
// all (Go 1.23 began refusing negative serial numbers): neither changes the
// evidence, so neither may fail the record.

func editMeta(t *testing.T, dir string, edit func(*Meta)) {
	t.Helper()
	p := filepath.Join(dir, MetaName)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var m Meta
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	edit(&m)
	if b, err = json.MarshalIndent(m, "", "  "); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadOnlyWarnsAboutDisplayFields(t *testing.T) {
	root := t.TempDir()
	s, _, err := Store(root, domain, pick(t, false, domain), "test", now)
	if err != nil {
		t.Fatal(err)
	}
	editMeta(t, Dir(root, domain, s.CertSHA256), func(m *Meta) {
		m.Summary.Issuer = "C=US, O=Let's Encrypt, CN=" + strings.ToUpper(m.Summary.Issuer)
		m.Summary.DNSNames = append([]string{"www." + domain}, m.Summary.DNSNames...)
	})
	entries, bad, err := Load(root, domain)
	if err != nil || len(bad) != 0 || len(entries) != 1 {
		t.Fatalf("%d records, bad %v, %v; a display field formatted otherwise failed the record", len(entries), bad, err)
	}
	e := entries[0]
	if len(e.Warnings) == 0 {
		t.Fatal("no warning about meta.json's issuer and names")
	}
	if e.Summary.Issuer != s.Issuer || strings.Join(e.Summary.DNSNames, ",") != domain {
		t.Fatalf("listed %q %v, want what cert.der says: %q %s", e.Summary.Issuer, e.Summary.DNSNames, s.Issuer, domain)
	}
}

// negativeSerial returns der with its serial number made negative, which this Go
// (go.mod 1.24) refuses to parse, and which TBSSHA256 still reads.
func negativeSerial(t *testing.T, der []byte) []byte {
	t.Helper()
	var cert struct{ TBS, Algorithm, Signature asn1.RawValue }
	if _, err := asn1.Unmarshal(der, &cert); err != nil {
		t.Fatal(err)
	}
	var fields []byte
	n := 0
	for rest := cert.TBS.Bytes; len(rest) > 0; n++ {
		var f asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &f); err != nil {
			t.Fatal(err)
		}
		if n == 1 { // version [0], then serialNumber
			if f.Tag != asn1.TagInteger || len(f.Bytes) < 2 {
				t.Fatalf("field 1 is not a serial: %+v", f)
			}
			v := append([]byte{0x80}, f.Bytes[1:]...)
			if f.Bytes[0] != 0 {
				v = append([]byte{f.Bytes[0] | 0x80}, f.Bytes[1:]...)
			}
			b, err := asn1.Marshal(asn1.RawValue{Tag: asn1.TagInteger, Bytes: v})
			if err != nil {
				t.Fatal(err)
			}
			fields = append(fields, b...)
			continue
		}
		fields = append(fields, f.FullBytes...)
	}
	tbs, err := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: fields})
	if err != nil {
		t.Fatal(err)
	}
	out, err := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true,
		Bytes: append(append(tbs, cert.Algorithm.FullBytes...), cert.Signature.FullBytes...)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Summarize(out); err == nil {
		t.Fatal("this build parses a negative serial; the test needs a DER it refuses")
	}
	return out
}

// fileByHand writes a record as an earlier build that could parse der would have.
func fileByHand(t *testing.T, root string, der []byte, s Summary) string {
	t.Helper()
	sum := sha256.Sum256(der)
	s.CertSHA256 = hex.EncodeToString(sum[:])
	dir := Dir(root, domain, s.CertSHA256)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, CertName), der, 0o644); err != nil {
		t.Fatal(err)
	}
	m, _ := json.MarshalIndent(Meta{FirstSeen: now, Source: "test", Summary: &s}, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, MetaName), m, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestARecordThisBuildCannotParse(t *testing.T) {
	orig := pick(t, false, domain)
	s, err := Summarize(orig)
	if err != nil {
		t.Fatal(err)
	}
	refused := negativeSerial(t, orig)
	tbs, err := TBSSHA256(refused)
	if err != nil {
		t.Fatal(err)
	}
	s.TBSSHA256 = tbs
	s.Serial = "-" + s.Serial

	t.Run("it loads as meta.json lists it, with a warning", func(t *testing.T) {
		root := t.TempDir()
		dir := fileByHand(t, root, refused, *s)
		if _, err := AddTimestamp(dir, fakeBundle(refused), now); err != nil {
			t.Fatal(err)
		}
		entries, bad, err := Load(root, domain)
		if err != nil || len(bad) != 0 || len(entries) != 1 {
			t.Fatalf("%d records, bad %v, %v; a certificate this build cannot parse failed the record", len(entries), bad, err)
		}
		e := entries[0]
		if len(e.Warnings) == 0 || !strings.Contains(e.Warnings[0], "negative serial") {
			t.Fatalf("warnings %q, want one saying why cert.der did not parse", e.Warnings)
		}
		if e.Summary.CertSHA256 != filepath.Base(dir) || e.Summary.Issuer != s.Issuer || len(e.Timestamps) != 1 {
			t.Fatalf("listed %+v", e)
		}
	})

	t.Run("Store of it, on file already, does not fail", func(t *testing.T) {
		root := t.TempDir()
		fileByHand(t, root, refused, *s)
		if _, wrote, err := Store(root, domain, refused, "test", now); err != nil || wrote {
			t.Fatalf("Store of a DER on file: wrote %v, %v", wrote, err)
		}
	})

	// What can still be checked against the bytes still fails the record.
	for name, edit := range map[string]func(*Summary){
		"tbs_sha256":   func(s *Summary) { s.TBSSHA256 = strings.Repeat("0", 64) },
		"not covering": func(s *Summary) { s.DNSNames = []string{"example.com"} },
	} {
		t.Run("meta.json's "+name+" is still checked", func(t *testing.T) {
			root := t.TempDir()
			bad := *s
			edit(&bad)
			fileByHand(t, root, refused, bad)
			if entries, broken, err := Load(root, domain); err != nil || len(broken) != 1 || len(entries) != 0 {
				t.Fatalf("%d records, bad %v, %v; want the record refused", len(entries), broken, err)
			}
		})
	}
}
