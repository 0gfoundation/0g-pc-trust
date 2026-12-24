package ct

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const domain = "router-api.0g.ai"

func day(s string) time.Time {
	t, err := time.Parse("2006-01-02", s)
	if err != nil {
		panic(err)
	}
	return t
}

func TestClassify(t *testing.T) {
	iss := []Issuance{
		{CertSHA256: "c-archived", PubkeySHA256: "k1", DNSNames: []string{domain}, NotBefore: day("2026-12-08")},
		{CertSHA256: "c-twice", PubkeySHA256: "k2", DNSNames: []string{domain}, NotBefore: day("2026-12-08")},
		{CertSHA256: "c-renewed", PubkeySHA256: "k-archived", DNSNames: []string{domain}, NotBefore: day("2026-12-09")},
		{CertSHA256: "c-failover", PubkeySHA256: "k3", DNSNames: []string{domain}, NotBefore: day("2026-12-10")},
		{CertSHA256: "c-wild", PubkeySHA256: "k4", DNSNames: []string{"*.0g.ai", "0g.ai"}, NotBefore: day("2026-12-11")},
		// A back-dated certificate is not excused by its date.
		{CertSHA256: "c-backdated", PubkeySHA256: "k5", DNSNames: []string{domain}, NotBefore: day("2020-01-01")},
		{CertSHA256: "c-rogue", PubkeySHA256: "k6", DNSNames: []string{domain}, NotBefore: day("2026-12-12")},
	}
	idx := Index{Certs: map[string]int{"c-archived": 1, "c-twice": 2}, SPKIs: map[string]bool{"k-archived": true}}
	known := []KnownCert{{CertSHA256: "C-FAILOVER", Label: "failover (non-TEE)"}}
	want := map[string]Status{
		"c-archived": BundleUnverified, "c-twice": BundleUnverified, "c-renewed": BundleUnverified,
		"c-failover": Known, "c-wild": WildcardGap, "c-backdated": Unexplained, "c-rogue": Unexplained,
	}
	rs := Classify(domain, iss, idx, known)
	for _, r := range rs {
		if r.Status != want[r.CertSHA256] {
			t.Errorf("%s: %s, want %s", r.CertSHA256, r.Status, want[r.CertSHA256])
		}
		if r.CertSHA256 == "c-twice" && r.Reason != "2 different bundles" {
			t.Errorf("c-twice reason %q", r.Reason)
		}
	}
	if f := Failing(rs); len(f) != 2 {
		t.Fatalf("failing = %+v", f)
	}
	if !rs[0].NotBefore.Equal(day("2026-12-12")) {
		t.Fatal("results not newest first")
	}

	// Freezing a baseline turns exactly the failing certificates into known ones.
	base := Baseline(rs, "2026-12-07")
	if len(base) != 2 {
		t.Fatalf("baseline = %+v", base)
	}
	if f := Failing(Classify(domain, iss, idx, append(known, base...))); len(f) != 0 {
		t.Fatalf("still failing after baseline: %+v", f)
	}
}

func TestLoadKnown(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.json")
	os.WriteFile(good, []byte(`{"certs":[{"cert_sha256":"ab","label":"x","note":"y"}]}`), 0o644)
	if k, err := LoadKnown(good); err != nil || len(k) != 1 {
		t.Fatalf("%v %v", k, err)
	}
	for _, body := range []string{
		`{"certs":[{"label":"no key"}]}`,
		`{"certs":[{"cert_sha256":"a","spki_sha256":"b","label":"both"}]}`,
		`{"certs":[{"cert_sha256":"a"}]}`,
	} {
		p := filepath.Join(dir, "bad.json")
		os.WriteFile(p, []byte(body), 0o644)
		if _, err := LoadKnown(p); err == nil {
			t.Errorf("accepted %s", body)
		}
	}
	if k, err := LoadKnown(""); err != nil || k != nil {
		t.Fatal("empty path should mean no entries")
	}
}

func TestIssuancesPaginates(t *testing.T) {
	pages := map[string][]Issuance{
		"":  {{ID: "1"}, {ID: "2"}},
		"2": {{ID: "3"}},
		"3": {},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("domain") != domain || q.Get("match_wildcards") != "true" || q.Get("include_subdomains") != "false" {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "no token", http.StatusUnauthorized)
			return
		}
		json.NewEncoder(w).Encode(pages[q.Get("after")])
	}))
	defer srv.Close()
	c := &Client{HTTP: srv.Client(), Endpoint: srv.URL, Token: "tok"}
	got, err := c.Issuances(context.Background(), domain)
	if err != nil || len(got) != 3 {
		t.Fatalf("got %d, %v", len(got), err)
	}
}

func TestIssuancesAsksForTheDEROnlyWhenTold(t *testing.T) {
	var asked []bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		der := false
		for _, e := range r.URL.Query()["expand"] {
			der = der || e == "cert_der"
		}
		asked = append(asked, der)
		w.Write([]byte("[]"))
	}))
	defer srv.Close()
	for _, want := range []bool{false, true} {
		c := &Client{HTTP: srv.Client(), Endpoint: srv.URL, CertDER: want}
		if _, err := c.Issuances(context.Background(), domain); err != nil {
			t.Fatal(err)
		}
	}
	if len(asked) != 2 || asked[0] || !asked[1] {
		t.Fatalf("expand=cert_der asked: %v, want [false true]", asked)
	}
}

func TestIssuancesReportsRateLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "slow down", http.StatusTooManyRequests)
	}))
	defer srv.Close()
	c := &Client{HTTP: srv.Client(), Endpoint: srv.URL}
	if _, err := c.Issuances(context.Background(), domain); err == nil {
		t.Fatal("no error on 429")
	}
}

// Cert Spotter gives a revocation's reason as a code; our own report gives its name,
// which is read back (ctcheck -listed).
func TestIssuancesRevocation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("after") != "" {
			w.Write([]byte(`[]`))
			return
		}
		expanded := false
		for _, e := range r.URL.Query()["expand"] {
			expanded = expanded || e == "revocation"
		}
		if !expanded {
			t.Error("the revocation was not asked for")
		}
		w.Write([]byte(`[
			{"id":"1","revoked":false,"revocation":{"time":null,"reason":null,"checked_at":"2026-12-24T06:49:37Z"}},
			{"id":"2","revoked":true,"revocation":{"time":"2026-12-24T03:27:18Z","reason":1,"checked_at":"2026-12-24T06:49:37Z"}},
			{"id":"3","revoked":true,"revocation":{"time":null,"reason":null,"checked_at":null}},
			{"id":"4","revoked":true,"revocation":{"time":"2026-12-24T03:27:18Z","reason":7}},
			{"id":"5","revoked":null}
		]`))
	}))
	defer srv.Close()
	iss, err := (&Client{HTTP: srv.Client(), Endpoint: srv.URL}).Issuances(context.Background(), domain)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(iss)
	if err != nil {
		t.Fatal(err)
	}
	var back []Issuance
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	at := "2026-12-24T03:27:18Z"
	want := []*Revocation{nil, {at, ReasonKeyCompromise}, {"", ""}, {at, "reason 7"}, nil}
	for _, got := range [][]Issuance{iss, back} {
		if len(got) != len(want) {
			t.Fatalf("%d issuances", len(got))
		}
		for i, w := range want {
			if rv := got[i].Revocation; (rv == nil) != (w == nil) || rv != nil && *rv != *w || got[i].Revoked != (w != nil) {
				t.Errorf("%s: revoked %v, %+v, want %+v", got[i].ID, got[i].Revoked, rv, w)
			}
		}
	}
}
