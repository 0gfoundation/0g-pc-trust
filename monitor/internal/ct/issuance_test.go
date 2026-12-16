package ct

import (
	"reflect"
	"testing"
	"time"
)

func TestOnePerIssuance(t *testing.T) {
	at := func(s string) *time.Time { d := day(s); return &d }
	r := func(sha, tbs string, nb string, st Status, precert bool, seen *time.Time) Result {
		return Result{Issuance: Issuance{CertSHA256: sha, TBSSHA256: tbs, NotBefore: day(nb)}, Status: st, Precert: precert, FirstSeen: seen}
	}
	in := []Result{
		// A precertificate filed first, then its certificate, both known.
		r("pre1", "t1", "2026-12-01", Known, true, at("2026-12-02")),
		r("cert1", "t1", "2026-12-01", Known, false, at("2026-12-05")),
		// The certificate is archived: the precertificate only shares its key.
		r("pre2", "t2", "2026-12-03", BundleUnverified, true, at("2026-12-04")),
		r("cert2", "t2", "2026-12-03", Attested, false, nil),
		// Nothing explains the certificate; its precertificate is listed. Both are
		// one certificate, so the explained one speaks for it.
		r("cert3", "t3", "2026-11-20", Unexplained, false, at("2026-11-21")),
		r("pre3", "t3", "2026-11-20", Known, true, at("2026-11-21")),
		// A failing certificate is not traded for its precertificate's reason.
		r("cert4", "t4", "2026-11-10", BundleFailed, false, at("2026-11-11")),
		r("pre4", "t4", "2026-11-10", BundleUnverified, true, at("2026-11-11")),
		// No tbs_sha256: on its own, whatever else has none.
		r("lone1", "", "2026-11-01", Unexplained, false, nil),
		r("lone2", "", "2026-11-01", Unexplained, false, nil),
	}
	got := OnePerIssuance(in)
	type row struct {
		sha  string
		st   Status
		pre  bool
		also []string
		seen string
	}
	var rows []row
	for _, g := range got {
		s := ""
		if g.FirstSeen != nil {
			s = g.FirstSeen.Format("2006-01-02")
		}
		rows = append(rows, row{g.CertSHA256, g.Status, g.Precert, g.Also, s})
	}
	want := []row{
		{"cert2", Attested, false, []string{"pre2"}, "2026-12-04"},
		{"cert1", Known, false, []string{"pre1"}, "2026-12-02"},
		{"pre3", Known, true, []string{"cert3"}, "2026-11-21"},
		{"cert4", BundleFailed, false, []string{"pre4"}, "2026-11-11"},
		{"lone1", Unexplained, false, nil, ""},
		{"lone2", Unexplained, false, nil, ""},
	}
	if !reflect.DeepEqual(rows, want) {
		t.Fatalf("got\n%+v\nwant\n%+v", rows, want)
	}
	// The input is not changed: each member still names only itself.
	if in[0].Also != nil || in[1].FirstSeen.Format("2006-01-02") != "2026-12-05" {
		t.Fatalf("the input was changed: %+v", in[:2])
	}
}
