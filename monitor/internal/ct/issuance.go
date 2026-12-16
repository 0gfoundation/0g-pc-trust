package ct

import (
	"sort"
	"time"
)

// OnePerIssuance merges the results of the certificates on file that are one
// issuance into one result: a certificate and its precertificate share
// tbs_sha256 (RFC 6962 §3.1), and Cert Spotter lists one issuance once, so a list
// taken from what is on file would otherwise count it twice. A result with no
// tbs_sha256 stands alone.
//
// The merged result is the member that says most about the issuance: one that
// something explains over one that nothing does, since both are the same
// certificate, then the certificate over its precertificate, since only the
// certificate can be archived and matched by its own SHA-256. Unexplained wins only
// when every member is unexplained, and a member's own failure is never traded for
// another's reason: a failing certificate is preferred over its precertificate.
// The others are named in Also, and FirstSeen is the earliest of the members'.
func OnePerIssuance(rs []Result) []Result {
	groups := map[string][]Result{}
	var keys []string
	for _, r := range rs {
		k := "tbs:" + r.TBSSHA256
		if r.TBSSHA256 == "" {
			k = "cert:" + r.CertSHA256
		}
		if _, ok := groups[k]; !ok {
			keys = append(keys, k)
		}
		groups[k] = append(groups[k], r)
	}
	out := make([]Result, 0, len(keys))
	for _, k := range keys {
		ms := groups[k]
		sort.SliceStable(ms, func(i, j int) bool {
			a, b := ms[i], ms[j]
			if (a.Status == Unexplained) != (b.Status == Unexplained) {
				return b.Status == Unexplained
			}
			if a.Precert != b.Precert {
				return b.Precert
			}
			return a.CertSHA256 < b.CertSHA256
		})
		r := ms[0]
		r.Also = nil
		var first *time.Time
		for i, m := range ms {
			if i > 0 {
				r.Also = append(r.Also, m.CertSHA256)
			}
			if m.FirstSeen != nil && (first == nil || m.FirstSeen.Before(*first)) {
				t := *m.FirstSeen
				first = &t
			}
		}
		r.FirstSeen = first
		out = append(out, r)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].NotBefore.Equal(out[j].NotBefore) {
			return out[i].NotBefore.After(out[j].NotBefore)
		}
		return out[i].CertSHA256 < out[j].CertSHA256
	})
	return out
}
