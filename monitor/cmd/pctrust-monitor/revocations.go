package main

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/0gfoundation/0g-pc-trust/monitor/internal/archive"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/ct"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/cthistory"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/revocation"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/stamp"
)

// newFetcher reads CRLs from the CAs themselves; replaceable in tests.
var newFetcher = func() *revocation.Fetcher { return &revocation.Fetcher{} }

// recordRevocations files the CRL that shows an archived certificate revoked under
// root's revocations/<domain>/ (see internal/revocation), timestamps the records that
// lack one when signer is set, and rewrites the index. It returns the number of errors.
//
// It reads the CRL of every unexpired archived certificate itself, whatever else says
// about them: the CRL is what has to be kept, and staging's run has no pcverify report
// to go by. A certificate is filed once per reason, since a CA may change the reason to
// keyCompromise later; after that nothing more can be said of it.
//
// A CRL that cannot be read is only a warning while nothing says the certificate is
// revoked: the next run reads it again. Once Cert Spotter (iss) says so, a revocation
// that is not on file fails the run, whatever the CRL says, because it cannot be filed
// after the certificate has expired. So does a keyCompromise that is on file only with
// an earlier reason.
//
// For the same reason nothing else may keep a revocation from being filed: it runs with
// no answer from Cert Spotter (iss empty) and with bundles that no longer check, which
// fail the run on their own.
func recordRevocations(ctx context.Context, root, archiveRoot, domain string, iss []ct.Issuance, f *revocation.Fetcher, signer stamp.Signer, now time.Time) int {
	bad := 0
	report := reporter("revocations "+domain, &bad)
	entries, broken, err := revocation.Load(root, domain)
	if err != nil {
		report(true, "%v", err)
		return bad
	}
	onFile := map[string]map[ct.Reason]bool{}
	for _, e := range entries {
		if onFile[e.CertSHA256] == nil {
			onFile[e.CertSHA256] = map[ct.Reason]bool{}
		}
		onFile[e.CertSHA256][e.Reason] = true
	}
	// What Cert Spotter says of each certificate. It may list only the precertificate.
	revoked, compromised := map[string]bool{}, map[string]bool{}
	for _, is := range iss {
		if !is.Revoked {
			continue
		}
		for _, k := range []string{"cert:" + is.CertSHA256, "tbs:" + is.TBSSHA256} {
			if strings.HasSuffix(k, ":") {
				continue
			}
			revoked[k] = true
			if is.Revocation != nil && is.Revocation.Reason == ct.ReasonKeyCompromise {
				compromised[k] = true
			}
		}
	}

	files, err := archive.CertFiles(archiveRoot, "dstack", domain)
	if err != nil {
		report(true, "archive: %v", err)
		return bad
	}
	// Any bundle's chain may be the good one. A certificate whose own are all damaged can
	// still be linked to its root by the others'.
	var order []string
	chains := map[string][][]*x509.Certificate{}
	var all []*x509.Certificate
	for sha, paths := range files {
		order = append(order, sha)
		for _, p := range paths {
			b, err := os.ReadFile(p)
			if err != nil {
				report(false, "archive: %v", err)
				continue
			}
			certs := readableCerts(b)
			chains[sha] = append(chains[sha], certs)
			all = append(all, certs...)
		}
	}
	sort.Strings(order)

	written := map[string]bool{}
	for _, sha := range order {
		if onFile[sha][ct.ReasonKeyCompromise] {
			continue
		}
		leaf := findLeaf(sha, chains[sha], root, domain)
		if leaf == nil {
			report(true, "%s: no copy of the certificate on file can be read, so its revocation cannot be looked for", sha)
			continue
		}
		if !now.Before(leaf.NotAfter) {
			continue
		}
		tbs, err := cthistory.TBSSHA256(leaf.Raw)
		if err != nil {
			report(false, "%s: tbs_sha256: %v", sha, err)
		}
		ev, src, err := f.Fetch(ctx, leaf, append(chains[sha], all), now)
		if err == nil && !onFile[sha][ev.Reason] {
			dir, wrote, err := revocation.Store(root, domain, ev, src, now)
			if err != nil {
				report(true, "%s: %v", sha, err)
				continue
			}
			// Not written: the same CRL is on file in a record that no longer checks,
			// reported below. The CA's next CRL makes a new one.
			if wrote {
				written[dir] = true
				if onFile[sha] == nil {
					onFile[sha] = map[ct.Reason]bool{}
				}
				onFile[sha][ev.Reason] = true
				fmt.Printf("%s: RECORDED revocation of %s at %s (%s)\n", dir, sha, ev.RevokedAt.Format(time.RFC3339), ev.Reason)
			}
		}
		said := func(m map[string]bool) bool { return m["cert:"+sha] || m["tbs:"+tbs] }
		switch {
		case said(compromised) && !onFile[sha][ct.ReasonKeyCompromise]:
			why := err
			if why == nil {
				why = fmt.Errorf("%s gives the reason %s", src, ev.Reason)
			}
			report(true, "%s: Cert Spotter reports its key compromised, and what shows it is not on file: %v", sha, why)
		case said(revoked) && len(onFile[sha]) == 0:
			report(true, "%s: Cert Spotter reports it revoked, and what shows it is not on file: %v", sha, err)
		case err != nil && !errors.Is(err, revocation.ErrNotListed):
			report(false, "%s: could not tell whether its CA revoked it: %v", sha, err)
		}
	}

	if entries, broken, err = revocation.Load(root, domain); err != nil {
		report(true, "%v", err)
		return bad
	}
	for _, err := range broken {
		report(true, "%v", err)
	}
	var unstamped []stampJob
	for _, e := range entries {
		if len(e.Timestamps) == 0 {
			unstamped = append(unstamped, stampJob{e.Dir, filepath.Join(e.Dir, revocation.CRLName), written[e.Dir], e.FirstSeen})
		}
	}
	addTimestamps(ctx, unstamped, signer, now, report)
	if changed, err := revocation.WriteIndex(root, domain); err != nil {
		report(true, "index: %v", err)
	} else if changed {
		fmt.Printf("%s/%s: updated\n", revocation.DomainDir(root, domain), revocation.IndexName)
	}
	return bad
}

// readableCerts returns the certificates of a PEM file that parse, leaving out what does
// not.
func readableCerts(b []byte) []*x509.Certificate {
	var out []*x509.Certificate
	for {
		var block *pem.Block
		if block, b = pem.Decode(b); block == nil {
			return out
		}
		if c, err := x509.ParseCertificate(block.Bytes); err == nil {
			out = append(out, c)
		}
	}
}

// findLeaf is the certificate with SHA-256 sha: from the bundles it is filed with, or
// else from the Certificate Transparency history under root. Nil if neither has it.
func findLeaf(sha string, chains [][]*x509.Certificate, root, domain string) *x509.Certificate {
	if der, err := os.ReadFile(cthistory.CertPath(cthistory.Dir(root, domain, sha))); err == nil {
		if c, err := x509.ParseCertificate(der); err == nil {
			chains = append(chains[:len(chains):len(chains)], []*x509.Certificate{c})
		}
	}
	for _, chain := range chains {
		for _, c := range chain {
			if sum := sha256.Sum256(c.Raw); hex.EncodeToString(sum[:]) == sha {
				return c
			}
		}
	}
	return nil
}
