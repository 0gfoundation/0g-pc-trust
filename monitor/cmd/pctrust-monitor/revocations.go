package main

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/0gfoundation/0g-pc-trust/monitor/internal/archive"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/bundle"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/ct"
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
func recordRevocations(ctx context.Context, root, domain string, archived []archive.Entry, iss []ct.Issuance, f *revocation.Fetcher, signer stamp.Signer, now time.Time) int {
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
			revoked[k] = true
			if is.Revocation != nil && is.Revocation.Reason == ct.ReasonKeyCompromise {
				compromised[k] = true
			}
		}
	}

	// A certificate's bundles each carry a chain, and any of them may be the good one.
	type certificate struct {
		leaf   *x509.Certificate
		tbs    string
		chains [][]*x509.Certificate
	}
	certs := map[string]*certificate{}
	var order []string
	for _, e := range archived {
		sha := e.Summary.CertSHA256
		if !now.Before(e.Summary.NotAfter) || onFile[sha][ct.ReasonKeyCompromise] {
			continue
		}
		leaf, tbs, err := archivedLeaf(e, domain)
		if err != nil {
			report(true, "%v", err)
			continue
		}
		c := certs[sha]
		if c == nil {
			c = &certificate{leaf: leaf, tbs: tbs}
			certs[sha] = c
			order = append(order, sha)
		}
		p := filepath.Join(e.Dir, "bundle", bundle.CertName(domain))
		if b, err := os.ReadFile(p); err != nil {
			report(true, "%v", err)
		} else if chain, err := revocation.ParseChain(b); err != nil {
			report(false, "%s: %v", p, err)
		} else {
			c.chains = append(c.chains, chain)
		}
	}

	written := map[string]bool{}
	for _, sha := range order {
		c := certs[sha]
		ev, src, err := f.Fetch(ctx, c.leaf, c.chains, now)
		if err == nil && !onFile[sha][ev.Reason] {
			dir, err := revocation.Store(root, domain, ev, src, now)
			if err != nil {
				report(true, "%s: %v", sha, err)
				continue
			}
			written[dir] = true
			if onFile[sha] == nil {
				onFile[sha] = map[ct.Reason]bool{}
			}
			onFile[sha][ev.Reason] = true
			fmt.Printf("%s: RECORDED revocation of %s at %s (%s)\n", dir, sha, ev.RevokedAt.Format(time.RFC3339), ev.Reason)
		}
		said := func(m map[string]bool) bool { return m["cert:"+sha] || m["tbs:"+c.tbs] }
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
