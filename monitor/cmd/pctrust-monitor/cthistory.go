package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/0gfoundation/0g-pc-trust/monitor/internal/ct"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/cthistory"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/stamp"
)

// historyStampWindow is how long after a history record is first filed a failure
// to timestamp it fails the run; after that it only warns, like collateralWindow.
const historyStampWindow = 7 * 24 * time.Hour

// recordHistory files every issuance under root's ct-history/<domain>/ (see
// internal/cthistory), timestamps the records that lack one when signer is set, and
// rewrites the index. It returns the number of errors.
//
// Filing comes first and every issuance is tried, whatever the others do: a
// certificate a run cannot file is one the history would lack once it expires, so
// it fails the run. A DER is filed only when its SHA-256 is the one Cert Spotter
// lists it under: that listing is all that vouches for it, since nothing here
// checks a CA's signature. One that is not fails the run and is not filed. A
// listed certificate that does not cover the domain is only a warning, since it
// could not have served the domain, and so is a tbs_sha256 that differs from Cert
// Spotter's (a precertificate from a Precertificate Signing Certificate would): the
// DER is then the very certificate Cert Spotter lists.
//
// Timestamps follow the archive's rules (completeRecords), newest first, and the
// first signing failure stops signing for the run. A record the deadline kept from
// being timestamped only warns, new or not: the timestamp shows a record was not
// removed later, and a run later loses nothing of that.
func recordHistory(ctx context.Context, root, domain string, iss []ct.Issuance, signer stamp.Signer, now time.Time) int {
	bad := 0
	report := historyReporter(domain, &bad)
	written := map[string]bool{}
	for _, is := range iss {
		if is.CertDER == "" {
			report(true, "issuance %s (%s): Cert Spotter sent no DER, so it is not on file", is.ID, is.CertSHA256)
			continue
		}
		der, err := base64.StdEncoding.DecodeString(is.CertDER)
		if err != nil {
			report(true, "issuance %s (%s): DER: %v", is.ID, is.CertSHA256, err)
			continue
		}
		if sum := sha256.Sum256(der); hex.EncodeToString(sum[:]) != is.CertSHA256 {
			report(true, "issuance %s: not filed: the DER's SHA-256 is %x, Cert Spotter lists %s", is.ID, sum, is.CertSHA256)
			continue
		}
		s, wrote, err := cthistory.Store(root, domain, der, "certspotter issuance "+is.ID, now)
		switch {
		case errors.Is(err, cthistory.ErrNotCovered):
			report(false, "issuance %s: not filed: %v", is.ID, err)
			continue
		case err != nil:
			report(true, "issuance %s (%s): %v", is.ID, is.CertSHA256, err)
			continue
		}
		// From the bytes, not from s: s is nil for a DER on file already that this
		// build cannot parse.
		if tbs, err := cthistory.TBSSHA256(der); err == nil && tbs != is.TBSSHA256 {
			report(false, "issuance %s: the DER's tbs_sha256 is %s, Cert Spotter says %s", is.ID, tbs, is.TBSSHA256)
		}
		if wrote {
			dir := cthistory.Dir(root, domain, s.CertSHA256)
			written[dir] = true
			kind := "certificate"
			if s.Precert {
				kind = "precertificate"
			}
			fmt.Printf("%s: RECORDED %s, not_before %s, %s\n", dir, kind, s.NotBefore.Format(time.RFC3339), s.Issuer)
		}
	}

	entries, broken, err := cthistory.Load(root, domain)
	if err != nil {
		report(true, "%v", err)
		return bad
	}
	// A record that no longer checks fails the run, every run until it is repaired,
	// and keeps none of the others from being timestamped and indexed.
	reportLoad(report, entries, broken)
	var unstamped []stampJob
	for _, e := range entries {
		if len(e.Timestamps) == 0 {
			unstamped = append(unstamped, stampJob{e.Dir, cthistory.CertPath(e.Dir), written[e.Dir], e.FirstSeen})
		}
	}
	addTimestamps(ctx, unstamped, signer, now, report)
	if changed, err := cthistory.WriteIndex(root, domain); err != nil {
		report(true, "index: %v", err)
	} else if changed {
		fmt.Printf("%s/%s: updated\n", cthistory.DomainDir(root, domain), cthistory.IndexName)
	}
	return bad
}

// stampJob is a record that lacks a timestamp: its directory, the file to sign, whether
// this run filed it, and when it was filed.
type stampJob struct {
	dir, file string
	isNew     bool
	firstSeen time.Time
}

// addTimestamps signs the jobs with signer, if there is one, and files each result in
// its record's timestamps/. See recordHistory for the order and for what fails the run.
func addTimestamps(ctx context.Context, jobs []stampJob, signer stamp.Signer, now time.Time, report func(fail bool, format string, a ...any)) {
	if signer == nil {
		return
	}
	young := func(j stampJob) bool {
		return j.isNew || (!j.firstSeen.After(now) && now.Sub(j.firstSeen) < historyStampWindow)
	}
	rank := func(j stampJob) int {
		switch {
		case j.isNew:
			return 0
		case young(j):
			return 1
		}
		return 2
	}
	sort.SliceStable(jobs, func(a, b int) bool { return rank(jobs[a]) < rank(jobs[b]) })
	var signErr error
	for _, j := range jobs {
		if ctx.Err() != nil {
			report(false, "%s: timestamp: not reached before the deadline; the next run takes it up", j.dir)
			continue
		}
		if signErr != nil {
			report(false, "%s: timestamp: not attempted after an earlier failure this run: %v", j.dir, signErr)
			continue
		}
		b, err := stamp.Obtain(ctx, signer, j.file)
		if err != nil && ctx.Err() != nil {
			report(false, "%s: timestamp: %v; the next run takes it up", j.dir, err)
		} else if err != nil {
			signErr = err
			report(young(j), "%s: timestamp: %v", j.dir, err)
		} else if name, err := cthistory.AddTimestamp(j.dir, b, now); err != nil {
			report(true, "%s: timestamp: %v", j.dir, err)
		} else {
			fmt.Printf("%s: added %s/%s\n", j.dir, cthistory.TimestampDir, name)
		}
	}
}

// historyReporter prints a line about domain's history to stderr, and counts it in
// *bad when it fails the run.
func historyReporter(domain string, bad *int) func(fail bool, format string, a ...any) {
	return reporter("ct-history "+domain, bad)
}

func reporter(about string, bad *int) func(fail bool, format string, a ...any) {
	return func(fail bool, format string, a ...any) {
		level := "warn"
		if fail {
			level = "FAIL"
			*bad++
		}
		fmt.Fprintf(os.Stderr, "%s: %s: %s\n", level, about, fmt.Sprintf(format, a...))
	}
}

// reportLoad reports what cthistory.Load says about the records: each one that no
// longer checks fails, and what this build reads differently from the one that
// filed a record only warns, once per kind: meta.json is never rewritten, so after
// a Go upgrade every older record says the same thing on every run.
func reportLoad(report func(fail bool, format string, a ...any), entries []cthistory.Entry, broken []*cthistory.RecordError) {
	for _, b := range broken {
		report(true, "%v", b)
	}
	var kinds []string
	warned := map[string][]string{}
	for _, e := range entries {
		for _, w := range e.Warnings {
			if warned[w] == nil {
				kinds = append(kinds, w)
			}
			warned[w] = append(warned[w], e.Dir)
		}
	}
	for _, w := range kinds {
		report(false, "%d record(s), e.g. %s: %s", len(warned[w]), warned[w][0], w)
	}
}
