package main

import (
	"context"
	"encoding/base64"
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
// it fails the run. A listed certificate that does not cover the domain is only a
// warning, since it could not have served the domain. Where the DER disagrees with
// what Cert Spotter says about it, the DER is filed and the disagreement printed:
// the record is derived from the DER alone.
//
// Timestamps follow the archive's rules (completeRecords), newest first, and the
// first signing failure stops signing for the run. A record the deadline kept from
// being timestamped only warns, new or not: the timestamp shows a record was not
// removed later, and a run later loses nothing of that.
func recordHistory(ctx context.Context, root, domain string, iss []ct.Issuance, signer stamp.Signer, now time.Time) int {
	bad := 0
	report := func(fail bool, format string, a ...any) {
		level := "warn"
		if fail {
			level = "FAIL"
			bad++
		}
		fmt.Fprintf(os.Stderr, "%s: ct-history %s: %s\n", level, domain, fmt.Sprintf(format, a...))
	}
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
		s, wrote, err := cthistory.Store(root, domain, der, "certspotter issuance "+is.ID, now)
		switch {
		case errors.Is(err, cthistory.ErrNotCovered):
			report(false, "issuance %s: not filed: %v", is.ID, err)
			continue
		case err != nil:
			report(true, "issuance %s (%s): %v", is.ID, is.CertSHA256, err)
			continue
		}
		if s.CertSHA256 != is.CertSHA256 {
			report(false, "issuance %s: the DER's SHA-256 is %s, Cert Spotter says %s", is.ID, s.CertSHA256, is.CertSHA256)
		}
		if s.TBSSHA256 != is.TBSSHA256 {
			report(false, "issuance %s: the DER's tbs_sha256 is %s, Cert Spotter says %s", is.ID, s.TBSSHA256, is.TBSSHA256)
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

	entries, err := cthistory.Load(root, domain)
	if err != nil {
		report(true, "%v", err)
		return bad
	}
	if signer != nil {
		type job struct {
			dir          string
			isNew, young bool
		}
		var unstamped []job
		for _, e := range entries {
			if len(e.Timestamps) > 0 {
				continue
			}
			isNew := written[e.Dir]
			young := isNew || (!e.FirstSeen.After(now) && now.Sub(e.FirstSeen) < historyStampWindow)
			unstamped = append(unstamped, job{e.Dir, isNew, young})
		}
		rank := func(j job) int {
			switch {
			case j.isNew:
				return 0
			case j.young:
				return 1
			}
			return 2
		}
		sort.SliceStable(unstamped, func(a, b int) bool { return rank(unstamped[a]) < rank(unstamped[b]) })
		var signErr error
		for _, j := range unstamped {
			if ctx.Err() != nil {
				report(false, "%s: timestamp: not reached before the deadline; the next run takes it up", j.dir)
				continue
			}
			if signErr != nil {
				report(false, "%s: timestamp: not attempted after an earlier failure this run: %v", j.dir, signErr)
				continue
			}
			b, err := stamp.Obtain(ctx, signer, cthistory.MetaPath(j.dir))
			if err != nil && ctx.Err() != nil {
				report(false, "%s: timestamp: %v; the next run takes it up", j.dir, err)
			} else if err != nil {
				signErr = err
				report(j.young, "%s: timestamp: %v", j.dir, err)
			} else if name, err := cthistory.AddTimestamp(j.dir, b, now); err != nil {
				report(true, "%s: timestamp: %v", j.dir, err)
			} else {
				fmt.Printf("%s: added %s/%s\n", j.dir, cthistory.TimestampDir, name)
			}
		}
	}
	if changed, err := cthistory.WriteIndex(root, domain); err != nil {
		report(true, "index: %v", err)
	} else if changed {
		fmt.Printf("%s/%s: updated\n", cthistory.DomainDir(root, domain), cthistory.IndexName)
	}
	return bad
}
