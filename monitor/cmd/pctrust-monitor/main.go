// Command pctrust-monitor archives gateway evidence bundles and checks
// Certificate Transparency against the archive.
//
//	pctrust-monitor archive -domain router-api.0g.ai -out <records checkout> \
//	    -dstack-zone integratenetwork.work -dstack-labels a,b,c [-cosign cosign]
//	pctrust-monitor ctcheck -domain router-api.0g.ai -archive <records checkout> \
//	    -known <records checkout>/ct/known.json [-history <records checkout> -cosign cosign]
//
// Exit status: 0 nothing to report, 1 something needs a human (a bundle that
// fails its checks, a second bundle for a certificate, nothing reachable, or an
// unexplained certificate), 2 usage error.
//
// Neither command verifies quotes yet. A green run means every certificate is
// accounted for, not that any came from a CVM; see the README.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/0gfoundation/0g-pc-trust/monitor/internal/archive"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/bundle"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/collateral"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/ct"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/cthistory"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/discover"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/revocation"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/stamp"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/tdx"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var code int
	switch os.Args[1] {
	case "archive":
		code = runArchive(os.Args[2:])
	case "ctcheck":
		code = runCTCheck(os.Args[2:])
	default:
		usage()
	}
	os.Exit(code)
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: pctrust-monitor archive|ctcheck [flags]  (-h for flags)")
	os.Exit(2)
}

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func runArchive(args []string) int {
	fs := flag.NewFlagSet("archive", flag.ExitOnError)
	domain := fs.String("domain", "", "gateway domain, e.g. router-api.0g.ai (required)")
	out := fs.String("out", "", "archive root, normally a checkout of 0g-pc-records (required)")
	zone := fs.String("dstack-zone", "", "Phala blue/green delegation zone; enables side discovery")
	labels := fs.String("dstack-labels", "a,b,c", "side labels to discover")
	suffixes := fs.String("platform-suffix", "phala.network", "accepted cluster domains, comma-separated")
	timeout := fs.Duration("timeout", 2*time.Minute, "overall timeout")
	pccs := fs.String("pccs", "", "fetch Intel collateral through this PCCS mirror (e.g. https://pccs.phala.network) instead of Intel PCS")
	cosign := fs.String("cosign", "", "timestamp each record's quote.json with this cosign binary (keyless; only in GitHub Actions, with id-token: write); empty skips timestamps")
	cosignTimeout := fs.Duration("cosign-timeout", stamp.DefaultTimeout, "bound on one cosign signing")
	var endpoints listFlag
	fs.Var(&endpoints, "endpoint", "extra evidence URL ending in /evidences/, at a platform address, never at the domain itself (repeatable)")
	fs.Parse(args)
	if *domain == "" || *out == "" {
		fs.Usage()
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	// Bundles are taken only from platform addresses, which the platform routes
	// by app id, and never from https://<domain>/evidences/. Whoever holds a
	// mis-issued certificate for the domain and can steer the archiver's
	// connection to it (DNS or HTTP-01 hijack) could otherwise serve a bundle of
	// their own there and have it filed as the explanation for their own
	// certificate. Every serving CVM is also a side, so nothing is lost.
	var eps []discover.Endpoint
	for _, u := range endpoints {
		if err := checkEndpoint(u, *domain); err != nil {
			fmt.Fprintf(os.Stderr, "-endpoint %s: %v\n", u, err)
			return 2
		}
		eps = append(eps, discover.Endpoint{Name: u, URL: u})
	}
	if *zone != "" {
		found, errs := discover.DstackSides(ctx, net.DefaultResolver, *domain, *zone, splitList(*labels), splitList(*suffixes))
		for _, err := range errs {
			fmt.Fprintf(os.Stderr, "warn: discovery: %v\n", err)
		}
		eps = append(eps, found...)
	}

	client := archive.NewClient(*domain, 30*time.Second)
	now := time.Now()
	ok, bad := 0, 0
	composes := map[[sha256.Size]byte][]byte{} // app-compose manifests by SHA-256
	written := map[string]bool{}               // records written this run
	for _, ep := range eps {
		files, err := archive.Fetch(ctx, client, ep.URL)
		if err != nil {
			// Unreachable is not evidence of anything; a standby can be down.
			fmt.Fprintf(os.Stderr, "warn: %s: %v\n", ep.Name, err)
			continue
		}
		s, err := bundle.Verify(*domain, files)
		if err != nil {
			fmt.Fprintf(os.Stderr, "FAIL: %s (%s): bundle does not verify: %v\n", ep.Name, ep.URL, err)
			bad++
			continue
		}
		ok++
		wrote, others, err := archive.Store(*out, files, s, ep.URL, now)
		if err != nil {
			fmt.Fprintf(os.Stderr, "FAIL: %s: store: %v\n", ep.Name, err)
			bad++
			continue
		}
		state := "already archived"
		if wrote {
			state = "ARCHIVED"
			written[archive.Dir(*out, s)] = true
		}
		if ac, err := archive.FetchAppCompose(ctx, client, ep.URL); err != nil {
			fmt.Fprintf(os.Stderr, "warn: %s: app-compose: %v\n", ep.Name, err)
		} else {
			composes[sha256.Sum256(ac)] = ac
		}
		fmt.Printf("%s: cert %s quote %s not_before %s: %s\n",
			ep.Name, s.CertSHA256, s.QuoteSHA256, s.NotBefore.Format(time.RFC3339), state)
		if wrote && others > 0 {
			// Raised once, on the run that stores it. The certificate is public,
			// so a second bundle may be a forgery written to shadow the real one,
			// or the same CVM regenerating its quote; a human decides which.
			fmt.Fprintf(os.Stderr, "ALERT: %s: certificate %s now has %d different bundles (new: %s)\n",
				ep.Name, s.CertSHA256, others+1, archive.Dir(*out, s))
			bad++
		}
	}
	fetcher := &collateral.Fetcher{HTTP: &http.Client{Timeout: 30 * time.Second}, Mirror: *pccs}
	var signer stamp.Signer
	if *cosign != "" {
		signer = stamp.Cosign{Path: *cosign, Timeout: *cosignTimeout}
	}
	bad += completeRecords(ctx, *out, *domain, composes, written, fetcher, signer, now)
	if changed, err := archive.WriteIndex(*out, "dstack", *domain); err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: index: %v\n", err)
		bad++
	} else if changed {
		fmt.Printf("%s: updated\n", filepath.Join(archive.DomainDir(*out, "dstack", *domain), archive.IndexName))
	}
	if bad > 0 || ok == 0 {
		if ok == 0 {
			fmt.Fprintln(os.Stderr, "FAIL: no side served a bundle that passes its checks")
		}
		return 1
	}
	return 0
}

// collateralWindow is how long after a record is first stored a failure to capture
// its collateral fails the run. The capture is worth most near the certificate's
// issuance; after this, what Intel serves is simply current collateral, still
// filed when it can be, but not worth keeping the run red for.
const collateralWindow = 7 * 24 * time.Hour

// completeRecords adds what a record needs beyond its bundle
// (GATEWAY-EVIDENCE.md §4, §5.2) to every record for domain that lacks it:
//
//   - the app-compose its quote names by compose hash, filed once per domain under
//     that hash, from the ones the sides served this run;
//   - a collateral capture, for the platform named in the quote's PCK certificate;
//   - a timestamp over its quote.json (§5.4), when signer is set.
//
// It returns the number of errors, and decides what is one by whether retrying
// can help. A record is filed after only a consistency check (bundle.Verify), so
// its quote may be one this code cannot read: a forged bundle, or a quote format
// newer than this code. Such a failure is permanent, and a record is never
// removed, so it fails the run once, in the run that writes the record, and is
// only a warning after that; otherwise one bad record would keep every later run
// red and drown the alerts the runs exist for. The same goes for a platform Intel
// does not know and for an app-compose no side serves. A failure that may
// pass on retry (the network, a PCS error, a response refused by the checks) keeps
// failing the run while the record is within collateralWindow of first being seen.
// A timestamp is held to the same window: every failure to obtain one may pass on
// retry, and one obtained late only holds the record to a later time.
//
// Timestamps come last, after every record's collateral, so that a signer that
// hangs cannot spend the run's deadline before collateral is captured. They go
// newest first: records written this run, then young ones, then the rest, which on
// the first run with a signer is every record on file and may take several runs.
// The first signing failure stops signing for the run, since the next record would
// most likely fail the same way; it is held to the window above, and the records
// it kept from being tried only warn. A record the run's deadline kept from being
// timestamped only warns too, and is taken up by the next run, unless it was
// written this run.
func completeRecords(ctx context.Context, root, domain string, composes map[[sha256.Size]byte][]byte,
	written map[string]bool, fetcher *collateral.Fetcher, signer stamp.Signer, now time.Time) int {
	entries, err := archive.Load(root, "dstack", domain)
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: archive: %v\n", err)
		return 1
	}
	bad := 0
	report := func(fail bool, dir, format string, a ...any) {
		level := "warn"
		if fail {
			level = "FAIL"
			bad++
		}
		fmt.Fprintf(os.Stderr, "%s: %s: %s\n", level, dir, fmt.Sprintf(format, a...))
	}
	captures := map[string]*collateral.Capture{} // one capture per platform per run
	type stampJob struct {
		dir, quote   string
		isNew, young bool
	}
	var unstamped []stampJob
	for _, e := range entries {
		isNew := written[e.Dir]
		young := isNew
		if seen, err := archive.FirstSeen(e.Dir); err == nil && !seen.After(now) && now.Sub(seen) < collateralWindow {
			young = true
		}
		quotePath := filepath.Join(e.Dir, "bundle", bundle.QuoteName)
		qb, err := os.ReadFile(quotePath)
		if err != nil {
			report(true, e.Dir, "%v", err)
			continue
		}
		// A timestamp needs only the file, so it does not wait on the quote being
		// readable; it is obtained after the loop.
		if signer != nil && !archive.HasTimestamp(e.Dir) {
			unstamped = append(unstamped, stampJob{e.Dir, quotePath, isNew, young})
		}
		qj, err := tdx.ParseQuoteJSON(qb)
		if err != nil {
			report(isNew, e.Dir, "quote cannot be read, so the record cannot be completed: %v", err)
			continue
		}
		if h, err := qj.ComposeHash(); err != nil {
			report(isNew, e.Dir, "cannot tell which app-compose belongs to it: %v", err)
		} else if !archive.HasAppCompose(root, "dstack", domain, h) {
			switch ac, found := composes[h]; {
			case found:
				if err := archive.AddAppCompose(root, "dstack", domain, ac); err != nil {
					report(true, e.Dir, "app-compose: %v", err)
				} else {
					fmt.Printf("%s: added %s/%x.json\n", archive.DomainDir(root, "dstack", domain), archive.AppComposeDir, h)
				}
			case isNew:
				report(true, e.Dir, "no side served the app-compose for compose hash %x", h)
			}
		}
		if !archive.HasCollateral(e.Dir) {
			c, permanent, err := capture(ctx, qj, fetcher, captures, now)
			switch {
			case err != nil && permanent:
				report(isNew, e.Dir, "collateral cannot be captured: %v", err)
			case err != nil:
				report(young, e.Dir, "collateral: %v", err)
			default:
				if err := archive.AddCollateral(e.Dir, c); err != nil {
					report(true, e.Dir, "collateral: %v", err)
				} else {
					fmt.Printf("%s: added collateral/%s\n", e.Dir, c.FileName())
				}
			}
		}
	}
	rank := func(j stampJob) int {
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
			report(j.isNew, j.dir, "timestamp: not reached before the run's deadline; the next run takes it up")
			continue
		}
		if signErr != nil {
			report(false, j.dir, "timestamp: not attempted after an earlier failure this run: %v", signErr)
			continue
		}
		b, err := stamp.Obtain(ctx, signer, j.quote)
		if err != nil && ctx.Err() != nil {
			report(j.isNew, j.dir, "timestamp: %v; the next run takes it up", err)
		} else if err != nil {
			signErr = err
			report(j.young, j.dir, "timestamp: %v", err)
		} else if name, err := archive.AddTimestamp(j.dir, b, now); err != nil {
			report(true, j.dir, "timestamp: %v", err)
		} else {
			fmt.Printf("%s: added %s/%s\n", j.dir, archive.TimestampDir, name)
		}
	}
	return bad
}

// capture returns the collateral for the platform that signed q, fetching it once
// per platform per run. permanent reports an error retrying cannot fix: the quote
// names no readable PCK certificate, or Intel does not know its platform.
func capture(ctx context.Context, qj *tdx.QuoteJSON, f *collateral.Fetcher,
	cache map[string]*collateral.Capture, now time.Time) (c *collateral.Capture, permanent bool, err error) {
	chain, err := qj.Quote.PCKChain()
	if err != nil {
		return nil, true, err
	}
	fmspc, ca, err := tdx.PCKInfo(chain[0])
	if err != nil {
		return nil, true, err
	}
	key := fmspc + "/" + ca
	if c, ok := cache[key]; ok {
		return c, false, nil
	}
	if c, err = f.Capture(ctx, fmspc, ca, now); err != nil {
		return nil, errors.Is(err, collateral.ErrUnknownPlatform), err
	}
	cache[key] = c
	return c, false, nil
}

// checkEndpoint refuses an evidence URL served under the gateway domain.
func checkEndpoint(raw, domain string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "https" {
		return errors.New("not https")
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	d := strings.ToLower(domain)
	if host == d || strings.HasSuffix(host, "."+d) {
		return errors.New("served under the gateway domain; use the side's platform address")
	}
	return nil
}

func runCTCheck(args []string) int {
	fs := flag.NewFlagSet("ctcheck", flag.ExitOnError)
	domain := fs.String("domain", "", "gateway domain (required)")
	root := fs.String("archive", "", "archive root (required)")
	knownPath := fs.String("known", "", "known-certificates JSON file")
	baselineOut := fs.String("write-baseline", "", "write the known file plus every unexplained certificate to this file, and exit 0; run once when archiving begins, then review and commit it")
	jsonOut := fs.String("json", "", "also write the full report as JSON to this file")
	verifiedPath := fs.String("verified", "", "the report of `pcverify cert -all -json` over the same archive: a bundle on file then counts only if its quote verifies")
	endpoint := fs.String("certspotter", ct.DefaultEndpoint, "Cert Spotter issuances endpoint")
	history := fs.String("history", "", "also file every certificate Cert Spotter lists, by its DER, under this root's "+cthistory.TopDir+"/<domain>/ (normally the records checkout), so it can still be listed once it has expired; a certificate that cannot be filed fails the run. The CRL that shows an archived certificate revoked is filed too, under "+revocation.TopDir+"/<domain>/")
	cosign := fs.String("cosign", "", "with -history, timestamp each record's cert.der, or crl.der, with this cosign binary (keyless; only in GitHub Actions, with id-token: write); empty skips timestamps")
	cosignTimeout := fs.Duration("cosign-timeout", stamp.DefaultTimeout, "bound on one cosign signing")
	historyTimeout := fs.Duration("history-timeout", 3*time.Minute, "bound on filing the history and the revocations, timestamps included; records left without one are taken up by the next run. Keep the job's own bound above the sum of every step's")
	fromHistory := fs.Bool("from-history", false, "classify what is on file instead of what Cert Spotter lists: every record of the history under -archive's "+cthistory.TopDir+"/<domain>/ and every leaf archived with a bundle, expired or not, one per issuance (a certificate and its precertificate are one). Asks Cert Spotter nothing and files nothing; a history record that does not load fails the run, and the report lists the rest")
	var listed []string
	fs.Func("listed", "with -from-history, a report (-json) whose revoked certificates are revoked here too, since what is on file does not say so; may be repeated", func(p string) error {
		listed = append(listed, p)
		return nil
	})
	fs.Parse(args)
	if *domain == "" || *root == "" {
		fs.Usage()
		return 2
	}
	if len(listed) > 0 && !*fromHistory {
		fmt.Fprintln(os.Stderr, "FAIL: -listed goes only with -from-history: Cert Spotter's own answer says what is revoked")
		return 2
	}
	if *verifiedPath != "" && *baselineOut != "" {
		// A baseline excuses what nothing explains; it must not see verdicts, or
		// a reader could mistake a failed bundle for one it would excuse.
		fmt.Fprintln(os.Stderr, "FAIL: -verified and -write-baseline do not go together")
		return 2
	}
	if *fromHistory && (*history != "" || *baselineOut != "") {
		// The history is filed from what Cert Spotter lists, and a baseline excuses
		// what is unexplained now, not what was once.
		fmt.Fprintln(os.Stderr, "FAIL: -from-history goes with neither -history nor -write-baseline")
		return 2
	}

	var iss []ct.Issuance
	var issErr error
	historyBad, revocationsBad := 0, 0
	if !*fromHistory {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		c := &ct.Client{HTTP: &http.Client{Timeout: 60 * time.Second}, Endpoint: *endpoint, Token: os.Getenv("CERTSPOTTER_API_TOKEN"),
			CertDER: *history != ""}
		if iss, issErr = c.Issuances(ctx, *domain); issErr != nil {
			fmt.Fprintf(os.Stderr, "FAIL: %v\n", issErr)
			iss = nil // not a part of the answer
		}
	}
	// Filed before anything else is loaded or judged, so that a file that does not
	// load (the known certificates, a bundle record, the verdicts) keeps no
	// certificate off the history, and the certificates an alert is about are on
	// file whatever the rest of the run does. Revocations are filed without Cert
	// Spotter's answer too: they come from the CAs, and only until a certificate expires.
	if *history != "" {
		var signer stamp.Signer
		if *cosign != "" {
			signer = stamp.Cosign{Path: *cosign, Timeout: *cosignTimeout}
		}
		hctx, hcancel := context.WithTimeout(context.Background(), *historyTimeout)
		if issErr == nil {
			historyBad = recordHistory(hctx, *history, *domain, iss, signer, time.Now())
		}
		revocationsBad = recordRevocations(hctx, *history, *root, *domain, iss, newFetcher(), signer, time.Now())
		hcancel()
	}
	if issErr != nil {
		return 1
	}

	known, err := ct.LoadKnown(*knownPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: %v\n", err)
		return 1
	}
	entries, err := archive.Load(*root, "dstack", *domain)
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: archive: %v\n", err)
		return 1
	}
	idx := ct.Index{Certs: map[string]int{}, SPKIs: map[string]bool{}, SPKICerts: map[string][]string{}, TBS: map[string]string{}}
	for _, e := range entries {
		if idx.Certs[e.Summary.CertSHA256] == 0 {
			idx.SPKICerts[e.Summary.SPKISHA256] = append(idx.SPKICerts[e.Summary.SPKISHA256], e.Summary.CertSHA256)
			_, tbs, err := archivedLeaf(e, *domain)
			if err != nil {
				fmt.Fprintf(os.Stderr, "FAIL: archive: %v\n", err)
				return 1
			}
			idx.TBS[e.Summary.CertSHA256] = tbs
		}
		idx.Certs[e.Summary.CertSHA256]++
		idx.SPKIs[e.Summary.SPKISHA256] = true
	}
	var files *onFile
	if *fromHistory {
		if files, err = loadOnFile(*root, *domain, entries); err != nil {
			fmt.Fprintf(os.Stderr, "FAIL: %v\n", err)
			return 1
		}
		reportLoad(historyReporter(*domain, &historyBad), files.entries, files.broken)
		if err := files.markRevoked(listed); err != nil {
			fmt.Fprintf(os.Stderr, "FAIL: -listed: %v\n", err)
			return 1
		}
		iss = files.iss
	}
	var verdicts ct.Verdicts
	if *verifiedPath != "" {
		if verdicts, err = ct.LoadVerdicts(*verifiedPath); err != nil {
			fmt.Fprintf(os.Stderr, "FAIL: %v\n", err)
			return 1
		}
	}

	results := ct.Classify(*domain, iss, idx, known)
	if verdicts != nil {
		results = ct.ApplyVerdicts(results, idx, verdicts)
	}
	if files != nil {
		files.annotate(results)
		results = ct.OnePerIssuance(results)
	}
	if *baselineOut != "" {
		base := ct.Baseline(results, time.Now().UTC().Format("2006-01-02"))
		b, _ := json.MarshalIndent(ct.KnownFile{Certs: append(known, base...)}, "", "  ")
		if err := os.WriteFile(*baselineOut, append(b, '\n'), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "FAIL: %v\n", err)
			return 1
		}
		fmt.Printf("wrote %s: %d known certificates, %d of them new\n", *baselineOut, len(known)+len(base), len(base))
		if historyBad+revocationsBad > 0 {
			return 1
		}
		return 0
	}

	counts := map[ct.Status]int{}
	var md strings.Builder
	if files == nil {
		fmt.Fprintf(&md, "### Certificate Transparency: %s\n\n%d unexpired certificates; %d bundles archived.\n\n", *domain, len(results), len(entries))
	} else {
		fmt.Fprintf(&md, "### Certificates on file: %s\n\n%d issuances, expired or not, from %d records of the Certificate Transparency history and %d certificates only the archive holds; %d bundles archived.\n\n",
			*domain, len(results), files.records, files.archiveOnly, len(entries))
	}
	if verdicts == nil {
		md.WriteString("Quotes are not verified here: `bundle_unverified` means a bundle is on file, not that the certificate came from a CVM.\n\n")
	} else {
		md.WriteString("Each bundle on file counts as far as pcverify verified it: `attested`, `revoked` (verified, and revoked by its CA since), `key_compromised` (its private key is reported compromised; fails the check), `bundle_failed` (fails the check) or `bundle_incomplete` (pcverify could not finish; fails the check).\n\n")
	}
	md.WriteString("| not before | issuer | names | status | cert sha256 |\n|---|---|---|---|---|\n")
	for _, r := range results {
		counts[r.Status]++
		status := string(r.Status)
		if r.Reason != "" && r.Status != ct.WildcardGap && r.Status != ct.Known && r.Reason != "pcverify: attested" {
			status += " (" + r.Reason + ")"
		}
		fmt.Fprintf(&md, "| %s | %s | %s | %s | `%.16s…` |\n", r.NotBefore.Format("2006-01-02"),
			r.Issuer.FriendlyName, strings.Join(r.DNSNames, " "), status, r.CertSHA256)
	}
	fmt.Print(md.String())
	fmt.Printf("\nsummary: %v\n", counts)
	if p := os.Getenv("GITHUB_STEP_SUMMARY"); p != "" {
		if f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			f.WriteString(md.String())
			f.Close()
		}
	}
	if *jsonOut != "" {
		b, _ := json.MarshalIndent(results, "", "  ")
		if err := os.WriteFile(*jsonOut, append(b, '\n'), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "FAIL: %v\n", err)
			return 1
		}
	}
	for _, r := range ct.Warnings(results) {
		fmt.Fprintf(os.Stderr, "WARN: %s for %s: %s (%s)\n", r.Status, *domain, r.CertSHA256, r.Reason)
	}
	unfinished := ct.Unfinished(results)
	for _, r := range unfinished {
		fmt.Fprintf(os.Stderr, "FAIL: certificate whose bundles pcverify could not finish checking for %s: %s issued %s by %s (%s)\n",
			*domain, r.CertSHA256, r.NotBefore.Format(time.RFC3339), r.Issuer.Name, r.Reason)
	}
	if f := ct.Failing(results); len(f) > 0 {
		for _, r := range f {
			fmt.Fprintf(os.Stderr, "ALERT: %s for %s: %s issued %s by %s (spki %s)\n",
				r.Alert(), *domain, r.CertSHA256, r.NotBefore.Format(time.RFC3339), r.Issuer.Name, r.PubkeySHA256)
		}
		return 1
	}
	if historyBad > 0 {
		fmt.Fprintf(os.Stderr, "FAIL: %d error(s) filing the Certificate Transparency history\n", historyBad)
	}
	if revocationsBad > 0 {
		fmt.Fprintf(os.Stderr, "FAIL: %d error(s) filing revocations\n", revocationsBad)
	}
	if historyBad+revocationsBad > 0 || len(unfinished) > 0 {
		return 1
	}
	return 0
}
