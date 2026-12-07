// Command pctrust-monitor archives gateway evidence bundles and checks
// Certificate Transparency against the archive.
//
//	pctrust-monitor archive -domain router-api.0g.ai -out <records checkout> \
//	    -dstack-zone integratenetwork.work -dstack-labels a,b,c
//	pctrust-monitor ctcheck -domain router-api.0g.ai -archive <records checkout> \
//	    -known <records checkout>/ct/known.json -since 2026-12-07
//
// Exit status: 0 all good, 1 something needs a human (a bundle that does not
// verify, nothing reachable, or an unexplained certificate), 2 usage error.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/0gfoundation/0g-pc-trust/monitor/internal/archive"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/bundle"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/ct"
	"github.com/0gfoundation/0g-pc-trust/monitor/internal/discover"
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
	skipDomain := fs.Bool("skip-domain", false, "do not fetch https://<domain>/evidences/")
	timeout := fs.Duration("timeout", 2*time.Minute, "overall timeout")
	var endpoints listFlag
	fs.Var(&endpoints, "endpoint", "extra evidence URL ending in /evidences/ (repeatable)")
	fs.Parse(args)
	if *domain == "" || *out == "" {
		fs.Usage()
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	var eps []discover.Endpoint
	if !*skipDomain {
		eps = append(eps, discover.Endpoint{Name: "domain", URL: "https://" + *domain + "/evidences/"})
	}
	for _, u := range endpoints {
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
		wrote, err := archive.Store(*out, files, s, ep.URL, now)
		if err != nil {
			fmt.Fprintf(os.Stderr, "FAIL: %s: store: %v\n", ep.Name, err)
			bad++
			continue
		}
		state := "already archived"
		if wrote {
			state = "ARCHIVED"
		}
		fmt.Printf("%s: cert %s spki %s not_before %s: %s\n",
			ep.Name, s.CertSHA256, s.SPKISHA256, s.NotBefore.Format(time.RFC3339), state)
	}
	if bad > 0 || ok == 0 {
		if ok == 0 {
			fmt.Fprintln(os.Stderr, "FAIL: no endpoint served a verifiable bundle")
		}
		return 1
	}
	return 0
}

func runCTCheck(args []string) int {
	fs := flag.NewFlagSet("ctcheck", flag.ExitOnError)
	domain := fs.String("domain", "", "gateway domain (required)")
	root := fs.String("archive", "", "archive root (required)")
	knownPath := fs.String("known", "", "known-certificates JSON file")
	sinceStr := fs.String("since", "", "date archiving began, YYYY-MM-DD (required)")
	jsonOut := fs.String("json", "", "also write the full report as JSON to this file")
	endpoint := fs.String("certspotter", ct.DefaultEndpoint, "Cert Spotter issuances endpoint")
	fs.Parse(args)
	if *domain == "" || *root == "" || *sinceStr == "" {
		fs.Usage()
		return 2
	}
	since, err := time.Parse("2006-01-02", *sinceStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "-since: %v\n", err)
		return 2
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
	idx := ct.Index{Certs: map[string]bool{}, SPKIs: map[string]bool{}}
	for _, e := range entries {
		idx.Certs[e.Summary.CertSHA256] = true
		idx.SPKIs[e.Summary.SPKISHA256] = true
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	c := &ct.Client{HTTP: &http.Client{Timeout: 60 * time.Second}, Endpoint: *endpoint, Token: os.Getenv("CERTSPOTTER_API_TOKEN")}
	iss, err := c.Issuances(ctx, *domain)
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: %v\n", err)
		return 1
	}
	results := ct.Classify(*domain, iss, idx, known, since)

	counts := map[ct.Status]int{}
	var md strings.Builder
	fmt.Fprintf(&md, "### Certificate Transparency: %s\n\n%d unexpired certificates; %d bundles archived.\n\n", *domain, len(results), len(entries))
	md.WriteString("| not before | issuer | names | status | cert sha256 |\n|---|---|---|---|---|\n")
	for _, r := range results {
		counts[r.Status]++
		status := string(r.Status)
		if r.Reason != "" && r.Status != ct.WildcardGap {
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
	if f := ct.Failing(results); len(f) > 0 {
		for _, r := range f {
			fmt.Fprintf(os.Stderr, "ALERT: unexplained certificate for %s: %s issued %s by %s (spki %s)\n",
				*domain, r.CertSHA256, r.NotBefore.Format(time.RFC3339), r.Issuer.Name, r.PubkeySHA256)
		}
		return 1
	}
	return 0
}
