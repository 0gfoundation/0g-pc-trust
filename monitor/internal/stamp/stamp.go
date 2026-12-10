// Package stamp obtains a timestamp over a record's quote.json: a Sigstore bundle
// whose transparency-log entry and timestamp-authority token say the quote existed
// by then (GATEWAY-EVIDENCE.md §5.4).
//
// The signing is cosign's, run as a command, so the monitor keeps to the standard
// library and the cryptography is Sigstore's own client. It signs only in a GitHub
// Actions job with `id-token: write`, keylessly with the job's OIDC identity: anywhere
// else cosign falls back to an interactive device flow and waits for a browser, even
// when told which provider to use, so Sign refuses before starting it.
//
// The bundle is checked here only for shape: that it is a Sigstore bundle, over this
// quote.json, with a log entry and a time — an integrated time or a timestamp
// authority token, since a Rekor v2 entry carries no time of its own. A record keeps
// the first timestamp filed, so a bundle without a time would block every retry.
// Verifying it is the verifier's job (§6.2 V2), against a trust root it chooses.
package stamp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// DefaultTimeout bounds one cosign run when Cosign.Timeout is zero. Signing takes a
// few seconds; the bound is for a cosign that waits on something that will not come.
const DefaultTimeout = time.Minute

// ErrNoIdentity: there is no GitHub Actions OIDC token to sign with.
var ErrNoIdentity = errors.New("no GitHub Actions OIDC token (the job needs id-token: write); cosign would wait for a browser instead")

// getenv is os.Getenv, replaceable in tests.
var getenv = os.Getenv

// Signer obtains a Sigstore bundle over the file at path.
type Signer interface {
	Sign(ctx context.Context, path string) ([]byte, error)
}

// Cosign signs with the cosign command (v3: the protobuf bundle format and the
// signing configuration from Sigstore's TUF repository are its defaults).
type Cosign struct {
	// Path is the cosign binary; empty means "cosign" on PATH.
	Path string
	// Timeout bounds one signing; zero means DefaultTimeout.
	Timeout time.Duration
}

// Sign runs `cosign sign-blob --yes --oidc-provider github-actions --bundle <tmp>
// <path>` and returns the bundle. Outside GitHub Actions, or without id-token: write,
// it fails with ErrNoIdentity without running cosign.
func (c Cosign) Sign(ctx context.Context, path string) ([]byte, error) {
	if getenv("ACTIONS_ID_TOKEN_REQUEST_URL") == "" || getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN") == "" {
		return nil, ErrNoIdentity
	}
	bin := c.Path
	if bin == "" {
		bin = "cosign"
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("the run's deadline came before signing: %w", err)
	}
	run := ctx
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dir, err := os.MkdirTemp("", "stamp-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	out := filepath.Join(dir, "bundle.sigstore.json")
	cmd := exec.CommandContext(ctx, bin, "sign-blob", "--yes", "--oidc-provider", "github-actions", "--bundle", out, path)
	var stderr bytes.Buffer
	cmd.Stdout = &bytes.Buffer{} // the base64 signature, which the bundle also holds
	cmd.Stderr = &stderr
	cmd.WaitDelay = time.Second // do not wait on a child that still holds the pipes
	if err := cmd.Run(); err != nil {
		// The run's deadline first: it ends this context too, and is not cosign's fault.
		if run.Err() != nil {
			return nil, fmt.Errorf("the run's deadline came before cosign finished (%w): %s", run.Err(), lastLine(stderr.String()))
		}
		if ctx.Err() != nil {
			return nil, fmt.Errorf("cosign sign-blob did not finish within %s: %s", timeout, lastLine(stderr.String()))
		}
		return nil, fmt.Errorf("cosign sign-blob: %v: %s", err, lastLine(stderr.String()))
	}
	return os.ReadFile(out)
}

// Check reports whether b has the shape of a Sigstore bundle signing artifact: the
// bundle media type, a message signature whose SHA-256 digest is artifact's, a
// signing certificate, at least one transparency-log entry, and a time: a log entry's
// integratedTime or an RFC 3161 timestamp.
func Check(b, artifact []byte) error {
	var v struct {
		MediaType            string `json:"mediaType"`
		VerificationMaterial struct {
			Certificate *struct {
				RawBytes string `json:"rawBytes"`
			} `json:"certificate"`
			TlogEntries []struct {
				// protojson writes int64 as a string; accept a number too.
				IntegratedTime json.RawMessage `json:"integratedTime"`
			} `json:"tlogEntries"`
			TimestampVerificationData *struct {
				RFC3161Timestamps []struct {
					SignedTimestamp string `json:"signedTimestamp"`
				} `json:"rfc3161Timestamps"`
			} `json:"timestampVerificationData"`
		} `json:"verificationMaterial"`
		MessageSignature *struct {
			MessageDigest struct {
				Algorithm string `json:"algorithm"`
				Digest    string `json:"digest"`
			} `json:"messageDigest"`
			Signature string `json:"signature"`
		} `json:"messageSignature"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return fmt.Errorf("not JSON: %w", err)
	}
	if !strings.HasPrefix(v.MediaType, "application/vnd.dev.sigstore.bundle") {
		return fmt.Errorf("media type %q is not a Sigstore bundle", v.MediaType)
	}
	if v.MessageSignature == nil || v.MessageSignature.Signature == "" {
		return errors.New("no message signature")
	}
	if a := v.MessageSignature.MessageDigest.Algorithm; a != "SHA2_256" {
		return fmt.Errorf("message digest algorithm %q, want SHA2_256", a)
	}
	got, err := base64.StdEncoding.DecodeString(v.MessageSignature.MessageDigest.Digest)
	want := sha256.Sum256(artifact)
	if err != nil || !bytes.Equal(got, want[:]) {
		return errors.New("the bundle does not sign this file")
	}
	if v.VerificationMaterial.Certificate == nil || v.VerificationMaterial.Certificate.RawBytes == "" {
		return errors.New("no signing certificate")
	}
	if len(v.VerificationMaterial.TlogEntries) == 0 {
		return errors.New("no transparency-log entry")
	}
	for _, e := range v.VerificationMaterial.TlogEntries {
		if n, err := strconv.ParseInt(strings.Trim(string(e.IntegratedTime), `"`), 10, 64); err == nil && n > 0 {
			return nil
		}
	}
	if tv := v.VerificationMaterial.TimestampVerificationData; tv != nil {
		for _, ts := range tv.RFC3161Timestamps {
			if ts.SignedTimestamp != "" {
				return nil
			}
		}
	}
	return errors.New("no time: neither an integrated time in a log entry nor an RFC 3161 timestamp")
}

// Obtain signs the file at path with s and checks the result against the file's
// bytes, so a bundle over anything else — including the file as it was before a
// change — is refused.
func Obtain(ctx context.Context, s Signer, path string) ([]byte, error) {
	artifact, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, err := s.Sign(ctx, path)
	if err != nil {
		return nil, err
	}
	if err := Check(b, artifact); err != nil {
		return nil, fmt.Errorf("the signer's bundle: %w", err)
	}
	return b, nil
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		return s[i+1:]
	}
	return s
}
