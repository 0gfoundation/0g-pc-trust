// Package stamp obtains a timestamp over a record's quote.json: a Sigstore bundle
// whose transparency-log entry and timestamp-authority token say the quote existed
// by then (GATEWAY-EVIDENCE.md §5.4).
//
// The signing is cosign's, run as a command, so the monitor keeps to the standard
// library and the cryptography is Sigstore's own client. In a GitHub Actions job with
// `id-token: write`, cosign signs keylessly with the job's OIDC identity.
//
// The bundle is checked here only for shape: that it is a Sigstore bundle, over this
// quote.json, with a log entry. Verifying it is the verifier's job (§6.2 V3), against
// a trust root it chooses; a bad bundle filed by mistake costs nothing, because a
// timestamp that does not verify does not count.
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
	"strings"
)

// Signer obtains a Sigstore bundle over the file at path.
type Signer interface {
	Sign(ctx context.Context, path string) ([]byte, error)
}

// Cosign signs with the cosign command (v3: the protobuf bundle format and the
// signing configuration from Sigstore's TUF repository are its defaults).
type Cosign struct {
	// Path is the cosign binary; empty means "cosign" on PATH.
	Path string
}

// Sign runs `cosign sign-blob --yes --bundle <tmp> <path>` and returns the bundle.
func (c Cosign) Sign(ctx context.Context, path string) ([]byte, error) {
	bin := c.Path
	if bin == "" {
		bin = "cosign"
	}
	dir, err := os.MkdirTemp("", "stamp-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	out := filepath.Join(dir, "bundle.sigstore.json")
	cmd := exec.CommandContext(ctx, bin, "sign-blob", "--yes", "--bundle", out, path)
	var stderr bytes.Buffer
	cmd.Stdout = &bytes.Buffer{} // the base64 signature, which the bundle also holds
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("cosign sign-blob: %v: %s", err, lastLine(stderr.String()))
	}
	return os.ReadFile(out)
}

// Check reports whether b has the shape of a Sigstore bundle signing artifact: the
// bundle media type, a message signature whose SHA-256 digest is artifact's, a
// signing certificate, and at least one transparency-log entry.
func Check(b, artifact []byte) error {
	var v struct {
		MediaType            string `json:"mediaType"`
		VerificationMaterial struct {
			Certificate *struct {
				RawBytes string `json:"rawBytes"`
			} `json:"certificate"`
			TlogEntries []json.RawMessage `json:"tlogEntries"`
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
	return nil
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
