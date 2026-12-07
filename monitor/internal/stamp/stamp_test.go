package stamp

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// bundleFor is a bundle with the shape cosign v3 writes, signing artifact.
func bundleFor(artifact []byte) map[string]any {
	d := sha256.Sum256(artifact)
	return map[string]any{
		"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": map[string]any{
			"certificate": map[string]any{"rawBytes": "MIIC"},
			"tlogEntries": []any{map[string]any{"logIndex": "1", "integratedTime": "1796630000"}},
		},
		"messageSignature": map[string]any{
			"messageDigest": map[string]any{"algorithm": "SHA2_256", "digest": base64.StdEncoding.EncodeToString(d[:])},
			"signature":     "MEUC",
		},
	}
}

func encode(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCheck(t *testing.T) {
	artifact := []byte(`{"quote":"…"}`)
	if err := Check(encode(t, bundleFor(artifact)), artifact); err != nil {
		t.Fatalf("a well-formed bundle: %v", err)
	}
	for _, c := range []struct {
		name string
		edit func(b map[string]any)
		want string
	}{
		{"another artifact", func(b map[string]any) {
			b["messageSignature"] = bundleFor([]byte("other"))["messageSignature"]
		}, "does not sign this file"},
		{"not a bundle", func(b map[string]any) { b["mediaType"] = "application/json" }, "not a Sigstore bundle"},
		{"a DSSE envelope instead", func(b map[string]any) { delete(b, "messageSignature") }, "no message signature"},
		{"SHA-512", func(b map[string]any) {
			b["messageSignature"].(map[string]any)["messageDigest"].(map[string]any)["algorithm"] = "SHA2_512"
		}, "SHA2_256"},
		{"no log entry", func(b map[string]any) {
			b["verificationMaterial"].(map[string]any)["tlogEntries"] = []any{}
		}, "transparency-log"},
		{"no certificate", func(b map[string]any) {
			delete(b["verificationMaterial"].(map[string]any), "certificate")
		}, "certificate"},
		// A Rekor v2 entry has no integrated time; without a TSA token the bundle proves
		// no time, and filing it would block every retry.
		{"no time", func(b map[string]any) {
			b["verificationMaterial"].(map[string]any)["tlogEntries"] = []any{map[string]any{"logIndex": "1"}}
		}, "no time"},
		{"a zero integrated time", func(b map[string]any) {
			b["verificationMaterial"].(map[string]any)["tlogEntries"] = []any{map[string]any{"integratedTime": "0"}}
		}, "no time"},
		{"an empty TSA list", func(b map[string]any) {
			vm := b["verificationMaterial"].(map[string]any)
			vm["tlogEntries"] = []any{map[string]any{"logIndex": "1"}}
			vm["timestampVerificationData"] = map[string]any{"rfc3161Timestamps": []any{}}
		}, "no time"},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := bundleFor(artifact)
			c.edit(b)
			err := Check(encode(t, b), artifact)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want an error containing %q", err, c.want)
			}
		})
	}
	if err := Check([]byte("not json"), artifact); err == nil {
		t.Fatal("accepted non-JSON")
	}

	// The time may come from a timestamp authority instead (Rekor v2), or as a number.
	b := bundleFor(artifact)
	vm := b["verificationMaterial"].(map[string]any)
	vm["tlogEntries"] = []any{map[string]any{"logIndex": "1"}}
	vm["timestampVerificationData"] = map[string]any{"rfc3161Timestamps": []any{map[string]any{"signedTimestamp": "MIIE"}}}
	if err := Check(encode(t, b), artifact); err != nil {
		t.Errorf("a bundle timed by a TSA: %v", err)
	}
	vm["tlogEntries"] = []any{map[string]any{"integratedTime": 1796630000}}
	delete(vm, "timestampVerificationData")
	if err := Check(encode(t, b), artifact); err != nil {
		t.Errorf("a numeric integrated time: %v", err)
	}
}

// inActions makes Sign see a GitHub Actions OIDC token.
func inActions(t *testing.T) {
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://token.example/")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "x")
}

// fakeCosign writes a script that behaves like `cosign sign-blob --yes --oidc-provider
// github-actions --bundle OUT FILE`: it copies fixture to OUT, or fails with a message
// when fixture is empty.
func fakeCosign(t *testing.T, fixture []byte) string {
	t.Helper()
	dir := t.TempDir()
	script := filepath.Join(dir, "cosign")
	body := "#!/bin/sh\n"
	if fixture == nil {
		body += "echo 'Error: getting signer: no OIDC token' >&2\nexit 1\n"
	} else {
		fx := filepath.Join(dir, "fixture.json")
		if err := os.WriteFile(fx, fixture, 0o644); err != nil {
			t.Fatal(err)
		}
		// Arguments: sign-blob --yes --oidc-provider github-actions --bundle OUT FILE.
		body += `[ "$1 $2 $3 $4 $5" = "sign-blob --yes --oidc-provider github-actions --bundle" ] || { echo "unexpected args: $*" >&2; exit 2; }
[ -f "$7" ] || { echo "no file $7" >&2; exit 2; }
cp "` + fx + `" "$6"
echo MEUC
`
	}
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return script
}

func TestObtainWithCosign(t *testing.T) {
	dir := t.TempDir()
	quote := filepath.Join(dir, "quote.json")
	artifact := []byte(`{"quote":"q"}`)
	if err := os.WriteFile(quote, artifact, 0o644); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	inActions(t)

	want := encode(t, bundleFor(artifact))
	got, err := Obtain(ctx, Cosign{Path: fakeCosign(t, want)}, quote)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatal("the bundle returned is not the one cosign wrote")
	}

	// A bundle over something else is refused, not filed.
	if _, err := Obtain(ctx, Cosign{Path: fakeCosign(t, encode(t, bundleFor([]byte("x"))))}, quote); err == nil ||
		!strings.Contains(err.Error(), "does not sign this file") {
		t.Fatalf("bundle over another file: %v", err)
	}
	// cosign's own error is passed on.
	if _, err := Obtain(ctx, Cosign{Path: fakeCosign(t, nil)}, quote); err == nil ||
		!strings.Contains(err.Error(), "no OIDC token") {
		t.Fatalf("failing cosign: %v", err)
	}
	if _, err := Obtain(ctx, Cosign{Path: filepath.Join(dir, "missing")}, quote); err == nil {
		t.Fatal("a missing cosign succeeded")
	}
}

// Without an Actions OIDC token cosign would wait for a browser (device flow), so Sign
// refuses before running it.
func TestSignWithoutIdentityDoesNotRunCosign(t *testing.T) {
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "")
	dir := t.TempDir()
	ran := filepath.Join(dir, "ran")
	script := filepath.Join(dir, "cosign")
	if err := os.WriteFile(script, []byte("#!/bin/sh\ntouch "+ran+"\nsleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := (Cosign{Path: script}).Sign(context.Background(), script); !errors.Is(err, ErrNoIdentity) {
		t.Fatalf("got %v, want ErrNoIdentity", err)
	}
	if _, err := os.Stat(ran); err == nil {
		t.Fatal("cosign was run")
	}
}

// A cosign that hangs is stopped at the timeout, not at the run's deadline.
func TestSignTimesOut(t *testing.T) {
	inActions(t)
	dir := t.TempDir()
	script := filepath.Join(dir, "cosign")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho 'Non-interactive mode detected, using device flow.' >&2\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err := (Cosign{Path: script, Timeout: 200 * time.Millisecond}).Sign(context.Background(), script)
	if err == nil || !strings.Contains(err.Error(), "did not finish within") || !strings.Contains(err.Error(), "device flow") {
		t.Fatalf("got %v, want a timeout naming what cosign was doing", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("Sign returned after %s", d)
	}
}

// When the run's deadline ends the signing, the error says so rather than blaming
// cosign's own timeout.
func TestSignNamesTheRunDeadline(t *testing.T) {
	inActions(t)
	dir := t.TempDir()
	script := filepath.Join(dir, "cosign")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, err := (Cosign{Path: script, Timeout: time.Minute}).Sign(ctx, script)
	if err == nil || !strings.Contains(err.Error(), "run's deadline") || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v, want the run's deadline", err)
	}
	if _, err := (Cosign{Path: script}).Sign(ctx, script); err == nil || !strings.Contains(err.Error(), "before signing") {
		t.Fatalf("after the deadline: %v", err)
	}
}
