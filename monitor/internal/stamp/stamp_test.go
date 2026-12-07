package stamp

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
}

// fakeCosign writes a script that behaves like `cosign sign-blob --yes --bundle OUT
// FILE`: it copies fixture to OUT, or fails with a message when fixture is empty.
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
		// Arguments: sign-blob --yes --bundle OUT FILE.
		body += `[ "$1 $2 $3" = "sign-blob --yes --bundle" ] || { echo "unexpected args: $*" >&2; exit 2; }
[ -f "$5" ] || { echo "no file $5" >&2; exit 2; }
cp "` + fx + `" "$4"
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
