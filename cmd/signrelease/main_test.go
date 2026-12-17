package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sierragridteam/sierra-meshrelay/internal/update"
)

var b64 = base64.StdEncoding.EncodeToString

func TestSignRelease(t *testing.T) {
	const version = "v9.9.9"
	edPub, edPriv, _ := ed25519.GenerateKey(nil)
	_, otherEd, _ := ed25519.GenerateKey(nil)
	ml, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	otherML, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	edOnly := &update.Keys{Ed25519: []ed25519.PublicKey{edPub}}
	both := &update.Keys{Ed25519: []ed25519.PublicKey{edPub}, MLDSA: []*mldsa.PublicKey{ml.PublicKey()}}
	edSeed, mlSeed := b64(edPriv.Seed()), b64(ml.Bytes())
	sums := []byte("abc  meshbridge_linux_amd64.tar.gz\n")

	for _, c := range []struct {
		name           string
		keys           *update.Keys
		edSeed, mlSeed string
		actions        bool
		// wantErr is in the error; "" means it signs.
		wantErr   string
		wantMLDSA bool
		wantWarn  bool
	}{
		{name: "both keys", keys: both, edSeed: edSeed, mlSeed: mlSeed, wantMLDSA: true},
		{name: "both keys, seed with a newline", keys: both, edSeed: edSeed, mlSeed: mlSeed + "\n", wantMLDSA: true},
		{name: "no ML-DSA key built in", keys: edOnly, edSeed: edSeed, wantWarn: true},
		{name: "no ML-DSA key built in, in Actions", keys: edOnly, edSeed: edSeed, actions: true, wantWarn: true},
		{name: "ML-DSA key built in, no seed", keys: both, edSeed: edSeed, wantErr: "MESHBRIDGE_RELEASE_SIGNING_KEY_MLDSA is empty"},
		{name: "ML-DSA key built in, another key's seed", keys: both, edSeed: edSeed, mlSeed: b64(otherML.Bytes()), wantErr: "isn't the seed of the ML-DSA release key"},
		{name: "ML-DSA key built in, seed not base64", keys: both, edSeed: edSeed, mlSeed: "not a seed!", wantErr: "must be a base64 ML-DSA seed"},
		{name: "ML-DSA key built in, seed too short", keys: both, edSeed: edSeed, mlSeed: b64([]byte("short")), wantErr: "must be a base64 ML-DSA seed"},
		{name: "seed, no ML-DSA key built in", keys: edOnly, edSeed: edSeed, mlSeed: mlSeed, wantErr: "no ML-DSA release key built in"},
		{name: "another ed25519 seed", keys: both, edSeed: b64(otherEd.Seed()), mlSeed: mlSeed, wantErr: "isn't the one meshbridge trusts"},
		{name: "no ed25519 seed", keys: both, mlSeed: mlSeed, wantErr: "must be a base64 ed25519 seed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "SHA256SUMS")
			if err := os.WriteFile(path, sums, 0o644); err != nil {
				t.Fatal(err)
			}
			// A signature left by an earlier run must not survive a run that makes none.
			mldsaPath := filepath.Join(dir, "SHA256SUMS.mldsa.sig")
			if !c.wantMLDSA && c.wantErr == "" {
				_ = os.WriteFile(mldsaPath, []byte("stale"), 0o644)
			}
			env := map[string]string{seedEnv: c.edSeed, mldsaSeedEnv: c.mlSeed}
			if c.actions {
				env["GITHUB_ACTIONS"] = "true"
			}
			var stdout, stderr bytes.Buffer
			err := run([]string{version, path}, func(k string) string { return env[k] }, c.keys, &stdout, &stderr)
			for _, secret := range []string{edSeed, mlSeed} {
				if strings.Contains(stdout.String()+stderr.String(), secret) || (err != nil && strings.Contains(err.Error(), secret)) {
					t.Fatal("printed a seed")
				}
			}
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("err = %v, want one with %q", err, c.wantErr)
				}
				for _, f := range []string{path + ".sig", mldsaPath} {
					if _, err := os.Stat(f); err == nil {
						t.Errorf("wrote %s anyway", filepath.Base(f))
					}
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			sig, _ := os.ReadFile(path + ".sig")
			if string(sig) != update.Sign(edPriv, version, sums)+"\n" {
				t.Errorf("SHA256SUMS.sig = %q", sig)
			}
			mlSig, mlErr := os.ReadFile(mldsaPath)
			if c.wantMLDSA {
				if mlErr != nil || !strings.HasSuffix(string(mlSig), "\n") || strings.Count(string(mlSig), "\n") != 1 {
					t.Fatalf("SHA256SUMS.mldsa.sig: %v, %d bytes", mlErr, len(mlSig))
				}
			} else if mlErr == nil {
				t.Errorf("SHA256SUMS.mldsa.sig exists: %q", mlSig)
			}
			// The bridges this release is for take it.
			if err := c.keys.Verify(version, sums, string(sig), string(mlSig)); err != nil {
				t.Error(err)
			}
			warned := strings.Contains(stderr.String(), "WARNING") && strings.Contains(stderr.String(), "ed25519 ONLY")
			if warned != c.wantWarn {
				t.Errorf("warned = %v:\n%s", warned, stderr.String())
			}
			if annotated := strings.Contains(stderr.String(), "::warning "); annotated != (c.wantWarn && c.actions) {
				t.Errorf("annotation = %v:\n%s", annotated, stderr.String())
			}
		})
	}
}

func TestKeygenMLDSA(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	var stdout, stderr bytes.Buffer
	if err := run([]string{"keygen-mldsa"}, func(string) string { return "" }, &update.Keys{}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("keygen wrote %d files", len(entries))
	}
	// Label, value, blank, label, value.
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 5 || !strings.Contains(lines[0], mldsaSeedEnv) || !strings.Contains(lines[3], "releaseKeyMLDSA") {
		t.Fatalf("output:\n%s", stdout.String())
	}
	seed, err := base64.StdEncoding.DecodeString(lines[1])
	if err != nil {
		t.Fatal(err)
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := update.ParseMLDSAPublicKey(lines[4])
	if err != nil || !pub.Equal(key.PublicKey()) {
		t.Fatalf("the public key isn't the seed's: %v", err)
	}
	// What it printed works as the pair: signing with the seed verifies
	// against the public key as meshbridge would have it built in.
	_, edPriv, _ := ed25519.GenerateKey(nil)
	keys := &update.Keys{Ed25519: []ed25519.PublicKey{edPriv.Public().(ed25519.PublicKey)}, MLDSA: []*mldsa.PublicKey{pub}}
	path := filepath.Join(t.TempDir(), "SHA256SUMS")
	_ = os.WriteFile(path, []byte("abc  x\n"), 0o644)
	env := map[string]string{seedEnv: b64(edPriv.Seed()), mldsaSeedEnv: lines[1]}
	if err := run([]string{"v1.0.0", path}, func(k string) string { return env[k] }, keys, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"v1.0.0"}, {"keygen-mldsa", "extra", "more"}} {
		if err := run(args, func(string) string { return "" }, &update.Keys{}, &bytes.Buffer{}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "usage") {
			t.Errorf("%v: %v", args, err)
		}
	}
}
