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
			err := run([]string{version, path}, func(k string) string { return env[k] }, c.keys, strings.NewReader(""), &stdout, &stderr)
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
	if err := run([]string{"keygen-mldsa"}, func(string) string { return "" }, &update.Keys{}, strings.NewReader(""), &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("keygen wrote %d files", len(entries))
	}
	// Three of: label, value, blank.
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 8 || !strings.Contains(lines[0], mldsaSeedEnv) || !strings.Contains(lines[3], "releaseKeyMLDSA") ||
		!strings.Contains(lines[6], "fingerprint") {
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
	if err := run([]string{"v1.0.0", path}, func(k string) string { return env[k] }, keys, strings.NewReader(""), &stdout, &stderr); err != nil {
		t.Fatal(err)
	}

	// pubkey-mldsa derives the same public key and fingerprint from the
	// seed, on stdin or in the environment, and prints no seed.
	noEnv := func(string) string { return "" }
	for name, in := range map[string]struct {
		getenv func(string) string
		stdin  string
	}{
		"stdin":       {noEnv, lines[1] + "\n"},
		"environment": {func(k string) string { return env[k] }, ""},
	} {
		var out bytes.Buffer
		if err := run([]string{"pubkey-mldsa"}, in.getenv, &update.Keys{}, strings.NewReader(in.stdin), &out, &stderr); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !strings.Contains(out.String(), "\n"+lines[4]+"\n") || !strings.Contains(out.String(), "\n"+lines[7]+"\n") {
			t.Errorf("%s: not the key keygen printed:\n%s", name, out.String())
		}
		if strings.Contains(out.String(), lines[1]) {
			t.Errorf("%s: printed the seed", name)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("wrote %d files", len(entries))
	}
}

func TestPubkeyMLDSA(t *testing.T) {
	ml, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	other, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	builtIn := &update.Keys{MLDSA: []*mldsa.PublicKey{ml.PublicKey()}}
	noEnv := func(string) string { return "" }
	pubkey := func(keys *update.Keys, stdin string) (string, error) {
		var out bytes.Buffer
		err := run([]string{"pubkey-mldsa"}, noEnv, keys, strings.NewReader(stdin), &out, &bytes.Buffer{})
		return out.String(), err
	}
	// Against the key built into meshbridge: the backup check after the ceremony.
	if out, err := pubkey(builtIn, b64(ml.Bytes())); err != nil || !strings.Contains(out, "This is the seed of the ML-DSA release key built into meshbridge") {
		t.Fatalf("the right seed: %v\n%s", err, out)
	}
	if _, err := pubkey(builtIn, b64(other.Bytes())); err == nil || !strings.Contains(err.Error(), "NOT the seed") {
		t.Fatalf("another key's seed: %v", err)
	}
	// A damaged copy is an error, and the error doesn't repeat it.
	for name, bad := range map[string]string{
		"empty":          "",
		"truncated":      b64(ml.Bytes())[:40],
		"not a seed":     "correct horse battery staple",
		"the public key": b64(ml.PublicKey().Bytes()),
	} {
		_, err := pubkey(&update.Keys{}, bad)
		if err == nil || !strings.Contains(err.Error(), "must be a base64 ML-DSA seed") {
			t.Errorf("%s: %v", name, err)
		} else if bad != "" && strings.Contains(err.Error(), bad) {
			t.Errorf("%s: the error repeats the input", name)
		}
	}
	// A seed on the command line is a usage error, not a third way in.
	if err := run([]string{"pubkey-mldsa", b64(ml.Bytes())}, noEnv, &update.Keys{}, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
		t.Fatal("took a seed from the command line")
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"v1.0.0"}, {"keygen-mldsa", "extra", "more"}} {
		if err := run(args, func(string) string { return "" }, &update.Keys{}, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "usage") {
			t.Errorf("%v: %v", args, err)
		}
	}
}
