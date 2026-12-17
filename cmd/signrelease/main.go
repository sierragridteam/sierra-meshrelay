// Command signrelease signs a release's SHA256SUMS for meshbridge's
// auto-update (see internal/update). The release workflow runs it with the
// signing keys' seeds (base64) in $MESHBRIDGE_RELEASE_SIGNING_KEY (ed25519)
// and $MESHBRIDGE_RELEASE_SIGNING_KEY_MLDSA (ML-DSA-65):
//
//	go run ./cmd/signrelease v0.7.0 dist/SHA256SUMS
//
// writes dist/SHA256SUMS.sig and dist/SHA256SUMS.mldsa.sig. It first checks
// both signatures against the keys built into meshbridge, so a release can't
// go out signed with a key bridges won't trust.
//
// The ML-DSA signature follows the key built into meshbridge
// (releaseKeyMLDSA in internal/update):
//
//   - no key built in, no seed: signs with ed25519 only, and warns loudly;
//   - a key built in and its seed: signs with both;
//   - one without the other, or a seed for another key: fails.
//
// To make the ML-DSA key pair (once; see "Release signing" in the README):
//
//	go run ./cmd/signrelease keygen-mldsa
package main

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/sierragridteam/sierra-meshrelay/internal/update"
)

const (
	seedEnv      = "MESHBRIDGE_RELEASE_SIGNING_KEY"
	mldsaSeedEnv = "MESHBRIDGE_RELEASE_SIGNING_KEY_MLDSA"
)

func main() {
	keys, err := update.Trusted()
	if err == nil {
		err = run(os.Args[1:], os.Getenv, keys, os.Stdout, os.Stderr)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "signrelease:", err)
		os.Exit(1)
	}
}

// run signs for the bridges that trust keys (the ones built into meshbridge).
func run(args []string, getenv func(string) string, keys *update.Keys, stdout, stderr io.Writer) error {
	if len(args) == 1 && args[0] == "keygen-mldsa" {
		return keygenMLDSA(stdout)
	}
	if len(args) != 2 {
		return errors.New("usage: signrelease <version> <path/to/SHA256SUMS>\n       signrelease keygen-mldsa")
	}
	version, path := args[0], args[1]
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(getenv(seedEnv)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return fmt.Errorf("$%s must be a base64 ed25519 seed", seedEnv)
	}
	// Decide about ML-DSA before reading or writing anything.
	mldsaKey, err := mldsaSigningKey(strings.TrimSpace(getenv(mldsaSeedEnv)), keys)
	if err != nil {
		return err
	}
	sums, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	sig := update.Sign(ed25519.NewKeyFromSeed(seed), version, sums)
	if err := update.Verify(keys.Ed25519, version, sums, sig); err != nil {
		return fmt.Errorf("the signing key isn't the one meshbridge trusts: %w", err)
	}
	var mldsaSig string
	if mldsaKey != nil {
		if mldsaSig, err = update.SignMLDSA(mldsaKey, version, sums); err != nil {
			return err
		}
		if err := update.VerifyMLDSA(keys.MLDSA, version, sums, mldsaSig); err != nil {
			return fmt.Errorf("the ML-DSA signing key isn't the one meshbridge trusts: %w", err)
		}
	}
	// What a bridge built from this commit will do with the release.
	if err := keys.Verify(version, sums, sig, mldsaSig); err != nil {
		return fmt.Errorf("meshbridge wouldn't accept this release: %w", err)
	}
	mldsaPath := path + strings.TrimPrefix(update.MLDSASigFile, update.SumsFile)
	if err := os.WriteFile(path+".sig", []byte(sig+"\n"), 0o644); err != nil {
		return err
	}
	if mldsaKey == nil {
		// Don't leave an earlier run's signature to be published by mistake.
		if err := os.Remove(mldsaPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		warnNoMLDSA(stderr, getenv("GITHUB_ACTIONS") == "true")
		fmt.Fprintf(stdout, "signed %s for %s (ed25519 only)\n", path, version)
		return nil
	}
	if err := os.WriteFile(mldsaPath, []byte(mldsaSig+"\n"), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "signed %s for %s (ed25519 and ML-DSA-65)\n", path, version)
	return nil
}

// mldsaSigningKey returns the ML-DSA key to sign with, or nil if this
// release is ed25519 only. The seed and the key built into meshbridge must
// agree: both absent, or the seed being that key's.
func mldsaSigningKey(seedB64 string, keys *update.Keys) (*mldsa.PrivateKey, error) {
	switch {
	case seedB64 == "" && !keys.RequiresMLDSA():
		return nil, nil
	case seedB64 == "":
		return nil, fmt.Errorf("meshbridge has an ML-DSA release key built in, but $%s is empty: "+
			"bridges built from this commit would refuse the release", mldsaSeedEnv)
	case !keys.RequiresMLDSA():
		return nil, fmt.Errorf("$%s is set, but meshbridge has no ML-DSA release key built in "+
			"(releaseKeyMLDSA in internal/update/update.go): commit the public key first, or unset the seed", mldsaSeedEnv)
	}
	seed, err := base64.StdEncoding.DecodeString(seedB64)
	if err != nil || len(seed) != mldsa.PrivateKeySize {
		return nil, fmt.Errorf("$%s must be a base64 ML-DSA seed (%d bytes)", mldsaSeedEnv, mldsa.PrivateKeySize)
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return nil, fmt.Errorf("$%s: %w", mldsaSeedEnv, err)
	}
	for _, trusted := range keys.MLDSA {
		if trusted.Equal(key.PublicKey()) {
			return key, nil
		}
	}
	return nil, fmt.Errorf("$%s isn't the seed of the ML-DSA release key built into meshbridge", mldsaSeedEnv)
}

func warnNoMLDSA(stderr io.Writer, actions bool) {
	const msg = "release signed with ed25519 ONLY: no ML-DSA release key is built into meshbridge " +
		"(releaseKeyMLDSA in internal/update/update.go is empty), so there is no " + update.MLDSASigFile +
		" and bridges don't ask for one. See \"Release signing\" in the README."
	if actions {
		// An annotation on the workflow run, not only a line in its log.
		fmt.Fprintln(stderr, "::warning title=No post-quantum release signature::"+msg)
	}
	bar := strings.Repeat("!", 78)
	fmt.Fprintf(stderr, "\n%s\nWARNING: %s\n%s\n\n", bar, msg, bar)
}

// keygenMLDSA prints a new ML-DSA-65 key pair. It writes no files: the seed
// goes where the person running it puts it.
func keygenMLDSA(stdout io.Writer) error {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return err
	}
	enc := base64.StdEncoding.EncodeToString
	fmt.Fprintf(stdout, "seed (SECRET: the Actions secret %s, and an offline backup; nowhere else):\n%s\n\n", mldsaSeedEnv, enc(key.Bytes()))
	fmt.Fprintf(stdout, "public key (not secret: the releaseKeyMLDSA constant in internal/update/update.go):\n%s\n", enc(key.PublicKey().Bytes()))
	return nil
}
