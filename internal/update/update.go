// Package update stages and applies signed meshbridge releases.
//
// Trust is anchored in an ed25519 key: the release workflow signs
// "meshbridge release <version>\n" followed by the release's SHA256SUMS, and
// publishes the signature as SHA256SUMS.sig (base64). A bridge accepts a
// release only if that signature verifies against a key built into it and
// the archive's SHA-256 is in the signed SHA256SUMS. Neither GitHub nor the
// relay (which only says which version to install) can push code a bridge
// will run.
//
// A build that also has an ML-DSA-65 (FIPS 204) key built in requires a
// second signature as well, over the same message, published as
// SHA256SUMS.mldsa.sig (base64): both must verify, so forging a release
// takes breaking ed25519 and ML-DSA. A build without an ML-DSA key never
// asks for that file, which is why releases can carry it before every
// bridge knows about it.
//
// Updating has two halves, because the running bridge can't replace its own
// binary (systemd's sandbox and the Windows service account both keep it
// read-only, on purpose):
//
//   - Stage (the bridge): download and verify into <config dir>/update/.
//   - Apply (root on Linux, via ExecStartPre; SYSTEM on Windows, via a
//     scheduled task): verify again, check the new binary runs, and swap it
//     in.
package update

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

// releaseKey is the release signing key's public half (base64).
const releaseKey = "NEx/iDcd5IM0UvKFJUc8BM0n4N1LzmU2RZ3TM0SdLPE="

// extraKey adds a trusted key at build time, for tests only:
// -ldflags "-X github.com/sierragridteam/sierra-meshrelay/internal/update.extraKey=…".
var extraKey string

// releaseKeyMLDSA is the ML-DSA-65 release signing key's public half
// (base64 of its 1952-byte encoding, from "signrelease keygen-mldsa").
//
// A bridge built with it refuses every release without a valid ML-DSA
// signature: see "Release signing" in the README before changing it.
const releaseKeyMLDSA = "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"

// extraKeyMLDSA adds a trusted ML-DSA-65 key at build time, for tests only:
// -ldflags "-X github.com/sierragridteam/sierra-meshrelay/internal/update.extraKeyMLDSA=…".
var extraKeyMLDSA string

// TrustedKeys are the ed25519 keys a release signature may verify against.
func TrustedKeys() []ed25519.PublicKey {
	var out []ed25519.PublicKey
	for _, k := range []string{releaseKey, extraKey} {
		if b, err := base64.StdEncoding.DecodeString(k); err == nil && len(b) == ed25519.PublicKeySize {
			out = append(out, ed25519.PublicKey(b))
		}
	}
	return out
}

// TrustedMLDSAKeys are the ML-DSA-65 keys a release's second signature may
// verify against: none in a build that requires only ed25519. A key that is
// set but doesn't parse is an error, not a missing key, so that a damaged
// constant can't quietly turn the requirement off.
func TrustedMLDSAKeys() ([]*mldsa.PublicKey, error) {
	return parseMLDSAKeys(releaseKeyMLDSA, extraKeyMLDSA)
}

func parseMLDSAKeys(encoded ...string) ([]*mldsa.PublicKey, error) {
	var out []*mldsa.PublicKey
	for _, k := range encoded {
		if k == "" {
			continue
		}
		pk, err := ParseMLDSAPublicKey(k)
		if err != nil {
			return nil, err
		}
		out = append(out, pk)
	}
	return out, nil
}

// ParseMLDSAPublicKey decodes a base64 ML-DSA-65 public key.
func ParseMLDSAPublicKey(encoded string) (*mldsa.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return nil, errors.New("the ML-DSA release key isn't base64")
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), b)
	if err != nil {
		return nil, fmt.Errorf("the ML-DSA release key isn't an ML-DSA-65 public key: %w", err)
	}
	return pk, nil
}

// Keys are the keys a release must verify against: one of Ed25519, and,
// when MLDSA isn't empty, one of MLDSA as well.
type Keys struct {
	Ed25519 []ed25519.PublicKey
	MLDSA   []*mldsa.PublicKey
}

// Trusted returns the keys built into this binary.
func Trusted() (*Keys, error) {
	ml, err := TrustedMLDSAKeys()
	if err != nil {
		return nil, err
	}
	return &Keys{Ed25519: TrustedKeys(), MLDSA: ml}, nil
}

// orTrusted returns k, or the built-in keys if k is nil.
func (k *Keys) orTrusted() (*Keys, error) {
	if k == nil {
		var err error
		if k, err = Trusted(); err != nil {
			return nil, err
		}
	}
	if len(k.Ed25519) == 0 {
		return nil, errors.New("this build has no release signing key")
	}
	return k, nil
}

// RequiresMLDSA reports whether a release needs an ML-DSA signature too.
func (k *Keys) RequiresMLDSA() bool { return len(k.MLDSA) > 0 }

// Files in a release and in the staging directory.
const (
	SumsFile     = "SHA256SUMS"
	SigFile      = "SHA256SUMS.sig"
	MLDSASigFile = "SHA256SUMS.mldsa.sig"
	versionFile  = "version"
	readyFile    = "ready"
	StageDir     = "update"
)

// mldsaContext is the FIPS 204 context string of a release's ML-DSA
// signature. It keeps the signature from standing in for one this key made
// for any other purpose. Changing it invalidates every signature.
const mldsaContext = "meshbridge-release-mldsa65-v1"

// signedMessage is what a release signature covers.
func signedMessage(version string, sums []byte) []byte {
	return append([]byte("meshbridge release "+version+"\n"), sums...)
}

// Sign signs a release's SHA256SUMS (for the release workflow).
func Sign(key ed25519.PrivateKey, version string, sums []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(key, signedMessage(version, sums)))
}

// Verify checks a release signature against keys.
func Verify(keys []ed25519.PublicKey, version string, sums []byte, sig string) error {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sig))
	if err != nil {
		return errors.New("release signature isn't base64")
	}
	msg := signedMessage(version, sums)
	for _, k := range keys {
		if ed25519.Verify(k, msg, raw) {
			return nil
		}
	}
	return errors.New("release signature doesn't verify against a trusted key")
}

// SignMLDSA makes a release's second signature: ML-DSA-65 over the same
// message Sign covers, under mldsaContext.
func SignMLDSA(key *mldsa.PrivateKey, version string, sums []byte) (string, error) {
	if key.PublicKey().Parameters() != mldsa.MLDSA65() {
		return "", errors.New("the ML-DSA release key must be ML-DSA-65")
	}
	sig, err := key.Sign(nil, signedMessage(version, sums), &mldsa.Options{Context: mldsaContext})
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

// VerifyMLDSA checks a release's ML-DSA signature against keys.
func VerifyMLDSA(keys []*mldsa.PublicKey, version string, sums []byte, sig string) error {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sig))
	if err != nil {
		return errors.New("release ML-DSA signature isn't base64")
	}
	if len(raw) != mldsa.MLDSA65SignatureSize {
		return errors.New("release ML-DSA signature isn't an ML-DSA-65 signature")
	}
	msg := signedMessage(version, sums)
	for _, k := range keys {
		if mldsa.Verify(k, msg, raw, &mldsa.Options{Context: mldsaContext}) == nil {
			return nil
		}
	}
	return errors.New("release ML-DSA signature doesn't verify against a trusted key")
}

// Verify checks a release's signatures: sig (SHA256SUMS.sig) always, and
// mldsaSig (SHA256SUMS.mldsa.sig) too when k has ML-DSA keys. Without them
// mldsaSig is ignored.
func (k *Keys) Verify(version string, sums []byte, sig, mldsaSig string) error {
	if err := Verify(k.Ed25519, version, sums, sig); err != nil {
		return err
	}
	if !k.RequiresMLDSA() {
		return nil
	}
	if strings.TrimSpace(mldsaSig) == "" {
		return errors.New("release has no ML-DSA signature (" + MLDSASigFile + "), which this build requires")
	}
	return VerifyMLDSA(k.MLDSA, version, sums, mldsaSig)
}

// AssetName is this build's release archive name.
func AssetName() string { return assetName(runtime.GOOS, runtime.GOARCH, goarm()) }

func assetName(goos, goarch, arm string) string {
	name := "meshbridge_" + goos + "_" + goarch
	if goarch == "arm" && arm != "" {
		name += "v" + strings.TrimSuffix(arm, ",softfloat")
	}
	if goos == "windows" {
		return name + ".zip"
	}
	return name + ".tar.gz"
}

func goarm() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "GOARM" {
				return s.Value
			}
		}
	}
	return ""
}

// BinaryName is the executable's name inside an archive.
func BinaryName() string {
	if runtime.GOOS == "windows" {
		return "meshbridge.exe"
	}
	return "meshbridge"
}

// Newer reports whether version a is newer than b (vX.Y.Z; anything that
// doesn't parse, such as "dev", is never newer and never older).
func Newer(a, b string) bool {
	pa, oka := parse(a)
	pb, okb := parse(b)
	if !oka || !okb {
		return false
	}
	for i := range pa {
		if pa[i] != pb[i] {
			return pa[i] > pb[i]
		}
	}
	return false
}

func parse(v string) ([3]int, bool) {
	var out [3]int
	parts := strings.SplitN(strings.TrimPrefix(v, "v"), ".", 3)
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		if i == 2 {
			p, _, _ = strings.Cut(p, "-") // v1.2.3-rc1 counts as v1.2.3
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

// sumFor finds an asset's SHA-256 in a SHA256SUMS file.
func sumFor(sums []byte, asset string) (string, bool) {
	sc := bufio.NewScanner(bytes.NewReader(sums))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == asset {
			return strings.ToLower(f[0]), true
		}
	}
	return "", false
}

// Stager downloads releases into dir/update.
type Stager struct {
	Dir  string // the config directory
	HTTP *http.Client
	Keys *Keys // default Trusted()
}

const maxDownload = 64 << 20

// errNotFound is a download the server says isn't there (HTTP 404).
var errNotFound = errors.New("not found")

func (s *Stager) get(ctx context.Context, url string) ([]byte, error) {
	hc := s.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 5 * time.Minute}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("GET %s: HTTP %d: %w", url, resp.StatusCode, errNotFound)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: HTTP %d", url, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxDownload+1))
	if len(b) > maxDownload {
		return nil, fmt.Errorf("GET %s: larger than %d bytes", url, maxDownload)
	}
	return b, err
}

// Stage downloads version from baseURL (the release's download directory),
// verifies it and leaves it in dir/update, replacing anything staged before.
func (s *Stager) Stage(ctx context.Context, baseURL, version string) error {
	keys, err := s.Keys.orTrusted()
	if err != nil {
		return err
	}
	baseURL = strings.TrimRight(baseURL, "/")
	sums, err := s.get(ctx, baseURL+"/"+SumsFile)
	if err != nil {
		return err
	}
	sig, err := s.get(ctx, baseURL+"/"+SigFile)
	if err != nil {
		return err
	}
	// A build with no ML-DSA key doesn't ask for the second signature.
	var mldsaSig []byte
	if keys.RequiresMLDSA() {
		mldsaSig, err = s.get(ctx, baseURL+"/"+MLDSASigFile)
		if errors.Is(err, errNotFound) {
			return fmt.Errorf("release %s has no ML-DSA signature (%s), which this build requires", version, MLDSASigFile)
		}
		if err != nil {
			return err
		}
	}
	if err := keys.Verify(version, sums, string(sig), string(mldsaSig)); err != nil {
		return err
	}
	asset := AssetName()
	want, ok := sumFor(sums, asset)
	if !ok {
		return fmt.Errorf("release %s has no %s", version, asset)
	}
	archive, err := s.get(ctx, baseURL+"/"+asset)
	if err != nil {
		return err
	}
	if got := sha256.Sum256(archive); hex.EncodeToString(got[:]) != want {
		return fmt.Errorf("%s doesn't match its checksum", asset)
	}
	tmp := filepath.Join(s.Dir, StageDir+".tmp")
	_ = os.RemoveAll(tmp)
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return err
	}
	staged := map[string][]byte{SumsFile: sums, SigFile: sig, asset: archive, versionFile: []byte(version)}
	if keys.RequiresMLDSA() {
		staged[MLDSASigFile] = mldsaSig
	}
	for name, data := range staged {
		if err := os.WriteFile(filepath.Join(tmp, name), data, 0o600); err != nil {
			return err
		}
	}
	final := filepath.Join(s.Dir, StageDir)
	_ = os.RemoveAll(final)
	return os.Rename(tmp, final)
}

// MarkReady says the staged update may be applied now (the bridge is idle).
func MarkReady(dir string) error {
	return os.WriteFile(filepath.Join(dir, StageDir, readyFile), nil, 0o600)
}

// Staged returns the staged version, if any, and whether it's marked ready.
func Staged(dir string) (version string, ready bool) {
	b, err := os.ReadFile(filepath.Join(dir, StageDir, versionFile))
	if err != nil {
		return "", false
	}
	_, err = os.Stat(filepath.Join(dir, StageDir, readyFile))
	return strings.TrimSpace(string(b)), err == nil
}

// Discard removes a staged update.
func Discard(dir string) error { return os.RemoveAll(filepath.Join(dir, StageDir)) }

// Apply verifies the update staged in dir and installs its binary at
// binary, if it is newer than current. It always removes the staged files,
// so a bad update isn't retried forever. It returns the installed version,
// or "" if there was nothing (newer) to apply. A nil keys means Trusted().
func Apply(dir, binary, current string, keys *Keys) (string, error) {
	version, _ := Staged(dir)
	if version == "" {
		return "", nil
	}
	defer Discard(dir) //nolint:errcheck // best effort
	if !Newer(version, current) {
		return "", nil
	}
	keys, err := keys.orTrusted()
	if err != nil {
		return "", err
	}
	stage := filepath.Join(dir, StageDir)
	sums, err := os.ReadFile(filepath.Join(stage, SumsFile))
	if err != nil {
		return "", err
	}
	sig, err := os.ReadFile(filepath.Join(stage, SigFile))
	if err != nil {
		return "", err
	}
	var mldsaSig []byte
	if keys.RequiresMLDSA() {
		mldsaSig, err = os.ReadFile(filepath.Join(stage, MLDSASigFile))
		if errors.Is(err, os.ErrNotExist) {
			return "", errors.New("staged release has no ML-DSA signature (" + MLDSASigFile + "), which this build requires")
		}
		if err != nil {
			return "", err
		}
	}
	if err := keys.Verify(version, sums, string(sig), string(mldsaSig)); err != nil {
		return "", err
	}
	asset := AssetName()
	want, ok := sumFor(sums, asset)
	if !ok {
		return "", fmt.Errorf("staged release has no %s", asset)
	}
	archive, err := os.ReadFile(filepath.Join(stage, asset))
	if err != nil {
		return "", err
	}
	if got := sha256.Sum256(archive); hex.EncodeToString(got[:]) != want {
		return "", fmt.Errorf("staged %s doesn't match its checksum", asset)
	}
	exe, err := extract(archive, asset)
	if err != nil {
		return "", err
	}
	tmp := binary + ".new"
	if err := os.WriteFile(tmp, exe, 0o755); err != nil {
		return "", err
	}
	// The new binary must at least run and say it's the version we expect.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, tmp, "version").CombinedOutput()
	if err != nil || !strings.Contains(string(out), version) {
		os.Remove(tmp)
		return "", fmt.Errorf("the new binary didn't run (%v): %s", err, firstLine(out))
	}
	if runtime.GOOS == "windows" {
		// Windows can't rename over a file that may be mapped; move the old
		// one aside first.
		old := binary + ".old"
		_ = os.Remove(old)
		if err := os.Rename(binary, old); err != nil && !errors.Is(err, os.ErrNotExist) {
			os.Remove(tmp)
			return "", err
		}
	}
	if err := os.Rename(tmp, binary); err != nil {
		return "", err
	}
	return version, nil
}

func firstLine(b []byte) string {
	s, _, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
	return s
}

// extract returns the meshbridge executable from a release archive.
func extract(archive []byte, asset string) ([]byte, error) {
	want := BinaryName()
	if strings.HasSuffix(asset, ".zip") {
		zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
		if err != nil {
			return nil, err
		}
		for _, f := range zr.File {
			if filepath.Base(f.Name) == want {
				rc, err := f.Open()
				if err != nil {
					return nil, err
				}
				defer rc.Close()
				return io.ReadAll(io.LimitReader(rc, maxDownload))
			}
		}
		return nil, fmt.Errorf("%s isn't in %s", want, asset)
	}
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil, fmt.Errorf("%s isn't in %s", want, asset)
		}
		if err != nil {
			return nil, err
		}
		if h.Typeflag == tar.TypeReg && filepath.Base(h.Name) == want {
			return io.ReadAll(io.LimitReader(tr, maxDownload))
		}
	}
}
