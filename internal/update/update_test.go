package update

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"v0.7.0", "v0.6.1", true}, {"v0.6.1", "v0.7.0", false}, {"v0.7.0", "v0.7.0", false},
		{"v1.0.0", "v0.99.99", true}, {"v0.10.0", "v0.9.0", true}, {"v0.7.0", "dev", false}, {"dev", "v0.1.0", false},
		{"v0.7.1-rc1", "v0.7.0", true},
	} {
		if got := Newer(c.a, c.b); got != c.want {
			t.Errorf("Newer(%s, %s) = %v", c.a, c.b, got)
		}
	}
}

func TestAssetName(t *testing.T) {
	for _, c := range [][4]string{
		{"linux", "amd64", "", "meshbridge_linux_amd64.tar.gz"}, {"linux", "arm", "7", "meshbridge_linux_armv7.tar.gz"},
		{"linux", "arm", "6", "meshbridge_linux_armv6.tar.gz"}, {"windows", "arm64", "", "meshbridge_windows_arm64.zip"},
	} {
		if got := assetName(c[0], c[1], c[2]); got != c[3] {
			t.Errorf("%v: %s", c, got)
		}
	}
}

func TestBuiltInKey(t *testing.T) {
	if len(TrustedKeys()) == 0 {
		t.Fatal("no release signing key built in")
	}
	// The ML-DSA key may be unset (ed25519 only), but never set and broken.
	ml, err := TrustedMLDSAKeys()
	if err != nil {
		t.Fatal(err)
	}
	if want := (releaseKeyMLDSA != "") || (extraKeyMLDSA != ""); (len(ml) > 0) != want {
		t.Fatalf("%d ML-DSA keys built in", len(ml))
	}
	keys, err := Trusted()
	if err != nil || keys.RequiresMLDSA() != (len(ml) > 0) {
		t.Fatalf("Trusted: %+v %v", keys, err)
	}
}

func TestMLDSAKeyParsing(t *testing.T) {
	priv, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	good := base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
	if keys, err := parseMLDSAKeys("", ""); err != nil || len(keys) != 0 {
		t.Fatalf("no keys: %v %v", keys, err)
	}
	if keys, err := parseMLDSAKeys(good, ""); err != nil || len(keys) != 1 || !keys[0].Equal(priv.PublicKey()) {
		t.Fatalf("one key: %v %v", keys, err)
	}
	// A key that is set but broken is an error, never "no key": that would
	// silently drop the ML-DSA requirement.
	other, _ := mldsa.GenerateKey(mldsa.MLDSA44())
	for name, bad := range map[string]string{
		"not base64":   "not base64!",
		"truncated":    good[:len(good)-8],
		"ed25519 key":  releaseKey,
		"ML-DSA-44":    base64.StdEncoding.EncodeToString(other.PublicKey().Bytes()),
		"good then no": good + "AAAA",
	} {
		if keys, err := parseMLDSAKeys(good, bad); err == nil {
			t.Errorf("%s: accepted as %d keys", name, len(keys))
		}
	}
}

// release serves a fake release whose meshbridge is a shell script that
// prints its version.
func release(t *testing.T, key ed25519.PrivateKey, version string) (*httptest.Server, map[string][]byte) {
	return releaseOf(t, key, version, version)
}

// releaseOf signs the release as version, with a binary that says it is binVersion.
func releaseOf(t *testing.T, key ed25519.PrivateKey, version, binVersion string) (*httptest.Server, map[string][]byte) {
	t.Helper()
	var tgz bytes.Buffer
	gz := gzip.NewWriter(&tgz)
	tw := tar.NewWriter(gz)
	script := []byte("#!/bin/sh\necho \"meshbridge " + binVersion + " (test)\"\n")
	_ = tw.WriteHeader(&tar.Header{Name: "./meshbridge", Mode: 0o755, Size: int64(len(script)), Typeflag: tar.TypeReg})
	_, _ = tw.Write(script)
	tw.Close()
	gz.Close()
	asset := AssetName()
	sum := sha256.Sum256(tgz.Bytes())
	sums := []byte(hex.EncodeToString(sum[:]) + "  " + asset + "\n")
	files := map[string][]byte{asset: tgz.Bytes(), SumsFile: sums, SigFile: []byte(Sign(key, version, sums) + "\n")}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := files[filepath.Base(r.URL.Path)]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)
	return srv, files
}

func TestStageAndApply(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell script as the new binary")
	}
	pub, priv, _ := ed25519.GenerateKey(nil)
	keys := &Keys{Ed25519: []ed25519.PublicKey{pub}}
	srv, files := release(t, priv, "v9.9.9")
	dir := t.TempDir()
	bin := filepath.Join(dir, "meshbridge")
	_ = os.WriteFile(bin, []byte("old"), 0o755)

	s := &Stager{Dir: dir, Keys: keys}
	if err := s.Stage(context.Background(), srv.URL+"/download/v9.9.9", "v9.9.9"); err != nil {
		t.Fatal(err)
	}
	if v, ready := Staged(dir); v != "v9.9.9" || ready {
		t.Fatalf("staged %q ready=%v", v, ready)
	}
	_ = MarkReady(dir)
	if _, ready := Staged(dir); !ready {
		t.Fatal("not ready")
	}

	// Not newer than what's running: discarded, nothing installed.
	if v, err := Apply(dir, bin, "v9.9.9", keys); err != nil || v != "" {
		t.Fatalf("same version: %q %v", v, err)
	}
	if v, _ := Staged(dir); v != "" {
		t.Fatal("not discarded")
	}

	if err := s.Stage(context.Background(), srv.URL+"/download/v9.9.9", "v9.9.9"); err != nil {
		t.Fatal(err)
	}
	v, err := Apply(dir, bin, "v0.7.0", keys)
	if err != nil || v != "v9.9.9" {
		t.Fatalf("apply: %q %v", v, err)
	}
	if b, _ := os.ReadFile(bin); !strings.Contains(string(b), "v9.9.9") {
		t.Fatalf("binary not replaced: %s", b)
	}

	// A staged archive tampered with after staging is refused at apply.
	if err := s.Stage(context.Background(), srv.URL+"/download/v9.9.9", "v9.9.9"); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, StageDir, AssetName()), []byte("evil"), 0o600)
	if _, err := Apply(dir, bin, "v0.7.0", keys); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("tampered: %v", err)
	}

	// A signature for another version, or by another key, is refused.
	if err := s.Stage(context.Background(), srv.URL+"/download/v9.9.9", "v9.9.8"); err == nil {
		t.Fatal("staged with a signature for another version")
	}
	other, _, _ := ed25519.GenerateKey(nil)
	if err := (&Stager{Dir: dir, Keys: &Keys{Ed25519: []ed25519.PublicKey{other}}}).Stage(context.Background(), srv.URL+"/x", "v9.9.9"); err == nil {
		t.Fatal("staged with an untrusted key")
	}
	// A bad archive in the release itself is refused at staging.
	files[AssetName()] = []byte("not the archive")
	if err := s.Stage(context.Background(), srv.URL+"/x", "v9.9.9"); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("bad archive: %v", err)
	}
}

func TestApplyRefusesBinaryThatSaysAnotherVersion(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell script as the new binary")
	}
	pub, priv, _ := ed25519.GenerateKey(nil)
	srv, _ := releaseOf(t, priv, "v9.9.10", "v9.9.9")
	dir := t.TempDir()
	bin := filepath.Join(dir, "meshbridge")
	_ = os.WriteFile(bin, []byte("old"), 0o755)
	keys := &Keys{Ed25519: []ed25519.PublicKey{pub}}
	if err := (&Stager{Dir: dir, Keys: keys}).Stage(context.Background(), srv.URL+"/x", "v9.9.10"); err != nil {
		t.Fatal(err)
	}
	if _, err := Apply(dir, bin, "v0.7.0", keys); err == nil || !strings.Contains(err.Error(), "didn't run") {
		t.Fatalf("apply: %v", err)
	}
	if b, _ := os.ReadFile(bin); string(b) != "old" {
		t.Fatal("replaced anyway")
	}
	if _, err := os.Stat(bin + ".new"); !os.IsNotExist(err) {
		t.Fatal("left the new binary behind")
	}
}

// dualRelease is a fake release signed with both keys, and what was asked of
// its server.
type dualRelease struct {
	url   string
	files map[string][]byte
	sums  []byte

	mu    sync.Mutex
	asked map[string]int
	// broken answers for a file in place of serving it.
	broken map[string]http.HandlerFunc
}

func (r *dualRelease) breakFile(name string, h http.HandlerFunc) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.broken == nil {
		r.broken = map[string]http.HandlerFunc{}
	}
	r.broken[name] = h
}

func (r *dualRelease) set(name string, data []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if data == nil {
		delete(r.files, name)
		return
	}
	r.files[name] = data
}

func (r *dualRelease) requests(name string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.asked[name]
}

func mldsaSig(t *testing.T, key *mldsa.PrivateKey, version string, sums []byte) []byte {
	t.Helper()
	sig, err := SignMLDSA(key, version, sums)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(sig + "\n")
}

func newDualRelease(t *testing.T, ed ed25519.PrivateKey, ml *mldsa.PrivateKey, version string) *dualRelease {
	t.Helper()
	var tgz bytes.Buffer
	gz := gzip.NewWriter(&tgz)
	tw := tar.NewWriter(gz)
	script := []byte("#!/bin/sh\necho \"meshbridge " + version + " (test)\"\n")
	_ = tw.WriteHeader(&tar.Header{Name: "./meshbridge", Mode: 0o755, Size: int64(len(script)), Typeflag: tar.TypeReg})
	_, _ = tw.Write(script)
	tw.Close()
	gz.Close()
	asset := AssetName()
	sum := sha256.Sum256(tgz.Bytes())
	r := &dualRelease{asked: map[string]int{}}
	r.sums = []byte(hex.EncodeToString(sum[:]) + "  " + asset + "\n")
	r.files = map[string][]byte{asset: tgz.Bytes(), SumsFile: r.sums, SigFile: []byte(Sign(ed, version, r.sums) + "\n")}
	if ml != nil {
		r.files[MLDSASigFile] = mldsaSig(t, ml, version, r.sums)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		name := filepath.Base(req.URL.Path)
		r.mu.Lock()
		r.asked[name]++
		b, ok := r.files[name]
		broken := r.broken[name]
		r.mu.Unlock()
		if broken != nil {
			broken(w, req)
			return
		}
		if !ok {
			http.NotFound(w, req)
			return
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)
	r.url = srv.URL + "/download/" + version
	return r
}

// TestDualSignature: a build with an ML-DSA key takes a release only when
// the ed25519 signature and the ML-DSA signature both verify.
func TestDualSignature(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell script as the new binary")
	}
	const version = "v9.9.9"
	edPub, edPriv, _ := ed25519.GenerateKey(nil)
	_, otherEd, _ := ed25519.GenerateKey(nil)
	ml, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	otherML, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	both := &Keys{Ed25519: []ed25519.PublicKey{edPub}, MLDSA: []*mldsa.PublicKey{ml.PublicKey()}}
	edOnly := &Keys{Ed25519: []ed25519.PublicKey{edPub}}

	// An ML-DSA signature over the right message but without the release
	// context, as the key might make for some other purpose.
	noContext := func(t *testing.T, sums []byte) []byte {
		sig, err := ml.Sign(nil, signedMessage(version, sums), nil)
		if err != nil {
			t.Fatal(err)
		}
		return []byte(base64.StdEncoding.EncodeToString(sig))
	}

	for _, c := range []struct {
		name string
		keys *Keys
		// change alters the release, which starts out signed with both keys.
		change func(t *testing.T, r *dualRelease)
		// want is in the error; "" means the update is taken.
		want string
	}{
		{name: "both valid", keys: both},
		{name: "ML-DSA missing", keys: both, want: "no ML-DSA signature",
			change: func(t *testing.T, r *dualRelease) { r.set(MLDSASigFile, nil) }},
		{name: "ML-DSA empty", keys: both, want: "no ML-DSA signature",
			change: func(t *testing.T, r *dualRelease) { r.set(MLDSASigFile, []byte("\n")) }},
		{name: "ML-DSA wrong key", keys: both, want: "ML-DSA signature doesn't verify",
			change: func(t *testing.T, r *dualRelease) { r.set(MLDSASigFile, mldsaSig(t, otherML, version, r.sums)) }},
		{name: "ML-DSA for another version", keys: both, want: "ML-DSA signature doesn't verify",
			change: func(t *testing.T, r *dualRelease) { r.set(MLDSASigFile, mldsaSig(t, ml, "v9.9.8", r.sums)) }},
		{name: "ML-DSA without the release context", keys: both, want: "ML-DSA signature doesn't verify",
			change: func(t *testing.T, r *dualRelease) { r.set(MLDSASigFile, noContext(t, r.sums)) }},
		{name: "ML-DSA not base64", keys: both, want: "ML-DSA signature isn't base64",
			change: func(t *testing.T, r *dualRelease) { r.set(MLDSASigFile, []byte("<html>not a signature</html>")) }},
		{name: "ML-DSA truncated", keys: both, want: "isn't an ML-DSA-65 signature",
			change: func(t *testing.T, r *dualRelease) {
				sig := bytes.TrimSpace(r.files[MLDSASigFile])
				r.set(MLDSASigFile, sig[:len(sig)-8])
			}},
		{name: "the ed25519 signature in the ML-DSA file", keys: both, want: "isn't an ML-DSA-65 signature",
			change: func(t *testing.T, r *dualRelease) { r.set(MLDSASigFile, r.files[SigFile]) }},
		{name: "ML-DSA valid, ed25519 by another key", keys: both, want: "release signature doesn't verify",
			change: func(t *testing.T, r *dualRelease) { r.set(SigFile, []byte(Sign(otherEd, version, r.sums))) }},
		{name: "ML-DSA valid, ed25519 for another version", keys: both, want: "release signature doesn't verify",
			change: func(t *testing.T, r *dualRelease) { r.set(SigFile, []byte(Sign(edPriv, "v9.9.8", r.sums))) }},
		{name: "ML-DSA valid, ed25519 missing", keys: both, want: "HTTP 404",
			change: func(t *testing.T, r *dualRelease) { r.set(SigFile, nil) }},
		{name: "tampered sums", keys: both, want: "signature doesn't verify",
			change: func(t *testing.T, r *dualRelease) {
				r.set(SumsFile, append([]byte(strings.Repeat("0", 64)+"  "+AssetName()+"\n"), r.sums...))
			}},
		{name: "tampered sums, ML-DSA re-signed by another key", keys: both, want: "signature doesn't verify",
			change: func(t *testing.T, r *dualRelease) {
				sums := []byte(strings.Repeat("0", 64) + "  " + AssetName() + "\n")
				r.set(SumsFile, sums)
				r.set(SigFile, []byte(Sign(otherEd, version, sums)))
				r.set(MLDSASigFile, mldsaSig(t, otherML, version, sums))
			}},
		// No ML-DSA key built in: as before it existed.
		{name: "no ML-DSA key, both signatures", keys: edOnly},
		{name: "no ML-DSA key, ed25519 only", keys: edOnly,
			change: func(t *testing.T, r *dualRelease) { r.set(MLDSASigFile, nil) }},
		{name: "no ML-DSA key, bad ML-DSA signature ignored", keys: edOnly,
			change: func(t *testing.T, r *dualRelease) { r.set(MLDSASigFile, []byte("junk")) }},
		{name: "no ML-DSA key, tampered sums", keys: edOnly, want: "release signature doesn't verify",
			change: func(t *testing.T, r *dualRelease) { r.set(SumsFile, append([]byte("x  y\n"), r.sums...)) }},
		{name: "no ML-DSA key, ed25519 by another key", keys: edOnly, want: "release signature doesn't verify",
			change: func(t *testing.T, r *dualRelease) { r.set(SigFile, []byte(Sign(otherEd, version, r.sums))) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newDualRelease(t, edPriv, ml, version)
			if c.change != nil {
				c.change(t, r)
			}
			dir := t.TempDir()
			bin := filepath.Join(dir, "meshbridge")
			_ = os.WriteFile(bin, []byte("old"), 0o755)
			err := (&Stager{Dir: dir, Keys: c.keys}).Stage(context.Background(), r.url, version)
			if !c.keys.RequiresMLDSA() && r.requests(MLDSASigFile) != 0 {
				t.Errorf("a build with no ML-DSA key asked for %s", MLDSASigFile)
			}
			if c.want != "" {
				if err == nil || !strings.Contains(err.Error(), c.want) {
					t.Fatalf("staged: %v, want an error with %q", err, c.want)
				}
				if v, _ := Staged(dir); v != "" {
					t.Fatalf("staged %s anyway", v)
				}
				if b, _ := os.ReadFile(bin); string(b) != "old" {
					t.Fatal("the running binary changed")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			_, statErr := os.Stat(filepath.Join(dir, StageDir, MLDSASigFile))
			if staged := statErr == nil; staged != c.keys.RequiresMLDSA() {
				t.Errorf("%s staged: %v", MLDSASigFile, staged)
			}
			if v, err := Apply(dir, bin, "v0.7.0", c.keys); err != nil || v != version {
				t.Fatalf("apply: %q %v", v, err)
			}
			if b, _ := os.ReadFile(bin); !strings.Contains(string(b), version) {
				t.Fatalf("binary not replaced: %s", b)
			}
		})
	}
}

// TestApplyChecksBothSignatures: apply-update verifies again, as root, what
// the bridge staged, so a staging directory altered in between is refused.
func TestApplyChecksBothSignatures(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell script as the new binary")
	}
	const version = "v9.9.9"
	edPub, edPriv, _ := ed25519.GenerateKey(nil)
	_, otherEd, _ := ed25519.GenerateKey(nil)
	ml, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	otherML, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	both := &Keys{Ed25519: []ed25519.PublicKey{edPub}, MLDSA: []*mldsa.PublicKey{ml.PublicKey()}}
	edOnly := &Keys{Ed25519: []ed25519.PublicKey{edPub}}
	r := newDualRelease(t, edPriv, ml, version)

	for _, c := range []struct {
		name       string
		stageWith  *Keys
		change     func(t *testing.T, stage string)
		want       string
		wantSigned bool
	}{
		{name: "ML-DSA signature removed", stageWith: both, want: "no ML-DSA signature",
			change: func(t *testing.T, stage string) { _ = os.Remove(filepath.Join(stage, MLDSASigFile)) }},
		{name: "ML-DSA signature by another key", stageWith: both, want: "ML-DSA signature doesn't verify",
			change: func(t *testing.T, stage string) {
				_ = os.WriteFile(filepath.Join(stage, MLDSASigFile), mldsaSig(t, otherML, version, r.sums), 0o600)
			}},
		{name: "ed25519 signature by another key", stageWith: both, want: "release signature doesn't verify",
			change: func(t *testing.T, stage string) {
				_ = os.WriteFile(filepath.Join(stage, SigFile), []byte(Sign(otherEd, version, r.sums)), 0o600)
			}},
		{name: "sums altered", stageWith: both, want: "signature doesn't verify",
			change: func(t *testing.T, stage string) {
				_ = os.WriteFile(filepath.Join(stage, SumsFile), append([]byte("x  y\n"), r.sums...), 0o600)
			}},
		// Staged by a build that asked for ed25519 only, applied by one that
		// requires both: refused, not waved through.
		{name: "staged without the ML-DSA signature", stageWith: edOnly, want: "no ML-DSA signature"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			bin := filepath.Join(dir, "meshbridge")
			_ = os.WriteFile(bin, []byte("old"), 0o755)
			if err := (&Stager{Dir: dir, Keys: c.stageWith}).Stage(context.Background(), r.url, version); err != nil {
				t.Fatal(err)
			}
			if c.change != nil {
				c.change(t, filepath.Join(dir, StageDir))
			}
			v, err := Apply(dir, bin, "v0.7.0", both)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("apply: %q %v, want an error with %q", v, err, c.want)
			}
			if b, _ := os.ReadFile(bin); string(b) != "old" {
				t.Fatal("the running binary changed")
			}
			if v, _ := Staged(dir); v != "" {
				t.Fatal("the refused update is still staged")
			}
		})
	}
}

// TestSignatureFormats pins what a release's signature files hold: the
// ed25519 one must never change, because bridges in the field check it.
func TestSignatureFormats(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, ed25519.SeedSize)
	sums := []byte("abc  meshbridge_linux_amd64.tar.gz\n")
	if string(signedMessage("v1.2.3", sums)) != "meshbridge release v1.2.3\nabc  meshbridge_linux_amd64.tar.gz\n" {
		t.Fatalf("signed message: %q", signedMessage("v1.2.3", sums))
	}
	// ed25519 is deterministic, so this is the exact file a v0.7.0 bridge reads.
	const want = "OH2J/+n/iwcWALODt91/feMFU/Ybj4QnkvbF3yjcPtAytedG/I5KyibAkmiHGYdHOZBA/Qz6Dr7taX4zrQR9Dg=="
	if got := Sign(ed25519.NewKeyFromSeed(seed), "v1.2.3", sums); got != want {
		t.Fatalf("ed25519 signature changed: %s", got)
	}
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := SignMLDSA(ml, "v1.2.3", sums)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(sig)
	if err != nil || len(raw) != mldsa.MLDSA65SignatureSize || strings.ContainsAny(sig, "\r\n ") {
		t.Fatalf("ML-DSA signature: %d bytes, %v", len(raw), err)
	}
	// It is plain FIPS 204 ML-DSA-65 over the same message, under the context.
	if err := mldsa.Verify(ml.PublicKey(), signedMessage("v1.2.3", sums), raw, &mldsa.Options{Context: "meshbridge-release-mldsa65-v1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := SignMLDSA(mustKey(t, mldsa.MLDSA44()), "v1.2.3", sums); err == nil {
		t.Fatal("signed with an ML-DSA-44 key")
	}
}

func mustKey(t *testing.T, p mldsa.Parameters) *mldsa.PrivateKey {
	t.Helper()
	k, err := mldsa.GenerateKey(p)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// TestMLDSASignatureDownloadFails: when the ML-DSA signature can't be
// fetched for any reason other than not being there, the update fails too.
// The requirement never degrades to ed25519 only.
func TestMLDSASignatureDownloadFails(t *testing.T) {
	const version = "v9.9.9"
	edPub, edPriv, _ := ed25519.GenerateKey(nil)
	ml := mustKey(t, mldsa.MLDSA65())
	both := &Keys{Ed25519: []ed25519.PublicKey{edPub}, MLDSA: []*mldsa.PublicKey{ml.PublicKey()}}

	for name, broken := range map[string]http.HandlerFunc{
		"HTTP 500": func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "boom", http.StatusInternalServerError)
		},
		"HTTP 403": func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "rate limited", http.StatusForbidden)
		},
		"connection closed mid-response": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "4412")
			_, _ = w.Write([]byte("AAAA"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				conn.Close()
			}
		},
		"larger than the download limit": func(w http.ResponseWriter, _ *http.Request) {
			chunk := bytes.Repeat([]byte("A"), 1<<20)
			for sent := 0; sent <= maxDownload; sent += len(chunk) {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newDualRelease(t, edPriv, ml, version)
			r.breakFile(MLDSASigFile, broken)
			dir := t.TempDir()
			bin := filepath.Join(dir, "meshbridge")
			_ = os.WriteFile(bin, []byte("old"), 0o755)
			err := (&Stager{Dir: dir, Keys: both}).Stage(context.Background(), r.url, version)
			if err == nil {
				t.Fatal("staged without the ML-DSA signature")
			}
			if r.requests(MLDSASigFile) == 0 {
				t.Fatalf("never asked for %s: %v", MLDSASigFile, err)
			}
			if v, _ := Staged(dir); v != "" {
				t.Fatalf("staged %s anyway", v)
			}
			if _, statErr := os.Stat(filepath.Join(dir, StageDir)); !os.IsNotExist(statErr) {
				t.Fatalf("left a staging directory behind: %v", statErr)
			}
			if b, _ := os.ReadFile(bin); string(b) != "old" {
				t.Fatal("the running binary changed")
			}
		})
	}
}

// builtInKeys sets the test-only extra keys for one test, as -ldflags -X
// would. Tests that use it must not run in parallel: they share the
// package's variables.
func builtInKeys(t *testing.T, ed, ml string) {
	t.Helper()
	oldEd, oldML := extraKey, extraKeyMLDSA
	t.Cleanup(func() { extraKey, extraKeyMLDSA = oldEd, oldML })
	extraKey, extraKeyMLDSA = ed, ml
}

// TestBuiltInMLDSAKeyIsRequired: with nil keys, which is how meshbridge
// calls Stage and Apply, the ML-DSA key built into the binary is enforced.
func TestBuiltInMLDSAKeyIsRequired(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell script as the new binary")
	}
	const version = "v9.9.9"
	edPub, edPriv, _ := ed25519.GenerateKey(nil)
	ml := mustKey(t, mldsa.MLDSA65())
	builtInKeys(t, base64.StdEncoding.EncodeToString(edPub), base64.StdEncoding.EncodeToString(ml.PublicKey().Bytes()))
	edOnly := &Keys{Ed25519: []ed25519.PublicKey{edPub}}

	dir := t.TempDir()
	bin := filepath.Join(dir, "meshbridge")
	_ = os.WriteFile(bin, []byte("old"), 0o755)

	// Without the ML-DSA signature: refused at staging.
	unsigned := newDualRelease(t, edPriv, nil, version)
	err := (&Stager{Dir: dir}).Stage(context.Background(), unsigned.url, version)
	if err == nil || !strings.Contains(err.Error(), "no ML-DSA signature") {
		t.Fatalf("stage without the ML-DSA signature: %v", err)
	}
	if v, _ := Staged(dir); v != "" {
		t.Fatalf("staged %s anyway", v)
	}
	// And at apply, when something else staged it.
	if err := (&Stager{Dir: dir, Keys: edOnly}).Stage(context.Background(), unsigned.url, version); err != nil {
		t.Fatal(err)
	}
	if v, err := Apply(dir, bin, "v0.7.0", nil); err == nil || !strings.Contains(err.Error(), "no ML-DSA signature") {
		t.Fatalf("apply without the ML-DSA signature: %q %v", v, err)
	}
	if b, _ := os.ReadFile(bin); string(b) != "old" {
		t.Fatal("the running binary changed")
	}

	// With both: taken.
	signed := newDualRelease(t, edPriv, ml, version)
	if err := (&Stager{Dir: dir}).Stage(context.Background(), signed.url, version); err != nil {
		t.Fatal(err)
	}
	if v, err := Apply(dir, bin, "v0.7.0", nil); err != nil || v != version {
		t.Fatalf("apply: %q %v", v, err)
	}
	if b, _ := os.ReadFile(bin); !strings.Contains(string(b), version) {
		t.Fatalf("binary not replaced: %s", b)
	}
}

// TestBrokenBuiltInMLDSAKeyFailsClosed: a built-in ML-DSA key that doesn't
// parse stops updates. It must never count as "no ML-DSA key".
func TestBrokenBuiltInMLDSAKeyFailsClosed(t *testing.T) {
	const version = "v9.9.9"
	edPub, edPriv, _ := ed25519.GenerateKey(nil)
	ml := mustKey(t, mldsa.MLDSA65())
	good := base64.StdEncoding.EncodeToString(ml.PublicKey().Bytes())
	edOnly := &Keys{Ed25519: []ed25519.PublicKey{edPub}}
	// A release that is fine in every way: only the built-in key is wrong.
	r := newDualRelease(t, edPriv, ml, version)

	for name, junk := range map[string]string{
		"not base64": "junk!",
		"truncated":  good[:len(good)-8],
	} {
		t.Run(name, func(t *testing.T) {
			builtInKeys(t, base64.StdEncoding.EncodeToString(edPub), junk)
			dir := t.TempDir()
			bin := filepath.Join(dir, "meshbridge")
			_ = os.WriteFile(bin, []byte("old"), 0o755)

			err := (&Stager{Dir: dir}).Stage(context.Background(), r.url, version)
			if err == nil || !strings.Contains(err.Error(), "ML-DSA release key") {
				t.Fatalf("stage: %v", err)
			}
			if v, _ := Staged(dir); v != "" {
				t.Fatalf("staged %s anyway", v)
			}

			if err := (&Stager{Dir: dir, Keys: edOnly}).Stage(context.Background(), r.url, version); err != nil {
				t.Fatal(err)
			}
			if v, err := Apply(dir, bin, "v0.7.0", nil); err == nil || !strings.Contains(err.Error(), "ML-DSA release key") {
				t.Fatalf("apply: %q %v", v, err)
			}
			if b, _ := os.ReadFile(bin); string(b) != "old" {
				t.Fatal("the running binary changed")
			}
			if _, err := os.Stat(bin + ".new"); !os.IsNotExist(err) {
				t.Fatal("left a new binary behind")
			}
		})
	}
}

// TestMLDSASignatureCoversTheSums: the two signatures must be over the same
// SHA256SUMS. A real ML-DSA signature by the trusted key, for this version
// but over other sums or over none, doesn't stand in.
func TestMLDSASignatureCoversTheSums(t *testing.T) {
	const version = "v9.9.9"
	edPub, edPriv, _ := ed25519.GenerateKey(nil)
	ml := mustKey(t, mldsa.MLDSA65())
	both := &Keys{Ed25519: []ed25519.PublicKey{edPub}, MLDSA: []*mldsa.PublicKey{ml.PublicKey()}}
	sumsB := []byte(strings.Repeat("b", 64) + "  " + AssetName() + "\n")
	// The version line alone, signed as a release signature is.
	noSums, err := ml.Sign(nil, []byte("meshbridge release "+version+"\n"), &mldsa.Options{Context: mldsaContext})
	if err != nil {
		t.Fatal(err)
	}

	for name, sig := range map[string][]byte{
		"over other sums": mldsaSig(t, ml, version, sumsB),
		"over no sums":    []byte(base64.StdEncoding.EncodeToString(noSums) + "\n"),
	} {
		t.Run(name, func(t *testing.T) {
			const want = "ML-DSA signature doesn't verify"
			dir := t.TempDir()
			bin := filepath.Join(dir, "meshbridge")
			_ = os.WriteFile(bin, []byte("old"), 0o755)

			// Sums A with its ed25519 signature, and the other ML-DSA signature.
			r := newDualRelease(t, edPriv, ml, version)
			r.set(MLDSASigFile, sig)
			err := (&Stager{Dir: dir, Keys: both}).Stage(context.Background(), r.url, version)
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("stage: %v, want an error with %q", err, want)
			}
			if v, _ := Staged(dir); v != "" {
				t.Fatalf("staged %s anyway", v)
			}

			// The same swap made in the staging directory, before apply.
			good := newDualRelease(t, edPriv, ml, version)
			if err := (&Stager{Dir: dir, Keys: both}).Stage(context.Background(), good.url, version); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, StageDir, MLDSASigFile), sig, 0o600); err != nil {
				t.Fatal(err)
			}
			v, err := Apply(dir, bin, "v0.7.0", both)
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("apply: %q %v, want an error with %q", v, err, want)
			}
			if b, _ := os.ReadFile(bin); string(b) != "old" {
				t.Fatal("the running binary changed")
			}
		})
	}
}
