package keycmd

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"g5d.dev/runcage/identity"
	"g5d.dev/runcage/sops"
)

// fakeSealer stores the plaintext base64-encoded behind the key name.
type fakeSealer struct{ withKey []string }

func (f *fakeSealer) Encrypt(_ context.Context, name string, data []byte, withKey string) (string, error) {
	f.withKey = append(f.withKey, withKey)
	return base64.StdEncoding.EncodeToString(append([]byte(name+"\x00"), data...)), nil
}

func (f *fakeSealer) Decrypt(_ context.Context, name, blob string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(blob)
	if err != nil {
		return nil, err
	}
	got, data, ok := bytes.Cut(raw, []byte{0})
	if !ok || string(got) != name {
		return nil, errors.New("name mismatch")
	}
	return data, nil
}

func useSealer(t *testing.T) *fakeSealer {
	t.Helper()
	f := &fakeSealer{}
	prev := newSealer
	newSealer = func() (sealer, error) { return f, nil }
	t.Cleanup(func() { newSealer = prev })
	return f
}

func runKey(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := run(args, &out)
	return out.String(), err
}

func plaintext(t *testing.T, f *fakeSealer, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data, err := f.Decrypt(context.Background(), identity.CredentialName, string(raw))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestAddListRemove(t *testing.T) {
	f := useSealer(t)
	dir := t.TempDir()
	target := filepath.Join(dir, "var", "age-key")
	link := filepath.Join(dir, "age-key")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	if _, err := runKey(t, "list", "--credential", link); err == nil {
		t.Fatal("listed a missing credential")
	}
	first, err := runKey(t, "add", "--credential", link, "--x25519")
	if err != nil {
		t.Fatal(err)
	}
	first = strings.TrimSpace(first)
	if !strings.HasPrefix(first, "age1") || strings.HasPrefix(first, "age1pq1") {
		t.Fatal(first)
	}
	second, err := runKey(t, "add", "--credential", link)
	if err != nil {
		t.Fatal(err)
	}
	second = strings.TrimSpace(second)
	if !strings.HasPrefix(second, "age1pq1") {
		t.Fatal(second)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("link replaced", err)
	}
	if fi, err := os.Stat(target); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatal(fi, err)
	}
	if out, err := runKey(t, "list", "--credential", link); err != nil || out != first+"\n"+second+"\n" {
		t.Fatalf("%q %v", out, err)
	}
	if f.withKey[0] != defaultWithKey {
		t.Fatal(f.withKey)
	}

	// The identity file runcage loads holds both keys, and both decrypt.
	ids, err := identity.Parse(plaintext(t, f, target))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := sops.Encrypt([]byte("a: b\n"), []string{second}, sops.DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sops.Decrypt(doc, ids, sops.DefaultLimits); err != nil {
		t.Fatal(err)
	}

	if _, err := runKey(t, "remove", "--credential", link, "age1nothere"); err == nil {
		t.Fatal("removed a missing key")
	}
	if _, err := runKey(t, "remove", "--credential", link, "--with-key", "host", first); err != nil {
		t.Fatal(err)
	}
	if f.withKey[len(f.withKey)-1] != "host" {
		t.Fatal(f.withKey)
	}
	plain := string(plaintext(t, f, target))
	if strings.Contains(plain, first) || !strings.Contains(plain, "# public key: "+second) {
		t.Fatal("comments not kept with their identity")
	}
	if _, err := runKey(t, "remove", "--credential", link, second); err == nil {
		t.Fatal("removed the only key")
	}
}

func TestKeepsUnknownLines(t *testing.T) {
	useSealer(t)
	path := filepath.Join(t.TempDir(), "age-key")
	if _, err := runKey(t, "add", "--credential", path); err != nil {
		t.Fatal(err)
	}
	f := &fakeSealer{}
	k, err := parseKeyFile(plaintext(t, f, path))
	if err != nil || len(k.blocks) != 1 || len(k.blocks[0].lines) != 3 {
		t.Fatal(k, err)
	}
	if _, err := parseKeyFile([]byte("AGE-PLUGIN-X-1QQQ\n")); err == nil {
		t.Fatal("accepted a plugin identity")
	}
}

func TestUsage(t *testing.T) {
	useSealer(t)
	for _, args := range [][]string{nil, {"bogus"}, {"list", "extra"}, {"remove"}} {
		if _, err := runKey(t, args...); err == nil {
			t.Fatal("accepted", args)
		}
	}
}
