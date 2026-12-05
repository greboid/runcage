// Package keycmd implements "runcage key", which manages the identities in
// the host's age-key credential.
package keycmd

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"filippo.io/age"

	"g5d.dev/runcage/identity"
	"g5d.dev/runcage/sops"
)

const (
	Command = "key"
	usage   = `usage:
  runcage key list   [--credential PATH]
  runcage key add    [--credential PATH] [--with-key KEY] [--x25519]
  runcage key remove [--credential PATH] [--with-key KEY] RECIPIENT`

	defaultWithKey = "host+tpm2"
	maxCredential  = 4 << 20
	timeout        = time.Minute
	maxLinks       = 8
)

// searchPaths are the credential locations tried in order. osimage keeps
// the credential in /var behind a /run/credstore.encrypted link.
var searchPaths = []string{identity.CredentialPath, "/run/credstore.encrypted/" + identity.CredentialName}

type sealer interface {
	Decrypt(ctx context.Context, name, blob string) ([]byte, error)
	Encrypt(ctx context.Context, name string, data []byte, withKey string) (string, error)
}

var newSealer = func() (sealer, error) { return identity.NewCredsClient() }

var now = time.Now

func Main(args []string, stdout, stderr io.Writer) int {
	if err := run(args, stdout); err != nil {
		fmt.Fprintf(stderr, "runcage key: %v\n", err)
		return 1
	}
	return 0
}

func run(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	verb := args[0]
	flags := flag.NewFlagSet("runcage key "+verb, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("credential", "", "credential file (default: the first of "+strings.Join(searchPaths, ", ")+" that exists)")
	withKey := flags.String("with-key", defaultWithKey, "systemd-creds key to seal with")
	classic := flags.Bool("x25519", false, "add an X25519 identity instead of a post-quantum hybrid one")
	if err := flags.Parse(args[1:]); err != nil {
		return fmt.Errorf("%w\n%s", err, usage)
	}
	if *path == "" {
		*path = defaultPath()
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	switch {
	case verb == "list" && flags.NArg() == 0:
		return list(ctx, *path, stdout)
	case verb == "add" && flags.NArg() == 0:
		return add(ctx, *path, *withKey, *classic, stdout)
	case verb == "remove" && flags.NArg() == 1:
		return remove(ctx, *path, *withKey, flags.Arg(0), stdout)
	}
	return errors.New(usage)
}

func defaultPath() string {
	for _, p := range searchPaths {
		if _, err := os.Lstat(p); err == nil {
			return p
		}
	}
	return searchPaths[0]
}

// resolve follows symlinks at path, which may end at a missing file, so the
// links are kept when the credential is replaced.
func resolve(path string) (string, error) {
	for range maxLinks {
		fi, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			return path, nil
		}
		if err != nil {
			return "", err
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			return path, nil
		}
		dest, err := os.Readlink(path)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(dest) {
			dest = filepath.Join(filepath.Dir(path), dest)
		}
		path = dest
	}
	return "", fmt.Errorf("%s: too many levels of symbolic links", path)
}

// block is an identity line with the comment lines before it.
type block struct {
	lines     []string
	recipient string
}

type keyFile struct {
	blocks []block
	tail   []string
}

func (k *keyFile) recipients() []string {
	out := make([]string, len(k.blocks))
	for i, b := range k.blocks {
		out[i] = b.recipient
	}
	return out
}

func (k *keyFile) bytes() []byte {
	var b strings.Builder
	for _, bl := range k.blocks {
		for _, l := range bl.lines {
			b.WriteString(l + "\n")
		}
	}
	for _, l := range k.tail {
		b.WriteString(l + "\n")
	}
	return []byte(b.String())
}

func parseKeyFile(raw []byte) (*keyFile, error) {
	k := &keyFile{}
	var pending []string
	for line := range strings.SplitSeq(strings.TrimRight(string(raw), "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			pending = append(pending, line)
			continue
		}
		ids, err := identity.Parse([]byte(trimmed))
		if err != nil {
			return nil, err
		}
		r := identity.Recipients(ids)
		if len(r) != 1 {
			return nil, errors.New("age identity contains an unsupported identity")
		}
		k.blocks = append(k.blocks, block{lines: append(pending, trimmed), recipient: r[0]})
		pending = nil
	}
	k.tail = pending
	return k, nil
}

type credential struct {
	path string
	keys *keyFile
}

// load decrypts the credential at path; a missing credential has no keys.
func load(ctx context.Context, s sealer, path string) (*credential, error) {
	target, err := resolve(path)
	if err != nil {
		return nil, err
	}
	c := &credential{path: target, keys: &keyFile{}}
	raw, err := sops.ReadBounded(target, maxCredential, true)
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	plain, err := s.Decrypt(ctx, identity.CredentialName, strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, fmt.Errorf("cannot decrypt %s: %w", target, err)
	}
	defer clear(plain)
	if c.keys, err = parseKeyFile(plain); err != nil {
		return nil, fmt.Errorf("%s: %w", target, err)
	}
	return c, nil
}

// save seals the keys, checks the sealed credential holds them and replaces
// the file atomically.
func (c *credential) save(ctx context.Context, s sealer, withKey string) error {
	plain := c.keys.bytes()
	defer clear(plain)
	blob, err := s.Encrypt(ctx, identity.CredentialName, plain, withKey)
	if err != nil {
		return err
	}
	check, err := s.Decrypt(ctx, identity.CredentialName, blob)
	if err != nil {
		return fmt.Errorf("cannot decrypt the new credential: %w", err)
	}
	defer clear(check)
	got, err := parseKeyFile(check)
	if err != nil || !slices.Equal(got.recipients(), c.keys.recipients()) {
		return errors.New("the new credential does not hold the expected identities")
	}
	return writeAtomic(c.path, []byte(blob))
}

func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func list(ctx context.Context, path string, stdout io.Writer) error {
	s, err := newSealer()
	if err != nil {
		return err
	}
	c, err := load(ctx, s, path)
	if err != nil {
		return err
	}
	if len(c.keys.blocks) == 0 {
		return fmt.Errorf("no age-key credential at %s", c.path)
	}
	for _, r := range c.keys.recipients() {
		fmt.Fprintln(stdout, r)
	}
	return nil
}

func add(ctx context.Context, path, withKey string, classic bool, stdout io.Writer) error {
	s, err := newSealer()
	if err != nil {
		return err
	}
	c, err := load(ctx, s, path)
	if err != nil {
		return err
	}
	var secret, r string
	if classic {
		x, err := age.GenerateX25519Identity()
		if err != nil {
			return err
		}
		secret, r = x.String(), x.Recipient().String()
	} else {
		h, err := age.GenerateHybridIdentity()
		if err != nil {
			return err
		}
		secret, r = h.String(), h.Recipient().String()
	}
	c.keys.blocks = append(c.keys.blocks, block{
		lines:     []string{"# created: " + now().UTC().Format(time.RFC3339), "# public key: " + r, secret},
		recipient: r,
	})
	if err := c.save(ctx, s, withKey); err != nil {
		return err
	}
	fmt.Fprintln(stdout, r)
	return nil
}

func remove(ctx context.Context, path, withKey, recipient string, stdout io.Writer) error {
	s, err := newSealer()
	if err != nil {
		return err
	}
	c, err := load(ctx, s, path)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(c.keys.blocks, func(b block) bool { return b.recipient == recipient })
	switch {
	case i < 0:
		return fmt.Errorf("%s does not hold %s", c.path, recipient)
	case len(c.keys.blocks) == 1:
		return errors.New("refusing to remove the only identity")
	}
	c.keys.blocks = slices.Delete(c.keys.blocks, i, i+1)
	if err := c.save(ctx, s, withKey); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "removed", recipient)
	return nil
}
