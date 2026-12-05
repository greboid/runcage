# Install

## Requirements

- Rootful Docker with runc. Rootless, userns-remap and other runtimes are not
  supported.
- Linux 6.4+ (the tmpfs uses `noswap`).

## Binary and runtime

Build a static binary and install it root-owned:

```sh
CGO_ENABLED=0 GOEXPERIMENT=runtimesecret go build -trimpath -o runcage ./cmd/runcage
install -o root -g root -m 0755 runcage /usr/bin/runcage
```

Docker records the path in each container's hooks, so keep it stable;
replacing the binary in place is fine.

`/etc/docker/daemon.json`:

```json
{
  "runtimes": {
    "runcage": { "path": "/usr/bin/runcage" }
  }
}
```

Restart Docker. The wrapper runs `/usr/bin/runc`, or the first `runc` on
`PATH` that is not itself.

## Age identity

The identity is read on every container start, from the first that exists:

1. `/run/credentials/docker.service/age-key`: the credential below, unsealed
   by systemd for Docker (see "Unsealing once per Docker start").
2. `/etc/credstore.encrypted/age-key`: a systemd encrypted credential named
   `age-key` (host key, TPM2 or both), decrypted through systemd-creds'
   varlink socket. Needs systemd 258+ with `systemd-creds.socket` active.

   Generate a post-quantum hybrid key and seal it, without writing the
   plaintext to disk. It prints the recipient:

   ```sh
   runcage key add
   ```

   See "Managing keys" below.

3. `/etc/credstore/age-key`: a plain age identity file.

Plain identity files (1 and 3) must be root-owned with no group or other
permissions.

### Managing keys

`runcage key` edits the encrypted credential through systemd-creds' varlink
socket; run it as root. The credential is the first of
`/etc/credstore.encrypted/age-key` and `/run/credstore.encrypted/age-key`
that exists, following symlinks, or `--credential PATH`. It is sealed with
`--with-key` (default `auto`: host+tpm2 when a usable TPM2 is present, otherwise
the host key; `null` is refused).

```sh
runcage key list               # recipients, one per line
runcage key add                # add a post-quantum hybrid identity (--x25519 for X25519)
runcage key remove RECIPIENT   # refuses to remove the only identity
```

`add` creates the credential when it is missing. A credential can hold
several identities; documents encrypted to any of them decrypt. To replace a
key, add the new one, restart Docker, re-encrypt documents to it, then remove
the old one and restart Docker again.

### Unsealing once per Docker start

Without this, every container start unseals the credential. TPM2 unseals
serialise at about 0.7s each: 50 containers starting together took 36s, and
each start allows 45s for the identity, so hosts that start more than a few
dozen secret containers at once need it.

```sh
install -D -m 0644 contrib/systemd/docker.service.d/runcage.conf \
  /etc/systemd/system/docker.service.d/runcage.conf
systemctl daemon-reload
systemctl restart docker
```

systemd unseals the credential once when Docker starts and keeps it in
Docker's credential directory (root-only, read-only, `noswap` tmpfs) until
Docker stops. Restart Docker after changing the credential.

Then set up a service (see [Usage.md](Usage.md)).
