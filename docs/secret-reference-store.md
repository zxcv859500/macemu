# Local private secret references

`internal/secretrefs` resolves the SSH references in a qualified image manifest against a private local index. It returns file paths to the host SSH client; key bytes are never copied into the VM, supervisor environment, or run result.

Create a secret root with mode `0700`. The index, identity file, and known-host file must be regular, non-empty, non-symlink files with mode `0600`; any nested directories must be private. The index must remain inside the secret root and use this schema:

```json
{
  "schema_version": 1,
  "credentials": {
    "secret://macemu/bootstrap": {
      "username": "macemu",
      "identity_file": "keys/bootstrap"
    }
  },
  "host_keys": {
    "hostkey://macemu/baseline": "hostkeys/baseline"
  }
}
```

The reference strings must exactly match `bootstrap.credential_ref` and `bootstrap.host_key_enrollment` in the private image manifest. Paths are relative to the secret root. The identity file is a private OpenSSH client key.

The host-key file uses standard OpenSSH `known_hosts` syntax. Its host field is a stable alias derived from the complete host-key reference, so it remains valid when each run receives a different loopback SSH port:

```text
macemu-hk-<lowercase-hex-SHA256-of-the-exact-reference> ssh-ed25519 <base64-public-key>
```

For `hostkey://macemu/baseline`, compute the alias suffix with `printf %s 'hostkey://macemu/baseline' | sha256sum`. The reference, username, and key paths are metadata; private key contents must stay in the mode-`0600` identity file. Do not place secret values in the index or repository.

The resolver rejects unknown or duplicate JSON fields, unresolved references, path traversal, symlinks, insecure permissions, and host-key files without an entry for the reference's alias. Its tests use synthetic key and host-key fixtures and do not establish a real guest connection.
