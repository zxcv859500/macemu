# Freeze retained run disks as an unverified image snapshot

`macemu image snapshot` copies the root/AUX pair from a finalized passing run into a new create-only image directory. It accepts only runs whose runtime explicitly enabled `storage.retain_for_promotion`, whose journal records a passing native-smoke v1 job, and whose QEMU exit was unforced, guest-initiated, and zero. It rechecks the run journal, source image tuple, backend profile, runtime/build evidence, authentication-rotation record, and private disk paths before copying. The snapshot lineage records the authentication evidence digest after checking that the parent bootstrap identity was revoked, the run identity was removed from the host, and the pinned host key matches OS_READY.

```sh
macemu image snapshot \
  --run-root /private/macemu/runs \
  --run RUN_ID \
  --image-store /private/macemu/images \
  --backend-profile /private/macemu/backend.json \
  --new-image-id macos-snapshot-RUN_ID \
  --json
```

The pinned `qemu-img` flattens `root-overlay.qcow2` to a standalone sparse raw root. The command compares the flattened contents against the overlay, copies the normalized AUX disk, preserves `machine-identifier.bin`, hashes the new tuple, and records the parent image, run result, backend profile, and retained disk digests in manifest lineage. The original run disks and source image are left intact.

The output manifest is always `unverified`, has no compatible backend IDs or bootstrap credentials, and cannot be used by `vm start`. This is an immutable audit snapshot only. In particular, the D-127 flush report covers an Alpine Linux guest and a synthetic test disk; it does not establish macOS root/AUX flush qualification. Section 16.1 sealing still requires the actual macOS guest's qualification, backend flush evidence for the selected path, supplier-auth removal, bootstrap identity rotation, and clean guest-initiated shutdown.

Cloud tests use synthetic image files and a finalized journal fixture. The integration test can additionally run against a locally pinned backend profile by setting `MACEMU_TEST_BACKEND_PROFILE`; it invokes that profile's verified `qemu-img` on synthetic disks and does not boot a guest.

## Qualify a retained snapshot

`macemu image seal` verifies the private supplier-authentication audit retained by the qualified parent, the finalized run and its authentication-rotation record, backend root/AUX flush report, guest bootstrap-identity audit, and explicit account/key/package/setting change lists. It resolves the replacement credential reference through the private secret index, derives its Ed25519 public identity from the private key, and requires that digest to match the identity installed in the guest. The operation rechecks all inputs, copies the candidate root/AUX and machine identifier to a new image ID, and writes a qualified manifest only after the referenced evidence files have been validated.

```sh
macemu image seal \
  --run-root /private/macemu/runs \
  --run RUN_ID \
  --image-store /private/macemu/images \
  --backend-profile /private/macemu/backend.json \
  --candidate-image-id macos-snapshot-RUN_ID \
  --new-image-id macos-baseline-RUN_ID \
  --secret-root /private/macemu/secrets \
  --secret-index /private/macemu/secrets/index.json \
  --json
```

The run must contain `qualification/backend-flush-report.json`, `qualification/bootstrap-identity.json`, and `qualification/baseline-changes.json`; its parent must retain `qualification/supplier-authentication-audit.json`. The output stores those records together with the run's `auth-rotation.json` and a generated `guest-validation.json` under the new image's private `qualification/` directory. The private key and host runtime secrets remain in the secret store and are never copied into the image.

The current Cloud backend profile cannot pass this gate: its pinned flush contract covers an Alpine Linux synthetic guest and explicitly excludes macOS root/AUX qualification. The sealer returns an error for that profile. This is a technical evidence gap; it does not determine Apple's software-license status. A macOS-specific backend flush contract and run evidence from an actual supported guest remain necessary before a qualified baseline can be published.
