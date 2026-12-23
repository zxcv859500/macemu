# Freeze retained run disks as an unverified image snapshot

`macemu image snapshot` freezes the root/AUX state from a finalized passing run into a new create-only image directory. It accepts only runs whose runtime explicitly enabled `storage.retain_for_promotion`, whose journal records a passing native-smoke v1 job, and whose QEMU exit was unforced, guest-initiated, and zero. It rechecks the run journal, source image tuple, backend profile, runtime/build evidence, authentication-rotation record, and private disk paths before publishing. The snapshot lineage records the authentication evidence digest after checking that the parent bootstrap identity was revoked, the run identity was removed from the host, and the pinned host key matches OS_READY.

```sh
macemu image snapshot \
  --run-root /private/macemu/runs \
  --run RUN_ID \
  --image-store /private/macemu/images \
  --backend-profile /private/macemu/backend.json \
  --new-image-id macos-snapshot-RUN_ID \
  --json
```

For a parent image with a pinned range map, the command reopens the retained overlay's prior private Unix NBD backing from that immutable map and uses the pinned QEMU allocation map to find overlay-owned byte ranges. It reads those ranges through a temporary read-only QEMU NBD export and materializes only the authenticated parent extents touched by writes into a sparse local delta file. Unchanged local extents remain pinned to the parent image directory; untouched remote IPSW ranges remain remote. The child root identity is SHA-256 over the parent root identity and the ordered local override offsets, lengths, and content digests, and the range map pins that identity. `disk.raw` remains a sparse identity anchor hard-linked to the parent root. The storage preflight reserves the computed delta bound, AUX, up to 128 MiB for map metadata, and the 1 GiB retained-free-space margin. The command copies normalized AUX, preserves `machine-identifier.bin`, and records the parent image, run result, backend profile, and retained disk digests in manifest lineage. The original run disks and source image remain intact.

Images without a range-backed map use the existing pinned `qemu-img convert` flatten path and reserve the full root/AUX copy. A range-backed candidate's seal operation hard-links the range map and its default-root support files together with `disk.raw` and AUX, so the candidate and sealed identity do not allocate another delta or map copy. The parent image remains a lineage dependency for inherited local ranges and must be retained until every child image reference is removed.

Before publishing, it also reads the finalized run's private `qmp.jsonl` and requires exactly one complete `SHUTDOWN` event with `guest=true`, `reason=guest-shutdown`, an unforced `guest-powerdown` stop result, and QEMU exit code 0. After QEMU has exited, it binds the QMP log digest and event timestamp to the new root/AUX digests in `qualification/backend-flush-report.json`; the report's digest is stored in the new lineage. The sealer compares that record with the original run log and the candidate tuple. A missing report digest in a legacy snapshot remains readable, but such a candidate cannot be sealed.

The output manifest is always `unverified`, has no compatible backend IDs or bootstrap credentials, and cannot be used by `vm start`. This is an immutable audit snapshot only. The D-127 backend profile still binds the pinned QEMU to a Linux guest and synthetic-disk flush-error probe. The per-run report adds evidence for one observed clean shutdown and the retained tuple; neither alone claims that a real macOS guest or macOS root/AUX flush was tested. Section 16.1 sealing still requires actual guest records for supplier-auth removal, bootstrap identity rotation, and clean guest-initiated shutdown.

Cloud tests use synthetic image files and a finalized journal fixture. The integration test can additionally run against a locally pinned backend profile by setting `MACEMU_TEST_BACKEND_PROFILE`; it invokes that profile's verified `qemu-img` on synthetic disks, builds synthetic parent/run/seal evidence and a temporary secret index, publishes an unverified snapshot and then exercises a complete qualified-seal publication. A changed QMP shutdown timestamp is rejected without creating an output image. This verifies the host-side publication path and fail-closed bindings; it does not boot a guest or prove the synthetic audit claims describe macOS.

## Qualify a retained snapshot

`macemu image seal` verifies the private supplier-authentication audit retained by the qualified parent, the finalized run and its authentication-rotation record, backend root/AUX flush report, guest bootstrap-identity audit, and explicit account/key/package/setting change lists. It resolves the replacement credential reference through the private secret index, derives its Ed25519 public identity from the private key, and requires that digest to match the identity installed in the guest. The operation rechecks all inputs, links the candidate's read-only root/AUX files into a new image ID on the same image-store filesystem, copies machine metadata, and writes a qualified manifest only after the referenced evidence files have been validated. The candidate and sealed image therefore share the immutable disk inodes and do not allocate a second root/AUX pair. A cross-filesystem or otherwise unsupported link fails closed; sealing does not silently fall back to a full disk copy.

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

The candidate snapshot must contain its generated `qualification/backend-flush-report.json` and matching lineage digest. The run must contain `qualification/bootstrap-identity.json` and `qualification/baseline-changes.json`; its parent must retain `qualification/supplier-authentication-audit.json`. The sealer compares the report with the exact QMP shutdown event in the run's private `qmp.jsonl`, the finalized zero-exit result, the selected backend, and candidate root/AUX hashes. The output stores these records together with the run's `auth-rotation.json` and a generated `guest-validation.json` under the new image's private `qualification/` directory. The private key and host runtime secrets remain in the secret store and are never copied into the image.

Bootstrap-identity audit schema 2 records three distinct client identities: the prior baseline key, the temporary per-run key, and the replacement baseline key. The temporary key digest must match the run's auth-rotation record and the audit must confirm its guest authorization was removed. The replacement must differ from both keys, must be reported installed and authenticated, and its public digest must match the private key resolved from the secret index.

The current Cloud profile's static report covers an Alpine Linux synthetic guest and flush-error propagation. It does not establish macOS root/AUX qualification. The sealer checks per-run shutdown and tuple evidence independently of the static report's guest label, while keeping publication dependent on every actual guest audit. This is a technical evidence gap; it does not determine Apple's software-license status. A real supported macOS run and its supplier-authentication and bootstrap-rotation evidence remain necessary before a qualified baseline can be published.
