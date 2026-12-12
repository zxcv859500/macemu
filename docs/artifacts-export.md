# Exporting run artifacts

Use the run ID and an output path to export a finalized run:

```sh
macemu artifacts export --run RUN_ID --output ./result.tar --json
```

`MACEMU_RUN_ROOT` may be set to the private run-store directory when the default store is not in use. The output directory must already exist as a real directory. Choose a path outside the selected run's private directory. The archive is written with mode `0600`; an existing regular file at the output path is atomically replaced.

The command requires a complete final journal result. A successful export returns exit code `0` and one versioned JSON response with `operation_status: "succeeded"`, the run's unchanged outcome, and the archive path, byte size, SHA-256, and entry list. Exporting a finalized failed or cancelled run is still a successful management operation; inspect the returned run outcome separately.

The archive places `result.json` and `events.jsonl` at its root, followed by available `qemu.stdout.log`, `qemu.stderr.log`, `serial.log`, and `qmp-events.jsonl` files, per-job command logs, artifact manifests, and collected artifacts. These names follow the SPEC layout even though the private journal stores its files beneath a run-specific directory. Artifact bytes are checked against the collection manifest during export. Private credentials and configuration, job specifications, lock files, staged source archives, and disk images are excluded. An unsafe path, symlink, missing collected file, identity mismatch, or digest mismatch aborts export without publishing a new archive.

The archive is private. It may contain guest command output and other job artifacts, so store and share it according to the sensitivity of the job data.
