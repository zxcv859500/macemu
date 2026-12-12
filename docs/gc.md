# Run garbage collection

`macemu gc --dry-run --json` requires `MACEMU_RUN_ROOT` to point to the private run root. It reports managed runs and their cleanup status without removing files. Add `--run RUN_ID` to show one run.

To remove one completed run, pass both `--run RUN_ID` and `--delete`:

```sh
macemu gc --run RUN_ID --delete --json
```

The command acquires the supervisor's active-run lock, validates each managed daemon config and the selected finalized journal, and checks other managed configs for references to the selected run directory. Active roots, unfinished or invalid journals, referenced runs, unsafe paths, and symlinked roots are refused. Removal is confined beneath `MACEMU_RUN_ROOT`. Immutable image and backend stores are not GC targets.

A run directory can contain its result, logs, source metadata, and private credentials. Deletion is therefore limited to one explicitly named run; the default command never removes run data.
