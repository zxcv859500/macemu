#!/usr/bin/env bash
set -uo pipefail
umask 077

if (( $# < 3 )) || [[ $2 != -- ]]; then
  printf 'usage: %s RUN_DIR -- COMMAND [ARG ...]\n' "$0" >&2
  exit 64
fi
run_dir=$1
shift 2
mkdir -p -- "$run_dir"
exec 9>>"$run_dir/supervisor.lock"
if ! flock -n 9; then
  printf 'another restore supervisor holds %s\n' "$run_dir/supervisor.lock" >&2
  exit 73
fi

started_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
printf -v command_line '%q ' "$@"
printf '%s\n' "$command_line" >"$run_dir/supervisor.command"
printf '%s\n' "$BASHPID" >"$run_dir/supervisor.pid"
printf '{"state":"running","pid":%s,"started_at_utc":"%s"}\n' "$BASHPID" "$started_at" >"$run_dir/supervisor.status.tmp"
mv -f -- "$run_dir/supervisor.status.tmp" "$run_dir/supervisor.status.json"

"$@" >"$run_dir/restore-cli.stdout.log" 2>"$run_dir/restore-cli.stderr.log"
result=$?
finished_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
printf '{"state":"finished","pid":%s,"started_at_utc":"%s","finished_at_utc":"%s","exit_code":%d}\n' "$BASHPID" "$started_at" "$finished_at" "$result" >"$run_dir/supervisor.status.tmp"
mv -f -- "$run_dir/supervisor.status.tmp" "$run_dir/supervisor.status.json"
exit "$result"
