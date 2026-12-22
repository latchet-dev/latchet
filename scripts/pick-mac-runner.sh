#!/usr/bin/env bash
# Choose the machine for the macOS jobs of a workflow run: the project's own Mac
# when it is idle, GitHub's otherwise. A rerun takes the other one, because a
# job that GitHub cancelled for lack of a machine would only wait again.
# Usage: GH_TOKEN=... GITHUB_REPOSITORY=... GITHUB_REF=... scripts/pick-mac-runner.sh <hosted-label>
# Prints first=<label> and retry=<label>. Never fails: when in doubt, GitHub's.
set -uo pipefail
hosted="$1"
own=latchet-mac-release

answer() { printf 'first=%s\nretry=%s\n' "$1" "$2"; exit 0; }

# Only main and release tags may use the Mac. It refuses everything else itself.
case "${GITHUB_REF:-}" in
    refs/heads/main | refs/tags/v*) ;;
    *) answer "$hosted" "$hosted" ;;
esac

# The token of a workflow cannot list the runners, so look for jobs that hold
# the Mac or wait for it.
for status in in_progress queued waiting; do
    runs="$(gh api "repos/$GITHUB_REPOSITORY/actions/runs?status=$status&per_page=50" --jq '.workflow_runs[].id')" || answer "$hosted" "$own"
    for run in $runs; do
        busy="$(gh api "repos/$GITHUB_REPOSITORY/actions/runs/$run/jobs?per_page=100" \
            --jq "[.jobs[] | select(.status != \"completed\" and (.labels | index(\"$own\")))] | length")" || answer "$hosted" "$own"
        [ "$busy" = 0 ] || answer "$hosted" "$own"
    done
done
answer "$own" "$hosted"
