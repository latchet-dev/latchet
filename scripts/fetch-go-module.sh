#!/usr/bin/env bash
# Download the assembled Go module that the release run of a tag built, and
# check that its libraries were built from the commit the tag points at.
# Usage: GH_TOKEN=... GITHUB_REPOSITORY=... scripts/fetch-go-module.sh <tag> <out-dir>
set -euo pipefail
tag="$1" out="$2"
commit="$(gh api "repos/$GITHUB_REPOSITORY/commits/refs/tags/$tag" --jq .sha)"
run="$(gh api "repos/$GITHUB_REPOSITORY/actions/workflows/release-packages.yml/runs?event=push&branch=$tag&head_sha=$commit" --jq '.workflow_runs[0].id // empty')"
[ -n "$run" ] || { echo "no release run for $tag at $commit"; exit 1; }
gh run download "$run" --repo "$GITHUB_REPOSITORY" --name go-module --dir "$out"
source="$(tar -xzOf "$out/latchet-go-module.tar.gz" latchet-go/lib/SOURCE)"
[ "$source" = "latchet-dev/latchet@$commit" ] || { echo "the module was built from $source, not from $commit"; exit 1; }
echo "Go module of $tag from run $run, built from $commit"
