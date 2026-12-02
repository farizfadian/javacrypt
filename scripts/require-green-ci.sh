#!/usr/bin/env bash
# Refuses to go on unless the CI workflow succeeded for one commit.
#
# The release workflow builds and tests once, on one JDK and one OS. The full
# proof (Java 8, 11, 17, 21 and 25 on Linux, Windows and macOS, and the live
# round trips with gocrypt-cli and rustcrypt) lives in ci.yml, which runs on
# branch pushes. This script makes a tag wait for that proof: it checks the
# most recent ci.yml run for the tagged commit and fails unless it completed
# successfully.
#
# Usage: scripts/require-green-ci.sh <commit-sha> [workflow-file]
# Needs: gh (authenticated; GH_REPO when run outside a clone).
set -euo pipefail

sha="${1:?usage: require-green-ci.sh <commit-sha> [workflow-file]}"
workflow="${2:-ci.yml}"

runs="$(gh run list --workflow "$workflow" --commit "$sha" --limit 20 \
  --json databaseId,status,conclusion,createdAt \
  --jq 'sort_by(.createdAt) | reverse | .[] | "\(.databaseId) \(.status) \(.conclusion)"')"

if [ -z "$runs" ]; then
  echo "error: $workflow has no run for commit $sha." >&2
  echo "       Push the commit to main, wait for CI to pass, then tag it." >&2
  exit 1
fi

echo "$workflow runs for $sha (newest first):"
printf '  %s\n' "$runs"

read -r id status conclusion <<< "$(printf '%s\n' "$runs" | head -n 1)"
if [ "$status" != "completed" ]; then
  echo "error: $workflow run $id for $sha is still '$status'. Wait for it to finish, then re-run this workflow." >&2
  exit 1
fi
if [ "$conclusion" != "success" ]; then
  echo "error: $workflow run $id for $sha ended with '$conclusion'. Fix it before releasing." >&2
  exit 1
fi
echo "ok: $workflow run $id succeeded for $sha"
