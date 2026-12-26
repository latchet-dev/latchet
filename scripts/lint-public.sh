#!/usr/bin/env bash
# Check every tracked file for leaks, wording and broken links, shell scripts
# with shellcheck, and the history of this branch for secrets with gitleaks.
# Usage: scripts/lint-public.sh [--static]   (--static skips shellcheck and gitleaks)
set -euo pipefail
cd "$(dirname "$0")/.."
python3 scripts/lint-public.py "$@"
python3 scripts/test-lint-public.py
if [[ -f scripts/check-size-budgets.py ]]; then
    python3 scripts/check-size-budgets.py --self-test
fi
if [[ ${1:-} == --static ]]; then
    exit 0
fi
if ! command -v shellcheck >/dev/null || ! command -v gitleaks >/dev/null; then
    echo 'Install shellcheck and gitleaks, then rerun make lint-public.' >&2
    exit 1
fi
git ls-files -z -- '*.sh' | xargs -0 -r shellcheck --severity=warning
if [[ $(git rev-parse --is-shallow-repository) != false ]]; then
    echo 'Fetch the full Git history before running the secret scan (git fetch --unshallow).' >&2
    exit 1
fi
gitleaks git --redact --ignore-gitleaks-allow --log-opts=HEAD .
