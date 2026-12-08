#!/usr/bin/env bash
# Check public content, shell scripts, links and secrets. Usage: scripts/lint-public.sh [--static]
set -euo pipefail
cd "$(dirname "$0")/.."
python3 scripts/lint-public.py "$@"
python3 scripts/test-lint-public.py
# The release tooling stays in the private repository; check it where it is.
if [[ -f scripts/audit-packages.sh ]]; then
    bash scripts/audit-packages.sh --self-test
fi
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
if [[ -f scripts/public-manifest.txt ]]; then
    if [[ $(git rev-parse --is-shallow-repository) != false ]]; then
        echo 'Fetch the full Git history before running the secret scan.' >&2
        exit 1
    fi
    gitleaks git --redact --ignore-gitleaks-allow --log-opts=--all .
else
    gitleaks dir --redact --ignore-gitleaks-allow .
fi
