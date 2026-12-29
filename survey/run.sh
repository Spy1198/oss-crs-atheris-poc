#!/bin/sh
# Fuzz every check for 95 seconds, then replay each project's own test strings.
# Needs requirements.txt installed and, for the replay, one checkout per project
# at the fuzzed version in $CHECKOUTS/<name>.
set -eu
cd "$(dirname "$0")"
PYTHON=${PYTHON:-python3}
export RESULTS="${RESULTS:-$(mktemp -d)}"
CORPUS=${CORPUS:-$(mktemp -d)}
for name in $("$PYTHON" -c 'import json; print(*json.load(open("seeds.json")))'); do
    echo "== $name"
    "$PYTHON" checks.py fuzz "$name" "$CORPUS/$name" \
        -max_total_time=95 -max_len=80 -timeout=20 -rss_limit_mb=1500 -seed="${SEED:-1}" \
        >"$CORPUS/$name.log" 2>&1 || echo "$name stopped early, see $CORPUS/$name.log"
    grep -a '^Done' "$CORPUS/$name.log" || true
    if [ -n "${CHECKOUTS:-}" ]; then
        "$PYTHON" checks.py replay "$name" "$CHECKOUTS/$name"
    fi
done
