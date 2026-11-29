#!/usr/bin/env bash
# Smoke test a PrivTrace deployment end to end.
#   scripts/smoke_test.sh https://privtrace-836138728232.asia-south1.run.app [github-url]
# 1. liveness  2. readiness  3. start a scan of demo-app  4. poll  5. fetch the JSON report.
# Uses only curl + python3 (for JSON). Exit 0 = pass.
set -euo pipefail

BASE="${1:?usage: smoke_test.sh <base-url> [public-github-url]}"
BASE="${BASE%/}"
REPO_URL="${2:-}"
TIMEOUT_S="${SMOKE_TIMEOUT_S:-240}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

# python3 on Linux/macOS; on Windows `python3` may be the Store stub, so test that it runs.
PY="${PYTHON:-}"
if [ -z "$PY" ]; then
  for c in python3 python; do "$c" -c 'pass' >/dev/null 2>&1 && { PY="$c"; break; }; done
fi
[ -n "$PY" ] || { echo "python3 is required"; exit 2; }

pass() { printf '  \033[32mPASS\033[0m %s\n' "$*"; }
fail() { printf '  \033[31mFAIL\033[0m %s\n' "$*"; exit 1; }
json() { "$PY" -c "import json,sys; d=json.load(sys.stdin); print($1)"; }

echo "PrivTrace smoke test against $BASE"

# Cloud Run's front end reserves some public paths ending in 'z', so try /healthz then /live.
code=""
for p in /healthz /live /health; do
  code="$(curl -s -o "$TMP/h.json" -w '%{http_code}' --max-time 30 "$BASE$p" || true)"
  [ "$code" = "200" ] && { pass "liveness $p (200)"; break; }
done
[ "$code" = "200" ] || fail "liveness: last HTTP $code ($(head -c 200 "$TMP/h.json" 2>/dev/null))"

code="$(curl -s -o "$TMP/r.json" -w '%{http_code}' --max-time 30 "$BASE/ready" || true)"
[ "$code" = "200" ] || fail "readiness /ready: HTTP $code $(head -c 300 "$TMP/r.json")"
pass "readiness /ready ($(json 'd["checks"]["packs"]["count"]' < "$TMP/r.json") packs, AI configured: $(json 'd["checks"]["ai"]["configured"]' < "$TMP/r.json"))"

code="$(curl -s -o "$TMP/root.html" -w '%{http_code}' --max-time 30 "$BASE/" || true)"
[ "$code" = "200" ] && pass "UI / (200)" || fail "UI /: HTTP $code"

# Start a scan: a public GitHub repo if given, else a ZIP of demo-app (no real personal data).
if [ -n "$REPO_URL" ]; then
  curl -s -o "$TMP/s.json" --max-time 60 -F packs=dpdp,security -F use_ai=false -F "github_url=$REPO_URL" "$BASE/api/scans" || fail "POST /api/scans failed"
else
  ZIP_ARG="$TMP/demo-app.zip"   # Git Bash on Windows: native python needs a Windows path
  command -v cygpath >/dev/null 2>&1 && ZIP_ARG="$(cygpath -w "$ZIP_ARG")"
  (cd "$HERE" && "$PY" -c "
import sys, zipfile, pathlib
root = pathlib.Path('demo-app')
with zipfile.ZipFile(sys.argv[1], 'w') as z:
    for p in root.rglob('*'):
        if p.is_file() and '__pycache__' not in p.parts:
            z.write(p, p.relative_to(root.parent).as_posix())
" "$ZIP_ARG")
  curl -s -o "$TMP/s.json" --max-time 60 -F packs=dpdp,security -F use_ai=false -F "file=@$ZIP_ARG;type=application/zip" "$BASE/api/scans" || fail "POST /api/scans failed"
fi
SCAN_ID="$(json 'd["scan_id"]' < "$TMP/s.json")" || fail "could not start scan: $(head -c 300 "$TMP/s.json")"
pass "scan started ($SCAN_ID)"

deadline=$(( $(date +%s) + TIMEOUT_S ))
while :; do
  curl -s -o "$TMP/st.json" --max-time 30 "$BASE/api/scans/$SCAN_ID"
  st="$(json 'd["status"]' < "$TMP/st.json")"
  [ "$st" = "done" ] && break
  [ "$st" = "error" ] && fail "scan error: $(json 'd["message"]' < "$TMP/st.json")"
  [ "$(date +%s)" -gt "$deadline" ] && fail "scan not done after ${TIMEOUT_S}s (status $st)"
  sleep 3
done
pass "scan done (score $(json 'd["overall_score"]' < "$TMP/st.json"), risk $(json 'd["risk_level"]' < "$TMP/st.json"))"

code="$(curl -s -o "$TMP/rep.json" -w '%{http_code}' --max-time 60 "$BASE/api/scans/$SCAN_ID/report.json")"
[ "$code" = "200" ] || fail "report.json: HTTP $code"
n="$(json 'len(d["results"])' < "$TMP/rep.json")"
grep -q "not legal advice" "$TMP/rep.json" || fail "report has no disclaimer"
pass "report.json ($n rule results, disclaimer present)"
echo "SMOKE TEST PASSED"
