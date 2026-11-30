#!/usr/bin/env bash
# End-to-end Autopilot demo (about 2 minutes, works offline: no Gemini needed).
#   scan demo-app → low score → Autopilot fixes the top 3 → patch + PR text (or a real PR with the
#   GitHub App) → CI gate passes on the fixed copy → Verify PASS on demo-app-fixed → signed certificate.
#
#   scripts/demo_autopilot.sh                 # local only
#   PR_REPO=https://github.com/<you>/acme-chatbot-demo scripts/demo_autopilot.sh   # + real PR (GitHub App env set)
#   UPLOAD=http://localhost:8000 PRIVTRACE_CI_TOKEN=... scripts/demo_autopilot.sh  # + publish /verify/<id>
set -euo pipefail
export PYTHONIOENCODING=utf-8 PYTHONUTF8=1
HERE="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${OUT:-$HERE/demo-autopilot-output}"
PT="${PRIVTRACE:-privtrace}"
command -v "$PT" >/dev/null 2>&1 || PT="$HERE/backend/.venv/Scripts/privtrace"
command -v "$PT" >/dev/null 2>&1 || PT="$HERE/backend/.venv/bin/privtrace"
rm -rf "$OUT" && mkdir -p "$OUT"
WORK="$OUT/demo-app"
cp -r "$HERE/demo-app" "$WORK"

step() { printf '\n\033[1;35m▶ %s\033[0m\n' "$*"; }

cat > "$WORK/.privtrace.yml" <<'YML'
version: 1
packs: [dpdp, security]
gate:
  fail_on_severity: high
  new_findings_only: true
YML

step "1. Scan demo-app (DPDP + security baseline) and record today's findings as the CI baseline"
"$PT" scan "$WORK" --packs dpdp,security --out "$OUT/before.json" | tail -3 || true
"$PT" baseline update --target "$WORK"

step "2. Autopilot: fix the top 3 finding groups in a sandbox, keep only patches that re-scan clean"
"$PT" autopilot "$WORK" --top 3 --out "$OUT/autopilot" --apply ${NO_AI:+--no-ai} ${PR_REPO:+--pr "$PR_REPO"}
echo "PR description: $OUT/autopilot/PR_BODY.md"

step "3. CI gate on the patched code: no new findings, fixed findings listed"
"$PT" ci "$WORK" --markdown "$OUT/pr-comment.md" --no-summary && echo "CI gate: PASS (green)"

step "4. Verify on demo-app-fixed (docker compose) and issue a signed Erasure Proof Certificate"
if curl -fsS -o /dev/null http://localhost:9002/docs 2>/dev/null; then
  (cd "$HERE" && "$PT" verify --config demo/verify-demo-app-fixed.yaml --out "$OUT/verify.json" \
     --certificate "$OUT/erasure-certificate.json" --repo "github.com/dhwani1608/PrivTrace (demo-app-fixed)" \
     ${UPLOAD:+--upload "$UPLOAD"})
else
  echo "demo-app-fixed is not running. Start it with:"
  echo "  docker compose -f demo/docker-compose.yml up -d --build fixed-db fixed-redis demo-app-fixed"
fi
echo
echo "Done. Artefacts in $OUT"
