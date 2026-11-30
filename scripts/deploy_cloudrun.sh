#!/usr/bin/env bash
# Build the image with Cloud Build and apply deploy/cloudrun-service.yaml.
#   PROJECT=privtrace REGION=asia-south1 scripts/deploy_cloudrun.sh
# Then: scripts/smoke_test.sh "$(gcloud run services describe privtrace --region $REGION --format 'value(status.url)')"
set -euo pipefail
PROJECT="${PROJECT:-$(gcloud config get-value project 2>/dev/null)}"
REGION="${REGION:-asia-south1}"
SERVICE="${SERVICE:-privtrace}"
TAG="${TAG:-$(git rev-parse --short HEAD)}"
IMAGE="${IMAGE:-$REGION-docker.pkg.dev/$PROJECT/cloud-run-source-deploy/privtrace/privtrace:$TAG}"
export SERVICE REGION IMAGE
export MIN_INSTANCES="${MIN_INSTANCES:-1}" MAX_INSTANCES="${MAX_INSTANCES:-3}"
export GEMINI_MODEL="${GEMINI_MODEL:-gemini-2.5-flash}" AI_BACKEND="${AI_BACKEND:-gemini_api}"
export SERVICE_ACCOUNT="${SERVICE_ACCOUNT:-$(gcloud projects describe "$PROJECT" --format='value(projectNumber)')-compute@developer.gserviceaccount.com}"

[ "${SKIP_BUILD:-0}" = "1" ] || gcloud builds submit --project "$PROJECT" --region "$REGION" --tag "$IMAGE" .
python3 - "$PWD/deploy/cloudrun-service.yaml" > /tmp/privtrace-service.yaml <<'PY'
import os, re, sys
text = open(sys.argv[1], encoding="utf-8").read()
print(re.sub(r"\$\{(\w+)\}", lambda m: os.environ[m.group(1)], text))
PY
gcloud run services replace /tmp/privtrace-service.yaml --project "$PROJECT" --region "$REGION"
gcloud run services add-iam-policy-binding "$SERVICE" --project "$PROJECT" --region "$REGION" \
  --member=allUsers --role=roles/run.invoker >/dev/null 2>&1 || true
echo "Deployed $IMAGE"
