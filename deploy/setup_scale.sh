#!/usr/bin/env bash
# One-time setup for the scale-out architecture (docs/ARCHITECTURE.md). Idempotent-ish: re-running
# prints "already exists" for resources that are there.
#   PROJECT=privtrace REGION=asia-south1 IMAGE=asia-south1-docker.pkg.dev/privtrace/... deploy/setup_scale.sh
set -uo pipefail
PROJECT="${PROJECT:-$(gcloud config get-value project 2>/dev/null)}"
REGION="${REGION:-asia-south1}"
IMAGE="${IMAGE:?set IMAGE to the PrivTrace image}"
SERVICE_URL="${SERVICE_URL:-$(gcloud run services describe privtrace --region "$REGION" --format 'value(status.url)')}"
NUM="$(gcloud projects describe "$PROJECT" --format='value(projectNumber)')"
RUN_SA="${RUN_SA:-$NUM-compute@developer.gserviceaccount.com}"
PUSH_SA="privtrace-push@$PROJECT.iam.gserviceaccount.com"
BUCKET="${BUCKET:-$PROJECT-privtrace-uploads}"

gcloud services enable run.googleapis.com pubsub.googleapis.com storage.googleapis.com bigquery.googleapis.com \
  cloudkms.googleapis.com aiplatform.googleapis.com monitoring.googleapis.com sqladmin.googleapis.com --project "$PROJECT"

# 1. Upload staging bucket in India, objects deleted after 1 day (the job deletes them right after reading).
gcloud storage buckets create "gs://$BUCKET" --location "$REGION" --uniform-bucket-level-access --project "$PROJECT"
printf '{"rule":[{"action":{"type":"Delete"},"condition":{"age":1}}]}' > /tmp/lifecycle.json
gcloud storage buckets update "gs://$BUCKET" --lifecycle-file=/tmp/lifecycle.json

# 2. Cloud Run Jobs: one execution = one scan / one Autopilot run, same image as the API.
COMMON=(--image "$IMAGE" --region "$REGION" --project "$PROJECT" --service-account "$RUN_SA" --max-retries 0
        --set-env-vars "AI_BACKEND=vertex,GOOGLE_CLOUD_PROJECT=$PROJECT,PRIVTRACE_UPLOAD_BUCKET=$BUCKET"
        --set-secrets "DATABASE_URL=privtrace-database-url:latest")
gcloud run jobs create privtrace-scan "${COMMON[@]}" --command python --args=-m,privtrace.jobs_entry \
  --task-timeout 1800 --memory 2Gi --cpu 2
gcloud run jobs create privtrace-autopilot "${COMMON[@]}" --command python --args=-m,privtrace.jobs_entry \
  --task-timeout 1800 --memory 4Gi --cpu 2 --update-env-vars PRIVTRACE_JOB_KIND=autopilot \
  --network default --subnet default --vpc-egress all-traffic   # lock egress down: docs/AUTOPILOT.md
gcloud projects add-iam-policy-binding "$PROJECT" --member "serviceAccount:$RUN_SA" --role roles/run.developer --condition=None
gcloud projects add-iam-policy-binding "$PROJECT" --member "serviceAccount:$RUN_SA" --role roles/aiplatform.user --condition=None

# 3. Pub/Sub dispatch with a dead-letter topic; push to the API with an OIDC token.
gcloud iam service-accounts create privtrace-push --project "$PROJECT" --display-name "PrivTrace Pub/Sub push"
gcloud pubsub topics create privtrace-dispatch privtrace-dispatch-dead --project "$PROJECT"
gcloud pubsub subscriptions create privtrace-dispatch-push --topic privtrace-dispatch --project "$PROJECT" \
  --push-endpoint "$SERVICE_URL/internal/dispatch" --push-auth-service-account "$PUSH_SA" \
  --push-auth-token-audience "$SERVICE_URL/internal/dispatch" --ack-deadline 60 \
  --dead-letter-topic privtrace-dispatch-dead --max-delivery-attempts 5 --min-retry-delay 10s --max-retry-delay 300s
gcloud run services update privtrace --region "$REGION" --project "$PROJECT" --update-env-vars \
  "PRIVTRACE_DISPATCH=pubsub,PRIVTRACE_PUSH_AUDIENCE=$SERVICE_URL/internal/dispatch,PRIVTRACE_PUSH_SA=$PUSH_SA,PRIVTRACE_UPLOAD_BUCKET=$BUCKET,GOOGLE_CLOUD_PROJECT=$PROJECT,PRIVTRACE_REGION=$REGION"

# 4. BigQuery: anonymised scan metrics (asia-south1 dataset).
bq --location="$REGION" mk --dataset "$PROJECT:privtrace_metrics"
bq mk --table --time_partitioning_field scan_date "$PROJECT:privtrace_metrics.scan_metrics" deploy/bigquery_schema.json
gcloud run services update privtrace --region "$REGION" --project "$PROJECT" \
  --update-env-vars "PRIVTRACE_BQ_TABLE=$PROJECT.privtrace_metrics.scan_metrics"
gcloud run jobs update privtrace-scan --region "$REGION" --project "$PROJECT" \
  --update-env-vars "PRIVTRACE_BQ_TABLE=$PROJECT.privtrace_metrics.scan_metrics"

# 5. Monitoring: dashboard + uptime check on /ready.
gcloud monitoring dashboards create --config-from-file=deploy/monitoring-dashboard.json --project "$PROJECT"
gcloud monitoring uptime create privtrace-ready --resource-type=uptime-url --project "$PROJECT" \
  --resource-labels="host=${SERVICE_URL#https://},project_id=$PROJECT" --path=/ready --period=5 --timeout=10
echo "Done. Cloud SQL, KMS and Secret Manager steps: docs/DEPLOY_GCP.md"
