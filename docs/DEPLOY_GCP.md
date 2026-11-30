# Deploying PrivTrace on Google Cloud

**Live deployment:** <https://privtrace-836138728232.asia-south1.run.app> (Cloud Run, `asia-south1`: one service serving the UI and the API).

## 0. Quick path: deploy, then smoke test

```bash
PROJECT=privtrace REGION=asia-south1 scripts/deploy_cloudrun.sh      # Cloud Build + services replace
scripts/smoke_test.sh https://privtrace-836138728232.asia-south1.run.app
```

`deploy/cloudrun-service.yaml` holds the service spec: HTTP startup and liveness probes on `/healthz`,
`minScale=1` during judging (set `MIN_INSTANCES=0` afterwards to save cost), 2 vCPU / 2 GiB, startup
CPU boost, concurrency 20, and secrets from Secret Manager (`gemini-api-key`, `privtrace-ci-token`).

`scripts/smoke_test.sh <url> [public-github-url]` checks:
1. liveness (`/healthz`, falling back to `/live` because Cloud Run's front end reserves some public
   paths ending in "z")
2. readiness (`/ready`: database, packs, last AI error)
3. the UI at `/`
4. a scan of a ZIP of `demo-app/`, or of the GitHub repo you pass (AI off)
5. polling until the scan is done
6. `report.json`, including the disclaimer

It exits non-zero on the first failure.

### Uptime check + alert (Cloud Monitoring)

```bash
gcloud monitoring uptime create privtrace-ready --resource-type=uptime-url   --resource-labels=host=privtrace-836138728232.asia-south1.run.app,project_id=$PROJECT   --path=/ready --period=5 --timeout=10 --regions=asia-pacific,europe,usa-virginia
```

Then go to Monitoring → Alerting and create a policy on that uptime check (failed checks ≥ 2 regions,
2 minutes) that notifies the team email. If the service is down, look at the Cloud Run **request**
log first: platform errors such as `billing is disabled` appear there, not in the app log (see
`docs/INCIDENTS.md`).

## Full target layout

Full target layout for a production setup:

```
Cloud Run service  privtrace-api   (FastAPI, also serves report HTML/JSON)
Cloud Run service  privtrace-ui    (nginx + built React app, proxies /api)
Cloud Run Job      privtrace-scan  (runs one scan per execution; same image as the API)
Cloud SQL          Postgres 16     (scan records + redacted results)
Memorystore        Redis           (optional: progress fan-out / rate limiting)
Secret Manager     GEMINI_API_KEY, DB password
```

Region: prefer `asia-south1` (Mumbai) or `asia-south2` (Delhi) so customer code and results stay in India (relevant to DPDP s.16 and CERT-In log localisation).

## 1. One-time setup

```bash
PROJECT=my-project REGION=asia-south1
gcloud config set project $PROJECT
gcloud services enable run.googleapis.com sqladmin.googleapis.com redis.googleapis.com \
  secretmanager.googleapis.com artifactregistry.googleapis.com cloudbuild.googleapis.com
gcloud artifacts repositories create privtrace --repository-format=docker --location=$REGION
```

## 2. Data stores

```bash
gcloud sql instances create privtrace-db --database-version=POSTGRES_16 --region=$REGION \
  --tier=db-custom-1-3840 --storage-auto-increase
gcloud sql databases create privtrace --instance=privtrace-db
gcloud sql users create privtrace --instance=privtrace-db --password="$(openssl rand -base64 24)"

gcloud redis instances create privtrace-cache --size=1 --region=$REGION   # optional
```

## 3. Secrets

```bash
printf '%s' "$GEMINI_KEY" | gcloud secrets create gemini-api-key --data-file=-
printf '%s' "postgresql+psycopg://privtrace:PASSWORD@/privtrace?host=/cloudsql/$PROJECT:$REGION:privtrace-db" \
  | gcloud secrets create privtrace-database-url --data-file=-
```

## 4. Build images

```bash
IMG=$REGION-docker.pkg.dev/$PROJECT/privtrace
gcloud builds submit --tag $IMG/api:latest --file backend/Dockerfile .      # build context = repo root
gcloud builds submit --tag $IMG/ui:latest frontend
```

(For the UI on Cloud Run, change `proxy_pass http://api:8000` in `frontend/nginx.conf` to the API service URL, or serve the UI from the same origin via a load balancer.)

## 5. API service

```bash
gcloud run deploy privtrace-api --image $IMG/api:latest --region $REGION \
  --add-cloudsql-instances $PROJECT:$REGION:privtrace-db \
  --set-secrets DATABASE_URL=privtrace-database-url:latest,GEMINI_API_KEY=gemini-api-key:latest \
  --set-env-vars GEMINI_MODEL=<model-id>,PRIVTRACE_CORS_ORIGINS='["https://<ui-url>"]' \
  --memory 2Gi --cpu 2 --timeout 900 --no-allow-unauthenticated
```

`GEMINI_MODEL` is configuration — pick the current Gemini model id at deploy time.

## 6. Scans as Cloud Run Jobs

In the MVP the API runs scans as FastAPI background tasks. For production, move them to a job so long scans don't hold an API instance:

```bash
gcloud run jobs create privtrace-scan --image $IMG/api:latest --region $REGION \
  --add-cloudsql-instances $PROJECT:$REGION:privtrace-db \
  --set-secrets DATABASE_URL=privtrace-database-url:latest,GEMINI_API_KEY=gemini-api-key:latest \
  --set-env-vars GEMINI_MODEL=<model-id> --task-timeout 1800 --max-retries 0 \
  --command python --args=-c,"import os,sys; from privtrace.api.jobs import run_job; from privtrace.db.session import get_sessionmaker; run_job(get_sessionmaker(), os.environ['SCAN_ID'])"
```

The API then creates the `ScanRecord` and starts an execution with `SCAN_ID` overridden (`gcloud run jobs execute privtrace-scan --update-env-vars SCAN_ID=...` or the Run Admin API). `run_job()` is the same function the API uses today; it fetches code into a temp dir, scans, stores the redacted result and deletes the code. ZIP uploads would first be written to a Cloud Storage bucket with a 1-day lifecycle rule and read by the job.

## 7. Hardening checklist

- Cloud Run ingress `internal-and-cloud-load-balancing` + IAP or your auth in front of the API.
- No customer code is persisted: workspaces are temp dirs inside the container and deleted after each scan; Cloud Run's in-memory filesystem disappears with the instance.
- Logs: the API installs a redacting log filter; set a Cloud Logging bucket in an India region with ≥ 180-day retention if you are subject to CERT-In.
- Gemini: only redacted ≤ 40-line snippets are sent (see `ai/gateway.py`); review the vendor's data-use terms and region.

## 8. Cloud KMS for Erasure Proof Certificates

```bash
gcloud services enable cloudkms.googleapis.com
gcloud kms keyrings create privtrace --location asia-south1
gcloud kms keys create erasure-certs --keyring privtrace --location asia-south1 \
  --purpose asymmetric-signing --default-algorithm ec-sign-p256-sha256 --protection-level hsm
SA=$(gcloud run services describe privtrace --region asia-south1 --format 'value(spec.template.spec.serviceAccountName)')
gcloud kms keys add-iam-policy-binding erasure-certs --keyring privtrace --location asia-south1 \
  --member serviceAccount:$SA --role roles/cloudkms.signerVerifier
gcloud run services update privtrace --region asia-south1 --update-env-vars \
  PRIVTRACE_KMS_KEY_VERSION=projects/$PROJECT/locations/asia-south1/keyRings/privtrace/cryptoKeys/erasure-certs/cryptoKeyVersions/1,PRIVTRACE_PUBLIC_URL=https://privtrace-836138728232.asia-south1.run.app
```

Certificates signed by that key are trusted by `/api/certificates` and shown as **valid · trusted**
at `/verify/<cert-id>`. Without `PRIVTRACE_KMS_KEY_VERSION`, a local P-256 key
(`PRIVTRACE_SIGNING_KEY_FILE`) is used and certificates are labelled "development key".
`privtrace verify --certificate cert.json` signs with whichever key is configured where it runs. To
sign with KMS from a laptop, use `gcloud auth application-default login` and the same env var.
