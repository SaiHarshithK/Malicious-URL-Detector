# Malicious URL Detector

A full-stack URL classification app with a React/Vite interface, FastAPI API,
scikit-learn training pipeline, and MySQL scan history.

## What is included

- URL validation and lexical feature extraction (host/IP characteristics,
  punctuation, suspicious terms, and domain entropy).
- Character n-gram TF-IDF features combined with lexical features for a
  Random Forest classifier.
- Rate-limited scan API, persisted scan history, and per-scan correction
  feedback.
- Docker Compose setup for the API, frontend, and MySQL.
- A trained Random Forest model, dataset download command, and measured
  holdout metrics.

The model is trained from the Kaggle Malicious URLs dataset (CC0, 651,191
published examples; 2021 snapshot). Its `defacement` and `malware` labels are
combined as `malicious`; `benign` and `phishing` remain separate. The model
trains on up to 15,000 sampled URLs per class. See
[backend/data/DATASET.md](./backend/data/DATASET.md) for attribution and
limitations. Reported metrics describe only a stratified, random URL holdout;
they are not a guarantee of current or unseen-domain performance. A "benign"
prediction is not a safety guarantee.

The current saved model's holdout scores are **89.17% accuracy**, **89.09%
macro-F1**, and **97.40% recall for the `malicious` class**. They were measured
on 9,000 held-out URLs after sampling 15,000 training URLs per class; the split
is URL-level, not host-level. See
[`backend/models/metrics.json`](./backend/models/metrics.json) for the complete
classification report and confusion matrix.

## Run with Docker Compose

1. Copy `.env.example` to `.env` and change the local-only database password.
   Compose builds the database URL from these values; if you set
   `DATABASE_URL` yourself, keep its credentials in sync.
2. Download the dataset and train the model:

   ```powershell
   docker compose build backend
   docker compose run --rm --no-deps backend python -m app.fetch_dataset
   docker compose run --rm --no-deps backend python -m app.train --data data/urls.csv
   ```

3. Start the application:

   ```powershell
   docker compose up --build
   ```

Open <http://localhost:5173>. The API health endpoint is at
<http://localhost:8000/api/v1/health>.

The model is stored in the `model_data` Docker volume, so it remains available
when the API container is recreated. The MySQL data is stored in `mysql_data`.

## Train locally

Requires Python 3.11 or newer and MySQL (or SQLite for local development).

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m app.fetch_dataset
python -m app.train --data data/urls.csv
uvicorn app.main:app --reload
```

By default, local development uses SQLite at `backend/malicious_urls.db`.
Set `DATABASE_URL` to a SQLAlchemy MySQL URL to use MySQL instead. The API
creates its tables on startup; use proper schema migrations before production.

The downloader stores a normalized `backend/data/urls.csv`; raw URLs are never
opened. By default, training samples up to 15,000 examples from each class.
Pass `--max-samples-per-class 0` to train with the full dataset.

## Custom datasets

Custom training CSVs must contain `url` and `label` columns. Accepted labels
are `benign`, `phishing`, and `malicious`; `legitimate`/`safe` map to `benign`,
and `defacement`/`malware` map to `malicious`. Provide at least five distinct
examples per resulting class. The training run writes accuracy, macro-F1,
malicious-class recall, class counts, and a confusion matrix to
`backend/models/metrics.json`.

## API

- `GET /api/v1/health` — API and model readiness.
- `POST /api/v1/scans` — classify and save a URL.
- `GET /api/v1/scans?limit=50` — recent scan history.
- `POST /api/v1/scans/{scan_id}/feedback` — save a corrected label.

Scans are limited to 30 per client IP per minute by default; configure
`RATE_LIMIT_PER_MINUTE` to change this. For privacy, history stores only the
URL origin (scheme, host, and port), not credentials, path, query, or fragment.
Feedback is stored for later curation; it is not automatically used to retrain
the model. Export it locally, review the corrections, then include that CSV in a
training run:

```powershell
cd backend
python -m app.export_feedback --output data/feedback.csv
python -m app.train --data data/urls.csv --feedback data/feedback.csv
```

Matching normalized URLs in the reviewed feedback file override the base CSV.
Protect the API and database with authentication and appropriate network
controls before exposing this app beyond a trusted development setup.

## Frontend development

```powershell
cd frontend
npm install
npm run dev
```

The Vite development server proxies `/api` requests to `http://localhost:8000`.
Set `VITE_API_BASE_URL` when the frontend needs to call a different API origin.
