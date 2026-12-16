# Email Setup & Authentication Audit

A web tool that audits a domain's **SPF, DKIM and DMARC** configuration and explains
every finding in plain English: what it means, why it matters, what to be careful
about before changing DNS, and how to verify the fix.

![Audit result for a domain with a permissive SPF record and no DMARC](docs/screenshot.png)
<!-- Live demo: add your deployed URL here -->

## Why this exists

Most email-authentication checkers print "pass" or "fail". Real domains are messier:
a DNS timeout is not a failed record, `~all` is fine when DMARC is enforced, and
blindly "fixing" SPF can break a legitimate sender. This tool separates **failed**
from **could not be verified**, and its advice is written to avoid causing outages.

## Features

- **SPF**: parses the record and walks `include:` / `redirect=` recursively. Detects
  circular references, the 10 DNS-lookup limit, the 2 void-lookup limit, multiple
  records, `+all`, `?all`, `~all`, deprecated `ptr`, and macro targets.
- **DKIM**: checks supplied selectors for missing, revoked or invalid keys.
- **DMARC**: parses policy, `pct`, alignment and reporting tags.
- **Context-aware severity**: for example `~all` is downgraded to *info* when DMARC
  is enforced at `p=quarantine|reject` with `pct=100`.
- **Honest statuses**: `pass`, `warning`, `partial` (some checks could not be
  verified), `fail`.
- **History**: every audit is stored in PostgreSQL, can be fetched by ID and
  re-run with one call (`/recheck`).
- **Safe by default**: input validation (no IPs, no URLs with credentials or odd
  ports), per-IP rate limiting, and a hard cap on DNS queries per audit.

## Architecture

```
React (Vite)  ->  FastAPI  ->  audit orchestrator  ->  SPF / DKIM / DMARC checks
                     |                                        |
                 PostgreSQL                              DNSResolver (dnspython)
              (SQLAlchemy + Alembic)
```

| Path | Purpose |
|---|---|
| `app/main.py` | API routes, rate limiting, CORS |
| `app/audit/` | combines checks, derives overall status, finding explanations |
| `app/checks/` | SPF parser/evaluator, DKIM, DMARC |
| `app/services/` | DNS resolver wrapper, in-memory rate limiter |
| `app/validators/` | domain and selector validation |
| `migrations/` | Alembic migrations |
| `frontend/` | React UI |
| `tests/` | pytest suite (DNS is faked, no network needed) |

## Quick start (Docker)

```bash
docker compose up --build
curl -X POST http://localhost:8000/api/audits \
  -H "Content-Type: application/json" \
  -d '{"domain": "example.com", "selectors": ["selector1"]}'
```

API docs: http://localhost:8000/docs

## Local development

```bash
# Backend
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env          # point DB_* at a PostgreSQL instance
alembic upgrade head
uvicorn app.main:app --reload

# Frontend (second terminal)
cd frontend
npm install
cp .env.example .env
npm run dev
```

Run the tests (no database or network required):

```bash
pytest
```

## API

| Method | Path | Description |
|---|---|---|
| GET | `/api/health` | Health check |
| POST | `/api/audits` | Run an audit: `{"domain": "...", "selectors": ["..."]}` |
| GET | `/api/audits/{id}` | Fetch a stored audit |
| POST | `/api/audits/{id}/recheck` | Re-run an audit with the same selectors |
| GET | `/api/audits` | Audit history (disabled unless `ENABLE_AUDIT_LIST=true`) |

DKIM is only checked when you supply selectors, because a DKIM key cannot be
discovered from the domain alone.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `DB_USER`, `DB_PASSWORD`, `DB_HOST`, `DB_PORT`, `DB_NAME` | required | PostgreSQL connection |
| `CORS_ORIGINS` | localhost:5173 | Comma-separated allowed frontend origins |
| `TRUST_PROXY_HEADERS` | `false` | Use `X-Forwarded-For` for rate limiting. Enable only behind a proxy you control |
| `ENABLE_AUDIT_LIST` | `false` | Expose the audit-history endpoint |
| `VITE_API_URL` (frontend) | `http://127.0.0.1:8000` | API base URL |

## Design decisions and known limitations

- **Static SPF analysis.** It validates structure and lookup limits; it does not
  evaluate whether a specific sender IP would pass.
- **Bounded DNS work.** A hostile SPF record can chain includes endlessly, so each
  audit stops after 25 DNS queries or 10 levels of nesting and reports that.
- **Rate limiter is in memory.** It is per process and resets on restart; use
  Redis or a gateway if you run several workers.
- **Blocking I/O.** Routes are synchronous, so a slow DNS lookup occupies a worker
  thread. Moving to async DNS would be the next step.
- **No authentication.** Audits are retrievable by unguessable UUID, and the
  history list is off by default. Do not audit domains you want kept private
  on a shared deployment.

## License

Add a license before publishing (MIT is a common choice).
