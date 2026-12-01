# BreakMind AI 2.0 — Open Source Preview

**Discover tomorrow’s failures before your customers do.**

[Apache-2.0 license](LICENSE) · [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

This source distribution is intended for public collaboration. The local edition runs without paid APIs or cloud accounts. Google Cloud is optional and may incur costs. No Google endorsement or certification is implied.

A standalone full-stack MVP, not a patch for the existing Next.js repository. The frontend is responsive vanilla JavaScript/CSS; the backend is FastAPI with SQLite. No Node build step or NVIDIA account is required.

## Start on macOS

```sh
cd breakmind
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:8000 and enter the randomly generated session token printed in your terminal. Keep the token private. It is held only in browser memory. A restart generates a new token unless BREAKMIND_TOKEN is explicitly set. Run only on loopback; do not expose the server to a network.

## Demonstration

Select Duplicate payment and Vulnerable, run an experiment, then select Protected and run again. The first run produces two payment records and the second produces one. Inspect the actual SQL-derived state and invariant results. Repeat for interrupted checkout, inventory stale-read interleaving, gateway rejection and delayed-response retry. The latter scenarios are deterministic simulations of failure conditions, not actual network faults or simultaneous traffic. No real payments are processed. Experiment records persist in data/lab.db (not included in the archive). Dashboard counts reflect the most recent 100 records.

## Verification

```sh
python -m pip install -r requirements-dev.txt
python -m pytest -q
node --check static/app.js # optional; requires Node
```

## Security boundary

Local-only single operator. Random 256-bit session token, constant-time credential comparison, same-origin mutation checks, strict request schema and 2 KiB request limit, host validation, restrictive CSP, no browser persistent credentials, parameterized SQL, bounded experiment submissions, isolated in-memory experiment state, fixed scenario registry, no external target URLs, no arbitrary execution or network requests. No CORS access is granted. This is not a production security certification. Terminal token visibility is intentional; keep terminal logs private. Production deployment requires TLS, real identity/tenant isolation, centralized rate limiting, audit logging, secrets management, dependency scans and independent security testing. Do not expose the lab publicly. The private cloud pilot requires the additional deployment gates in CLOUD_DEPLOYMENT.md.

## Original local MVP scope and next steps

This package uses a smaller architecture than the earlier Next.js/Prisma plan because the original repository is not available. The local engine has no LLM generation, Toxiproxy, real HTTP fault injection or billing. Browser QA uses Playwright; optional cloud mode adds PostgreSQL and signed IAP authentication. Recovery is represented by scenario-specific reconciliation and a protected rerun, not a general recovery engine. The test suite exercises API and database behavior through FastAPI TestClient and live loopback HTTP. Browser QA was attempted but blocked by the execution environment; see SECURITY_REVIEW.md. Integrate with an authorized staging application only after adding isolated workers and verified egress controls.

## Reproduce security and browser QA

```sh
python -m pip install -r requirements-qa.txt
python -m pytest -q
python tests/live_security.py
python -m playwright install chromium
python tests/browser_qa.py
```

Both live suites create a temporary database, a random session token, and a loopback-only server. They do not modify your existing experiment history. The browser suite writes synthetic screenshots to `qa-artifacts/` only after relevant steps succeed. It exits nonzero on failure. See `SECURITY_REVIEW.md` and `qa/` for this review's actual evidence.

For a dependency vulnerability scan in your isolated virtual environment, install `pip-audit` from a trusted package index and run `python -m pip_audit -r requirements.txt`. A dependency scan requires access to an advisory service and has not been performed in this review.

## Version 2.0

The local mode is unchanged for existing users. For a private Google Cloud pilot see [CLOUD_DEPLOYMENT.md](CLOUD_DEPLOYMENT.md). Docker, PostgreSQL and signed IAP support are implemented but not verified against a live cloud account. The frontend remains vanilla JavaScript; no Next.js or Gemini migration was performed. Use Python 3.12 for the supported setup.

## License and contributions

Apache-2.0. See LICENSE and NOTICE. Third-party packages retain their own licenses. See CONTRIBUTING.md for development and SECURITY.md for private vulnerability reporting.
