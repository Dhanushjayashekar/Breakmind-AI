# BreakMind AI — Local MVP security and QA review

## Decision and scope

**Not approved for production or public deployment.** Reviewed the standalone Python/FastAPI, SQLite and vanilla JavaScript package originally supplied as BreakMind-AI-MVP.zip. This is a first-party code review and bounded security regression exercise, not an independent penetration-test certification. No external system was targeted. All active requests used an isolated temporary loopback instance, synthetic inputs and disposable databases.

## Verified results

| Gate | Result |
|---|---|
| Original automated suite | 11/11 passed before changes |
| Expanded automated suite | 35/35 passed after changes |
| Live HTTP checks | 31/31 passed, plus persistence and file-permission assertions |
| JavaScript syntax | Passed |
| Real Chromium navigation | Blocked: ERR_BLOCKED_BY_ADMINISTRATOR |
| Browser QA screenshots | Not generated; browser suite supplied, not passed |
| Dependency advisory scan | Not performed; pip-audit unavailable |
| Environment dependency consistency | Shared environment has unrelated moviepy/Pillow version conflict; no clean project venv verification |
| Independent third-party security review | Not performed |

The 35 automated tests and 31 HTTP checks overlap; they are not 66 unique vulnerabilities or findings. Raw output is in qa/. The live suite verified vulnerable FAIL and protected PASS for all five simulated scenarios. No actual network fault injection, browser checkout on an external store, or live payments were exercised.

## Findings and remediation

| ID | Severity (local context) | Finding | Remediation and status |
|---|---|---|---|
| BM-01 | Low | Early guard responses omitted security headers; observed live 401 without cache-control. | Moved header middleware outside request guards; verified on normal and tested rejected responses. Unhandled server errors are not comprehensively tested. |
| BM-02 | Medium | Environment token could be short or malformed. | Enforce minimum 32 printable, non-space ASCII characters at startup; random default retained. Length is not proof of entropy; generate random tokens. |
| BM-03 | Medium | SQLite file relied on process umask, potentially exposing synthetic experiment data to other local users. | Open with mode 0600, enforce permissions and reject final-component symlinks; verified mode in temporary directory. Parent directories must be trusted. |
| BM-04 | Low | Rate check occurred after executing an experiment. | Move execution after transaction-protected admission check; regression test confirms rejected runs do not execute. |
| BM-05 | Low | Test-only hostname accepted at runtime; forwarded headers could influence server behavior. | Remove testserver from allowed hosts, disable proxy-header trust in local entry point; test client uses local origin. |
| BM-06 | Low | Oversize chunk appended before size validation. | Check size before extending body buffer; live fixed-length and chunked rejection verified. |
| BM-07 | QA improvement | Narrow viewport layout may overflow based on source inspection. | Added flex/grid min-width safeguards and narrow-screen rules; visual confirmation pending. |

Additional observed controls: authentication rejects missing/wrong credentials; mutations reject absent or foreign Origin, unsupported media types, malformed JSON, unexpected fields, injection strings and arbitrary URL targets; traversal and private-file probes rejected; CORS preflight not granted; CSP frame restrictions and no-store headers verified for tested responses. These are bounded representative tests, not exhaustive proof of exploit resistance.

## Residual risks and release blockers

- Single shared bearer token, no user identity, role or tenant isolation, logout/revocation service, or durable audit trail. Token printed locally; terminal logs must be private. User-supplied tokens must be random. Local users, browser extensions and malware remain outside the trust boundary.
- Loopback HTTP only; no TLS deployment, public authentication, network isolation for external workers or production secrets manager. No unrestricted target connection is supported. Never expose this lab publicly.
- Submission rate limit covers accepted experiment runs, not all traffic or failed authentication. Uvicorn concurrency bounds are not comprehensive denial-of-service protection. Slow clients, sustained load, race conditions across processes and HTTP parser edge cases are not exhaustively tested.
- SQLite database and its directory are trusted local resources. No database encryption or tamper-evident evidence storage. Local storage limits, retention, and backups are not implemented.
- Dependency vulnerabilities were not independently scanned. Versions are not certified secure; resolve advisories in an isolated environment before any release.
- Browser functional/visual accessibility, Firefox/Safari compatibility, and real-browser XSS/clickjacking behavior are unverified. Chromium process launched but policy prohibited navigation. Do not disable organizational browser restrictions; use the supplied suite on an authorized development machine.
- Independent security audit requires a reviewer separate from implementation, a defined scope, and retesting of findings. This document does not substitute for that audit.

## Runbook

See README.md. Run unit, live and browser suites with actual exit codes. The browser suite expects 10 scenario runs, accurate metrics, history navigation, persisted evidence after reload, no page errors and no horizontal page overflow at 375, 390 and 768px. Screenshots are generated only on successful navigation and relevant assertions. Run a dependency advisory scan separately. Retain results and send the package and evidence to an independent reviewer for sign-off.
