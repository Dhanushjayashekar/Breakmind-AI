# Contributing to BreakMind AI

Contributions are welcome: deterministic experiment scenarios, invariant checks, accessibility, tests, documentation and security hardening.

1. Fork the repository and create a focused branch.
2. Use Python 3.12 and a virtual environment; install `requirements-qa.txt` and `requirements-cloud.txt`.
3. Make the smallest maintainable change and add regression tests.
4. Run `python -m pytest -q`, `python tests/live_security.py`, and `python tests/browser_qa.py` (install Chromium with `python -m playwright install chromium` first).
5. Open a pull request explaining the change, verification results and limitations. Report failures honestly.

Only test synthetic data and explicitly authorized isolated environments. Never commit credentials, databases, personal data, production URLs or private evidence. Do not add arbitrary target execution without a reviewed threat model and worker isolation. Report vulnerabilities privately as described in SECURITY.md.

By submitting a contribution, you agree to license it under Apache-2.0 and confirm that you have the right to contribute it. Keep third-party notices and license obligations intact. No separate CLA is required by this proposed policy.
