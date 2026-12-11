# Secure CI/CD pipeline

A GitHub Actions pipeline that tests, scans and audits every push, and fails the build when insecure code shows up.

[![security](https://github.com/quintoncolemantech-dev/secure-ci-pipeline/actions/workflows/security.yml/badge.svg)](https://github.com/quintoncolemantech-dev/secure-ci-pipeline/actions/workflows/security.yml) ![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

![The insecure version fails the scan with 3 findings; the fixed version passes the scan, 9 tests and the dependency audit](docs/demo.gif)

*Recorded from real runs of this code.*

## The problem
Security bugs are cheapest to fix before they are merged, but manual checks get skipped under deadline pressure.

## What the pipeline does on every push
| Step | Tool | Fails the build when |
|---|---|---|
| Unit tests | pytest | any test fails |
| Static security scan | Bandit | a medium or high severity issue is found in `src/` |
| Dependency check | pip-audit | a pinned package has a known vulnerability |

The workflow runs with `permissions: contents: read` and `persist-credentials: false`, so the job cannot push code or reuse its token.

## Before and after
`examples/insecure_app.py` is a deliberately insecure copy kept for comparison. `src/app.py` is the fixed code.

| Weakness | Bandit rule | Fix in `src/app.py` |
|---|---|---|
| Unsalted MD5 password hash | B324 (High) | PBKDF2-HMAC-SHA256, random salt, 600,000 iterations, constant-time compare |
| `shell=True` with user input | B602 (High) | Validate the IP address, pass the command as a list |
| `pickle.loads` on untrusted data | B301 (Medium) | Parse JSON and require an object |

The tests prove the fixes hold, including three shell-injection attempts that must be rejected.

## How to run it
```bash
git clone https://github.com/quintoncolemantech-dev/secure-ci-pipeline.git
cd secure-ci-pipeline
pip install -r requirements-dev.txt
pytest -q                      # 9 passed
bandit -r src -ll              # No issues identified
bandit -r examples -ll         # 3 findings: this is the code the pipeline blocks
pip-audit -r requirements-dev.txt
```

## Notes
- All data is synthetic.
- One `subprocess` call in `src/` is marked `# nosec B603` after review: it uses list arguments, no shell, and a validated IP address.
