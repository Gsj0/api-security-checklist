# API security checklist: OWASP API Top 10, tested against a lab API

A defensive checklist for the ten categories in the [OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x11-t10/), plus ten automated checks that prove the checklist works. The checks run against a deliberately weak API that lives in this repository, on loopback, with no network access to anything else.

The idea is simple: a security check that finds nothing is worthless if you cannot tell it apart from a check that is broken. So the target is built to fail in exactly ten documented ways, and each check asserts that its category shows up. A green run means the checks detect what they claim to detect.

**Last local run: 10 passed, 1.54s** on 15 December 2026, Python 3.10, pytest 9.2.0.

## What is in the repository

| File | What it holds |
| --- | --- |
| `checklist.md` | The ten categories: what each means, the evidence a tester records, how to verify it safely, and what the lab shows |
| `mock-api/server.py` | The lab API. Deliberately weak in ten documented ways, nothing else |
| `tests/test_owasp_api_top10.py` | One check per category, asserting the weakness is detectable |
| `conftest.py` | Starts the lab on a free port for the run and stops it afterwards |
| `.github/workflows/pytest.yml` | Runs the checks on every push and uploads the JUnit report |

## What each check verifies

| Category | Check | Evidence it records |
| --- | --- | --- |
| API1 Broken object level authorization | user 1's token reads user 2's orders | another user's data in the body |
| API2 Broken authentication | 20 wrong passwords, then a valid login | no expiry, no lockout, no rotation |
| API3 Broken object property level authorization | read a profile | `password_hash` and `internal_notes` in the response |
| API4 Unrestricted resource consumption | ask for 5000 rows | 5000 rows returned, no rate limit headers |
| API5 Broken function level authorization | a normal user calls an admin route | the admin action runs for a `user` role |
| API6 Sensitive business flows | redeem a single-use coupon three times | `used` exceeds `maxUses` |
| API7 Server side request forgery | a preview endpoint with an internal address | a simulated internal response |
| API8 Security misconfiguration | read an error response's headers | `Access-Control-Allow-Origin: *`, version banner, no nosniff |
| API9 Improper inventory management | call an undocumented debug route and an old version | both answer |
| API10 Unsafe third-party consumption | a rates endpoint with an arbitrary source host | no allow-list applied |

## How to run it

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pytest
```

The suite starts the lab API itself on a free port, so there is nothing to start by hand. To look at the lab while you read the checklist:

```bash
python3 mock-api/server.py --port 8099
curl -s localhost:8099/users/1 | python3 -m json.tool
```

## Scope and safety

- The only target is `127.0.0.1`. The lab makes no outbound requests; the SSRF and third-party checks return simulated bodies and say so in the response.
- There is no exploit code, no payload list and no scanner here. Each check makes an ordinary request and reads the response, which is what a reviewer does when recording a finding.
- The lab is a teaching fixture, not a template. Copying it into a product would copy the weaknesses.
- Testing a real API needs permission, in writing, from whoever owns it. The checklist is written so that the safe version of each check is also the version that produces usable evidence.

## Design notes

- **Assertions are on evidence, not on status codes.** API1 passes because the body contains another user's orders, not because the request returned 200.
- **The lab is separate from the checks.** The server is a normal Python process started by a fixture, so the checks could be pointed at any environment with a `base_url` change. Pointing them at someone else's service is exactly what the scope rules above forbid.
- **The checklist is the product.** The tests exist to keep it honest; the value for a team is the evidence list and the safe procedure, not the assertions.

## Limits

- Ten checks against ten categories is one check each, not coverage of every way a category can appear.
- The lab is small enough to read in one sitting, which is the point, but it cannot reproduce the mess of a real system: gateways, multiple versions, service-to-service auth.
- No tooling beyond pytest and requests. A real engagement would add an intercepting proxy, and the evidence would be richer for it.

## Links

- X post: https://x.com/usifZcs/status/2133127420710473890
- Write-up: https://dev.to/usifz/a-security-checklist-is-only-worth-what-its-checks-can-prove-123m
- Repository: https://github.com/Gsj0/api-security-checklist
- Tags: #QA #APISecurity #OWASP #Testing
