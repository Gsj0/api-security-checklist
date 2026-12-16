# OWASP API Security Top 10 (2023): a tester's checklist

Each category below has four parts: what it means in plain words, the evidence a tester records, how to verify it safely, and what this repository's lab API shows. The checks in `tests/test_owasp_api_top10.py` are written the defensive way round: they assert the lab *has* the weakness, so a green run proves the check can detect it.

Nothing in this checklist asks you to attack a service you do not own. Every step is a normal request whose response is read and recorded. If you cannot answer "who said I could test this" for a target, the answer is no.

Reference: [OWASP API Security Top 10, 2023](https://owasp.org/API-Security/editions/2023/en/0x11-t10/)

---

## API1: Broken Object Level Authorization

**What it means.** The API checks that you are logged in, but not that the object you asked for is yours.

**Evidence to record.** The request you sent, the token you sent it with, the object id in the URL, and the fact that the response contains another user's data.

**How to verify safely.** With two accounts you control, take an object id that belongs to account B and request it as account A. Record the status and whether the body is B's data. Do not enumerate ids; one confirmed case is a finding.

**In the lab.** `GET /users/2/orders` with user 1's token returns user 2's orders. Check: `test_api1_broken_object_level_authorization`.

---

## API2: Broken Authentication

**What it means.** The login and token mechanics are weak enough that identity is not really proven.

**Evidence to record.** Token lifetime, whether tokens rotate, whether repeated failures are slowed or locked, and whether a token keeps working after logout.

**How to verify safely.** Read the login response for an expiry. Try a handful of wrong passwords and see whether the response time or the status changes. Never run a password list against a service you do not own; a handful of requests is enough to describe the control.

**In the lab.** Login returns `expiresIn: null`, twenty wrong passwords are answered as fast as the first, and the token never rotates. Check: `test_api2_broken_authentication`.

---

## API3: Broken Object Property Level Authorization

**What it means.** The object you receive carries fields you should never see, or fields you can overwrite that you should not.

**Evidence to record.** The response body with the offending field named, and what the field should have been.

**How to verify safely.** Read one object you are entitled to and look for fields the UI never shows: password hashes, internal notes, flags, another user's identifiers. Compare against the documented response shape.

**In the lab.** `GET /users/1` returns `password_hash` and `internal_notes`. Check: `test_api3_broken_object_property_level_authorization`.

---

## API4: Unrestricted Resource Consumption

**What it means.** One caller can ask for an amount of work that costs the service real money or capacity.

**Evidence to record.** The parameter that was accepted, the response size or row count, and the absence of a rate limit header or a 429.

**How to verify safely.** Ask for a page size modestly above the documented maximum, not a number that would take the service down. One request that shows the cap is missing is enough.

**In the lab.** `GET /search?limit=5000` returns 5000 rows, and no response carries rate limit headers. Check: `test_api4_unrestricted_resource_consumption`.

---

## API5: Broken Function Level Authorization

**What it means.** A normal user can reach an administrative function because the route is protected by nothing but being logged in.

**Evidence to record.** The route, the caller's role, and the response that proves the action ran.

**How to verify safely.** With a low-privilege account you own, call a read-only admin route. Do not call destructive admin routes on a system you do not own, even to prove the point; the read is enough evidence.

**In the lab.** `DELETE /admin/users/2` answers a caller whose role is `user`. Check: `test_api5_broken_function_level_authorization`. In a real engagement this check would be done with a read-only admin route.

---

## API6: Unrestricted Access to Sensitive Business Flows

**What it means.** A flow designed to happen once can happen many times: a coupon, a vote, a booking, a refund.

**Evidence to record.** The number of times the flow completed, and the limit the business says should apply.

**How to verify safely.** Repeat the flow the number of times the business rule forbids, and no more. Three attempts on a test account is evidence; a loop is an attack.

**In the lab.** A single-use coupon accepts three redemptions. Check: `test_api6_unrestricted_access_to_sensitive_business_flows`.

---

## API7: Server Side Request Forgery

**What it means.** The service fetches a URL that the caller supplies, including addresses that resolve inside the network.

**Evidence to record.** The parameter, the address supplied, and the response showing the server reached something the caller could not.

**How to verify safely.** Only against a target you own or a lab like this one, and only with a benign address. Never point this at a cloud metadata service on a real system.

**In the lab.** `GET /preview?url=http://169.254.169.254/latest/meta-data/` returns a simulated internal body. The lab never makes an outbound request. Check: `test_api7_server_side_request_forgery`.

---

## API8: Security Misconfiguration

**What it means.** The defaults are wrong: permissive CORS, verbose errors, missing headers, a version banner, debug endpoints on.

**Evidence to record.** The exact headers, and the error body that leaks internals.

**How to verify safely.** Read the headers of a normal response and of an error response. No special tooling needed.

**In the lab.** `Access-Control-Allow-Origin: *`, a `weaklab/0.1` server banner, and no `X-Content-Type-Options`. Check: `test_api8_security_misconfiguration`.

---

## API9: Improper Inventory Management

**What it means.** Old versions, internal routes and debug endpoints are live and unmonitored.

**Evidence to record.** The undocumented route, the version it belongs to, and the response that proves it is alive.

**How to verify safely.** Read the documentation, then check whether the versions it does not mention still answer. Do not walk a wordlist against a service you do not own.

**In the lab.** `/internal/debug` and `/v0/orders` both answer and neither is in the documented list. Check: `test_api9_improper_inventory_management`.

---

## API10: Unsafe Consumption of Third-Party APIs

**What it means.** The service trusts data or hosts from an upstream it did not choose, validate or pin.

**Evidence to record.** The parameter that selects the upstream, and the response showing no allow-list was applied.

**How to verify safely.** Point the parameter at a host you control or at an obviously invalid one, and see whether the service refuses. Read the response, do not exploit it.

**In the lab.** `/rates?source=http://third-party.example/rates` is accepted without validation. Check: `test_api10_unsafe_consumption_of_third_party_apis`.

---

## Recording a finding

For each category, a finding is worth writing down only when it has: the request, the response evidence, the account and role used, the business impact in one sentence, and the fix in one sentence. That is the difference between "the API is insecure" and a report an engineer can act on.
