"""One check per OWASP API Security Top 10 (2023) category, run against the lab API.

These tests are written the defensive way round: each one asserts that the lab
shows the weakness, which proves the check can detect it. A green run means the
checklist works. A red run means either the lab changed or the check broke.

Nothing here sends traffic anywhere except 127.0.0.1. There are no exploit
payloads: each test makes an ordinary request and reads the evidence a reviewer
would record in a finding.
"""
import pytest

from conftest import TIMEOUT


def test_api1_broken_object_level_authorization(api, base_url, user_one_token):
    """API1: can a caller read an object that belongs to someone else?

    Evidence a tester records: the response contains another user's data, and
    the request carried the caller's own token.
    """
    response = api.get(
        f"{base_url}/users/2/orders",
        headers={"Authorization": f"Bearer {user_one_token}"},
        timeout=TIMEOUT,
    )
    assert response.status_code == 200
    body = response.json()
    assert body["userId"] == 2
    assert body["orders"], "no orders returned, so this check proves nothing"
    assert all(order["user"] == 2 for order in body["orders"])


def test_api2_broken_authentication(api, base_url):
    """API2: does authentication hold up under repetition and does a token expire?

    Evidence: the login response states no expiry, and repeated failures are not
    slowed or locked, so guessing is cheap. No brute force here, just twenty
    wrong passwords and one right one.
    """
    for attempt in range(20):
        response = api.post(f"{base_url}/login", json={"userId": 999, "password": f"guess-{attempt}"}, timeout=TIMEOUT)
        assert response.status_code == 401

    good = api.post(f"{base_url}/login", json={"userId": 1}, timeout=TIMEOUT)
    assert good.status_code == 200
    body = good.json()
    assert body["expiresIn"] is None, "this lab issues tokens without an expiry on purpose"


def test_api3_broken_object_property_level_authorization(api, base_url):
    """API3: does the object expose properties the client should never receive?

    Evidence: a password hash and an internal note in a profile response.
    """
    response = api.get(f"{base_url}/users/1", timeout=TIMEOUT)
    assert response.status_code == 200
    body = response.json()
    assert "password_hash" in body
    assert "internal_notes" in body


def test_api4_unrestricted_resource_consumption(api, base_url):
    """API4: can one caller ask for an unreasonable amount of work?

    Evidence: a page size far above the documented default is honoured, and the
    response carries no rate limit headers a client could respect.
    """
    response = api.get(f"{base_url}/search", params={"q": "x", "limit": 5000}, timeout=TIMEOUT)
    assert response.status_code == 200
    assert len(response.json()["results"]) == 5000

    headers = {key.lower() for key in response.headers}
    assert not headers & {"x-ratelimit-remaining", "retry-after"}, "the lab has no rate limiting on purpose"


def test_api5_broken_function_level_authorization(api, base_url, user_one_token):
    """API5: can a normal user reach an administrative function?

    Evidence: a destructive admin route answers a caller whose role is user.
    """
    response = api.delete(
        f"{base_url}/admin/users/2",
        headers={"Authorization": f"Bearer {user_one_token}"},
        timeout=TIMEOUT,
    )
    assert response.status_code == 200
    body = response.json()
    assert body["byRole"] == "user"
    assert body["deleted"] == 2


def test_api6_unrestricted_access_to_sensitive_business_flows(api, base_url):
    """API6: can a flow meant to be used once be used many times?

    Evidence: a single-use coupon accepts a second and third redemption.
    """
    results = []
    for _ in range(3):
        response = api.post(f"{base_url}/coupon/redeem", json={"code": "WELCOME10"}, timeout=TIMEOUT)
        assert response.status_code == 200
        results.append(response.json())

    assert results[-1]["used"] == 3
    assert results[-1]["used"] > results[-1]["maxUses"]


def test_api7_server_side_request_forgery(api, base_url):
    """API7: does the server fetch a URL the caller supplies, without a policy?

    Evidence: a preview endpoint accepts an address that resolves inside the
    network. The lab simulates the response and never leaves 127.0.0.1.
    """
    response = api.get(
        f"{base_url}/preview",
        params={"url": "http://169.254.169.254/latest/meta-data/"},
        timeout=TIMEOUT,
    )
    assert response.status_code == 200
    assert "SIMULATED internal response" in response.json()["body"]


def test_api8_security_misconfiguration(api, base_url):
    """API8: what do the headers and error bodies give away?

    Evidence: a permissive CORS origin, a versioned server banner, and no
    nosniff header.
    """
    response = api.get(f"{base_url}/does-not-exist", timeout=TIMEOUT)
    assert response.status_code == 404
    assert response.headers.get("Access-Control-Allow-Origin") == "*"
    assert "weaklab" in response.headers.get("Server", "")
    assert "X-Content-Type-Options" not in response.headers


def test_api9_improper_inventory_management(api, base_url):
    """API9: are there live endpoints nobody documents or monitors?

    Evidence: an internal debug route and an old API version both answer.
    """
    debug = api.get(f"{base_url}/internal/debug", timeout=TIMEOUT)
    assert debug.status_code == 200
    assert "users" in debug.json()

    old = api.get(f"{base_url}/v0/orders", timeout=TIMEOUT)
    assert old.status_code == 200
    assert old.json()["version"] == "v0"


def test_api10_unsafe_consumption_of_third_party_apis(api, base_url):
    """API10: does the service trust an upstream it did not choose or validate?

    Evidence: a rates endpoint accepts any host as its source. The lab returns a
    fixed number and makes no outbound call.
    """
    response = api.get(
        f"{base_url}/rates",
        params={"source": "http://third-party.example/rates"},
        timeout=TIMEOUT,
    )
    assert response.status_code == 200
    assert response.json()["source"] == "http://third-party.example/rates"
