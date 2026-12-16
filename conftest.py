"""Shared fixtures: start the weak lab API once for the whole run."""
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
import requests

ROOT = Path(__file__).parent
TIMEOUT = 10


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture(scope="session")
def base_url():
    port = _free_port()
    process = subprocess.Popen(
        [sys.executable, str(ROOT / "mock-api" / "server.py"), "--port", str(port)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    url = f"http://127.0.0.1:{port}"
    for _ in range(50):
        try:
            if requests.get(f"{url}/health", timeout=1).status_code == 200:
                break
        except requests.RequestException:
            time.sleep(0.1)
    else:
        process.kill()
        raise RuntimeError("the lab API did not start")

    yield url
    process.terminate()
    process.wait(timeout=5)


@pytest.fixture(scope="session")
def api():
    session = requests.Session()
    session.headers.update({"User-Agent": "owasp-checklist-suite/1.0"})
    yield session
    session.close()


@pytest.fixture(scope="session")
def user_one_token(api, base_url):
    response = api.post(f"{base_url}/login", json={"userId": 1}, timeout=TIMEOUT)
    assert response.status_code == 200
    return response.json()["token"]
