"""Black-box API tests: an attacker's view of a running PayProof lab.

Target: PAYPROOF_URL (default http://127.0.0.1:8080). Passwords come from the
lab's .secrets/ directory. Run `make api-test`, which resets the lab first.
Only run these against your own local lab.
"""

from __future__ import annotations

import base64
import os
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

BASE_URL = os.environ.get("PAYPROOF_URL", "http://127.0.0.1:8080")
SECRETS = Path(__file__).resolve().parents[2] / ".secrets"

ACCOUNTS = {"alice": "9704-0001", "bob": "9704-0002", "mallory": "9704-0003", "carol": "9704-0004"}


def password(user: str) -> str:
    return (SECRETS / f"password_{user}").read_text().strip()


def new_key() -> str:
    return uuid.uuid4().hex


@dataclass
class Device:
    id: str
    private_key: ec.EllipticCurvePrivateKey

    def sign(self, payload: str) -> str:
        """ECDSA P-256 / SHA-256 in the P1363 form (r || s) that WebCrypto produces."""
        der = self.private_key.sign(payload.encode(), ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        return base64.b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).decode()


class Client:
    def __init__(self, user: str | None = None):
        self.user = user
        self.http = httpx.Client(base_url=BASE_URL, timeout=30)
        self.token: str | None = None
        if user:
            r = self.post("/api/auth/login", {"username": user, "password": password(user)})
            assert r.status_code == 200, r.text
            self.token = r.json()["token"]

    @property
    def account(self) -> str:
        assert self.user
        return ACCOUNTS[self.user]

    def headers(self, extra: dict | None = None) -> dict:
        h = {"Authorization": f"Bearer {self.token}"} if self.token else {}
        h.update(extra or {})
        return h

    def get(self, path: str) -> httpx.Response:
        return self.http.get(path, headers=self.headers())

    def post(self, path: str, body=None, key: str | None = None) -> httpx.Response:
        extra = {"Idempotency-Key": key} if key else {}
        return self.http.post(path, json=body, headers=self.headers(extra))

    def patch(self, path: str, body) -> httpx.Response:
        return self.http.patch(path, json=body, headers=self.headers())

    def delete(self, path: str) -> httpx.Response:
        return self.http.delete(path, headers=self.headers())

    def balance(self) -> int:
        return self.get("/api/me").json()["accounts"][0]["balance"]

    def create_transfer(self, to: str, amount: int, key: str | None = None) -> dict:
        r = self.post("/api/transfers", {"fromAccount": self.account, "toAccount": to, "amount": amount},
                      key=key or new_key())
        assert r.status_code == 201, r.text
        return r.json()

    def challenge(self, transfer_id: str) -> dict:
        r = self.post(f"/api/transfers/{transfer_id}/challenge")
        assert r.status_code == 201, r.text
        return r.json()

    def approve(self, transfer_id: str, challenge: dict, device: Device, key: str | None = None,
                signature: str | None = None) -> httpx.Response:
        body = {"challengeId": challenge["challengeId"], "deviceId": device.id,
                "signature": signature or device.sign(challenge["payload"])}
        return self.post(f"/api/transfers/{transfer_id}/approve", body, key=key or new_key())

    def register_device(self) -> Device:
        assert self.user
        private_key = ec.generate_private_key(ec.SECP256R1())
        spki = private_key.public_key().public_bytes(serialization.Encoding.DER,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo)
        r = self.post("/api/devices", {"label": "pytest", "publicKey": base64.b64encode(spki).decode(),
                                       "password": password(self.user)})
        assert r.status_code == 201, r.text
        return Device(r.json()["id"], private_key)

    def revoke_device(self, device: Device, pw: str | None = None) -> httpx.Response:
        assert self.user
        return self.post(f"/api/devices/{device.id}/revoke", {"password": pw or password(self.user)})

    def close(self):
        self.http.close()


def _user(name: str):
    client = Client(name)
    device = client.register_device()
    yield client, device
    client.revoke_device(device)
    client.close()


@pytest.fixture(scope="session")
def alice_pair():
    yield from _user("alice")


@pytest.fixture(scope="session")
def mallory_pair():
    yield from _user("mallory")


@pytest.fixture(scope="session")
def carol_pair():
    yield from _user("carol")


@pytest.fixture(scope="session")
def alice(alice_pair) -> Client:
    return alice_pair[0]


@pytest.fixture(scope="session")
def alice_device(alice_pair) -> Device:
    return alice_pair[1]


@pytest.fixture(scope="session")
def mallory(mallory_pair) -> Client:
    return mallory_pair[0]


@pytest.fixture(scope="session")
def mallory_device(mallory_pair) -> Device:
    return mallory_pair[1]


@pytest.fixture(scope="session")
def bob() -> Iterator[Client]:
    client = Client("bob")
    yield client
    client.close()


@pytest.fixture
def anonymous() -> Iterator[Client]:
    client = Client()
    yield client
    client.close()
