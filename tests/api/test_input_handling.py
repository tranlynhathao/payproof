"""TH-02 client-controlled state, TH-03 amount manipulation, TH-14 error leakage."""

import pytest

from conftest import ACCOUNTS, new_key


def create(client, **fields):
    body = {"fromAccount": client.account, "toAccount": ACCOUNTS["bob"], "amount": 1_000}
    body.update(fields)
    return client.post("/api/transfers", body, key=new_key())


@pytest.mark.parametrize("field,value", [
    ("status", "EXECUTED"),
    ("approved", True),
    ("ownerId", 1),
    ("version", 99),
    ("id", "00000000-0000-4000-8000-000000000000"),
])
def test_server_owned_fields_cannot_be_sent(alice, field, value):
    before = len(alice.get("/api/transfers").json())
    r = create(alice, **{field: value})
    assert r.status_code == 400
    assert r.json()["error"] == "malformed_request"
    assert len(alice.get("/api/transfers").json()) == before


@pytest.mark.parametrize("amount,status", [
    (0, 400),
    (-1_000, 400),
    (1_000.5, 400),
    ("1000", 400),
    (2**63, 400),
    (50_000_001, 422),
])
def test_bad_amounts_are_refused(alice, amount, status):
    r = create(alice, amount=amount)
    assert r.status_code == status, r.text


def test_duplicate_fields_are_refused(alice):
    """F-02: with duplicate keys, one parser may read 1 and another 4,000,000."""
    before = len(alice.get("/api/transfers").json())
    raw = ('{"fromAccount": "%s", "toAccount": "%s", "amount": 1, "amount": 4000000}'
           % (alice.account, ACCOUNTS["bob"])).encode()
    r = alice.http.post("/api/transfers", content=raw, headers=alice.headers(
        {"Content-Type": "application/json", "Idempotency-Key": new_key()}))
    assert r.status_code == 400
    assert r.json()["error"] == "malformed_request"
    assert len(alice.get("/api/transfers").json()) == before


def test_transfer_to_the_same_account_is_refused(alice):
    r = create(alice, toAccount=alice.account)
    assert r.status_code == 422
    assert r.json()["error"] == "same_account"


def test_unknown_destination_is_refused(alice):
    r = create(alice, toAccount="0000-0000")
    assert r.status_code == 422
    assert r.json()["error"] == "destination_account_invalid"


def test_idempotency_key_is_required(alice):
    r = alice.post("/api/transfers", {"fromAccount": alice.account, "toAccount": ACCOUNTS["bob"], "amount": 1})
    assert r.status_code == 400
    assert r.json()["error"] == "idempotency_key_required"


def test_errors_do_not_leak_internals(alice):
    r = alice.http.post("/api/transfers", content=b'{"fromAccount": ', headers=alice.headers(
        {"Content-Type": "application/json", "Idempotency-Key": new_key()}))
    assert r.status_code == 400
    text = r.text.lower()
    for marker in ("exception", "jackson", "org.", "java.", "sql", "trace"):
        assert marker not in text
