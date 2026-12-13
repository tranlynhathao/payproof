"""TH-06 replay, TH-07 duplicate execution on retry, TH-08 races."""

from concurrent.futures import ThreadPoolExecutor

import pytest

from conftest import ACCOUNTS, new_key


def test_retry_with_the_same_key_returns_the_first_result(alice, bob, alice_device):
    t = alice.create_transfer(ACCOUNTS["bob"], 7_000)
    c = alice.challenge(t["id"])
    key = new_key()
    # ECDSA signatures are randomized: a retry must resend the same signature,
    # a fresh one is a different request body (idempotency_key_reused)
    signature = alice_device.sign(c["payload"])
    first = alice.approve(t["id"], c, alice_device, key=key, signature=signature)
    assert first.status_code == 200
    bob_after_first = bob.balance()

    resigned = alice.approve(t["id"], c, alice_device, key=key)
    assert resigned.status_code == 422
    assert resigned.json()["error"] == "idempotency_key_reused"

    retry = alice.approve(t["id"], c, alice_device, key=key, signature=signature)
    assert retry.status_code == 200
    assert retry.headers.get("Idempotent-Replayed") == "true"
    assert retry.json() == first.json()
    assert bob.balance() == bob_after_first


def test_replaying_an_approval_under_a_new_key_moves_no_money(alice, bob, alice_device):
    t = alice.create_transfer(ACCOUNTS["bob"], 7_000)
    c = alice.challenge(t["id"])
    assert alice.approve(t["id"], c, alice_device).status_code == 200
    bob_after = bob.balance()

    replay = alice.approve(t["id"], c, alice_device)  # same captured body, fresh key
    assert replay.status_code == 409
    assert replay.json()["error"] == "transfer_not_pending"
    assert bob.balance() == bob_after


def test_create_retry_does_not_duplicate_the_transfer(alice):
    key = new_key()
    body = {"fromAccount": alice.account, "toAccount": ACCOUNTS["bob"], "amount": 3_000}
    with ThreadPoolExecutor(8) as pool:
        responses = list(pool.map(lambda _: alice.post("/api/transfers", body, key=key), range(8)))
    assert {r.status_code for r in responses} == {201}
    assert len({r.json()["id"] for r in responses}) == 1


def test_parallel_approvals_execute_once(alice, bob, alice_device):
    t = alice.create_transfer(ACCOUNTS["bob"], 11_000)
    c = alice.challenge(t["id"])
    signature = alice_device.sign(c["payload"])
    bob_before = bob.balance()
    with ThreadPoolExecutor(16) as pool:
        responses = list(pool.map(lambda _: alice.approve(t["id"], c, alice_device, signature=signature), range(16)))
    codes = sorted(r.status_code for r in responses)
    assert codes.count(200) == 1, codes
    assert set(codes) <= {200, 409}
    assert bob.balance() == bob_before + 11_000


def test_parallel_approvals_cannot_overdraw(carol_pair):
    carol, device = carol_pair
    amount = 30_000
    start = carol.balance()
    if start < 2 * amount:
        pytest.skip("carol's balance is spent; run `make api-test`, which resets the lab")
    transfers = [carol.create_transfer(ACCOUNTS["alice"], amount) for _ in range(10)]
    signed = []
    for t in transfers:
        c = carol.challenge(t["id"])
        signed.append((t["id"], c))
    with ThreadPoolExecutor(10) as pool:
        responses = list(pool.map(lambda tc: carol.approve(tc[0], tc[1], device), signed))

    executed = [r for r in responses if r.status_code == 200]
    refused = [r for r in responses if r.status_code == 422]
    assert len(executed) == start // amount
    assert all(r.json()["error"] == "insufficient_funds" for r in refused)
    assert len(executed) + len(refused) == 10
    assert carol.balance() == start - len(executed) * amount >= 0
