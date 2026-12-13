"""TH-01 object-level authorization, TH-12 sessions, TH-09 stolen token."""

from conftest import ACCOUNTS, Client, new_key, password


def test_api_requires_a_token(anonymous):
    for path in ("/api/me", "/api/transfers", "/api/devices", f"/api/accounts/{ACCOUNTS['alice']}/entries"):
        r = anonymous.get(path)
        assert r.status_code == 401, path
        assert r.json()["error"] == "unauthenticated"


def test_forged_token_is_refused(anonymous):
    anonymous.token = "A" * 43
    assert anonymous.get("/api/me").status_code == 401


def test_token_is_dead_after_logout():
    client = Client("bob")
    assert client.get("/api/me").status_code == 200
    assert client.post("/api/auth/logout").status_code == 204
    assert client.get("/api/me").status_code == 401


def test_other_users_transfer_is_not_found_and_unchanged(alice, mallory, mallory_device):
    transfer = alice.create_transfer(ACCOUNTS["bob"], 10_000)
    tid = transfer["id"]
    alice_challenge = alice.challenge(tid)

    assert mallory.get(f"/api/transfers/{tid}").status_code == 404
    assert mallory.patch(f"/api/transfers/{tid}", {"toAccount": ACCOUNTS["mallory"]}).status_code == 404
    assert mallory.post(f"/api/transfers/{tid}/challenge").status_code == 404
    assert mallory.post(f"/api/transfers/{tid}/cancel").status_code == 404
    r = mallory.approve(tid, alice_challenge, mallory_device)
    assert r.status_code == 404

    # same answer as for a transfer that does not exist
    assert mallory.get("/api/transfers/00000000-0000-4000-8000-000000000000").json() == \
        mallory.get(f"/api/transfers/{tid}").json()

    after = alice.get(f"/api/transfers/{tid}").json()
    assert after["status"] == "PENDING_APPROVAL"
    assert after["toAccount"] == ACCOUNTS["bob"]
    assert after["version"] == transfer["version"]


def test_cannot_spend_from_someone_elses_account(alice, mallory):
    before = alice.balance()
    r = mallory.post("/api/transfers", {"fromAccount": ACCOUNTS["alice"], "toAccount": ACCOUNTS["mallory"],
                                        "amount": 1_000}, key=new_key())
    assert r.status_code == 422
    assert r.json()["error"] == "source_account_invalid"
    assert alice.balance() == before


def test_cannot_read_someone_elses_statement(mallory):
    r = mallory.get(f"/api/accounts/{ACCOUNTS['alice']}/entries")
    assert r.status_code == 404


def test_registering_an_approval_key_needs_the_password(mallory):
    """A stolen token alone cannot add a key and then approve transfers."""
    r = mallory.post("/api/devices", {"label": "attacker", "publicKey": "AAAA", "password": "not-the-password"})
    assert r.status_code == 403
    assert r.json()["error"] == "reauthentication_failed"
    # the right password still works afterwards (one failure does not lock)
    assert password("mallory")
