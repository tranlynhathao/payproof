"""TH-04 tampering after approval, TH-05 approval reuse, TH-10 foreign or revoked keys."""

from conftest import ACCOUNTS, Client, Device


def entries_for(client, transfer_id):
    return [e for e in client.get(f"/api/accounts/{client.account}/entries").json() if e["transferId"] == transfer_id]


def test_signed_approval_executes_once(alice, bob, alice_device):
    alice_before, bob_before = alice.balance(), bob.balance()
    t = alice.create_transfer(ACCOUNTS["bob"], 200_000)
    c = alice.challenge(t["id"])
    assert f"amount:200000" in c["payload"].splitlines()
    assert f"to:{ACCOUNTS['bob']}" in c["payload"].splitlines()

    r = alice.approve(t["id"], c, alice_device)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "EXECUTED"
    assert alice.balance() == alice_before - 200_000
    assert bob.balance() == bob_before + 200_000
    [debit] = entries_for(alice, t["id"])
    assert debit["kind"] == "DEBIT" and debit["amount"] == -200_000


def test_changing_the_transfer_voids_the_earlier_signature(alice, alice_device):
    t = alice.create_transfer(ACCOUNTS["bob"], 10_000)
    c = alice.challenge(t["id"])
    signature = alice_device.sign(c["payload"])  # approved: 10,000 to bob

    changed = alice.patch(f"/api/transfers/{t['id']}", {"toAccount": ACCOUNTS["mallory"], "amount": 900_000})
    assert changed.status_code == 200 and changed.json()["version"] == 2

    r = alice.approve(t["id"], c, alice_device, signature=signature)
    assert r.status_code == 409
    assert r.json()["error"] == "challenge_closed"
    assert alice.get(f"/api/transfers/{t['id']}").json()["status"] == "PENDING_APPROVAL"


def test_signature_over_different_text_is_refused(alice, alice_device):
    t = alice.create_transfer(ACCOUNTS["bob"], 10_000)
    c = alice.challenge(t["id"])
    forged_text = c["payload"].replace("amount:10000", "amount:1")
    r = alice.approve(t["id"], c, alice_device, signature=alice_device.sign(forged_text))
    assert r.status_code == 422
    assert r.json()["error"] == "signature_invalid"


def test_challenge_of_one_transfer_cannot_approve_another(alice, alice_device):
    small = alice.create_transfer(ACCOUNTS["bob"], 1_000)
    large = alice.create_transfer(ACCOUNTS["bob"], 40_000_000)
    c_small = alice.challenge(small["id"])
    r = alice.approve(large["id"], c_small, alice_device)
    assert r.status_code == 422
    assert r.json()["error"] == "challenge_invalid"
    assert alice.get(f"/api/transfers/{large['id']}").json()["status"] == "PENDING_APPROVAL"


def test_someone_elses_key_cannot_approve(alice, mallory_device):
    t = alice.create_transfer(ACCOUNTS["bob"], 1_000)
    c = alice.challenge(t["id"])
    r = alice.approve(t["id"], c, mallory_device)
    assert r.status_code == 422
    assert r.json()["error"] == "device_invalid"


def test_unregistered_key_cannot_sign_for_a_registered_device(alice, alice_device):
    from cryptography.hazmat.primitives.asymmetric import ec
    impostor = Device(alice_device.id, ec.generate_private_key(ec.SECP256R1()))
    t = alice.create_transfer(ACCOUNTS["bob"], 1_000)
    c = alice.challenge(t["id"])
    r = alice.approve(t["id"], c, impostor)
    assert r.status_code == 422
    assert r.json()["error"] == "signature_invalid"


def test_revoked_key_cannot_approve():
    client = Client("bob")
    device = client.register_device()
    t = client.create_transfer(ACCOUNTS["alice"], 1_000)
    c = client.challenge(t["id"])
    refused = client.revoke_device(device, "not-the-password")
    assert refused.status_code == 403, "removing a key needs the password, like adding one"
    assert client.revoke_device(device).status_code == 204
    r = client.approve(t["id"], c, device)
    assert r.status_code == 403
    assert r.json()["error"] == "device_revoked"
    client.close()


def test_three_bad_signatures_close_the_challenge(alice, alice_device):
    t = alice.create_transfer(ACCOUNTS["bob"], 1_000)
    c = alice.challenge(t["id"])
    bad = alice_device.sign("something else")
    for _ in range(3):
        assert alice.approve(t["id"], c, alice_device, signature=bad).json()["error"] == "signature_invalid"
    r = alice.approve(t["id"], c, alice_device)  # now correctly signed
    assert r.status_code == 409
    assert r.json()["error"] == "challenge_closed"
