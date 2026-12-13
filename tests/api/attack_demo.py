"""Live demo: try each attack against the local lab and print what the server answers.

Run from the repository root with `make demo-attacks` (the lab must be up).
Only for your own local lab.
"""

from concurrent.futures import ThreadPoolExecutor

from conftest import ACCOUNTS, Client, new_key


def show(title: str, response, note: str = "") -> None:
    body = response.json() if response.content else {}
    answer = body.get("error") or body.get("status") or ""
    print(f"  {title:<58} -> {response.status_code} {answer}{('   ' + note) if note else ''}")


def main() -> None:
    alice, mallory = Client("alice"), Client("mallory")
    device = alice.register_device()
    try:
        print("\n1. Normal transfer: alice sends 200,000 VND to bob, signed on her device")
        t = alice.create_transfer(ACCOUNTS["bob"], 200_000)
        c = alice.challenge(t["id"])
        print("   text alice signs:\n     " + c["payload"].replace("\n", "\n     "))
        signature = device.sign(c["payload"])
        key = new_key()
        show("approve", alice.approve(t["id"], c, device, key=key, signature=signature))

        print("\n2. Replay and retry")
        show("same request again, same Idempotency-Key (client retry)",
             alice.approve(t["id"], c, device, key=key, signature=signature), "stored answer, no second debit")
        show("captured request replayed with a new key",
             alice.approve(t["id"], c, device, signature=signature))

        print("\n3. Another user (mallory, a valid customer) goes after alice's transfer")
        t2 = alice.create_transfer(ACCOUNTS["bob"], 50_000)
        show("mallory reads it", mallory.get(f"/api/transfers/{t2['id']}"))
        show("mallory redirects it to herself",
             mallory.patch(f"/api/transfers/{t2['id']}", {"toAccount": ACCOUNTS["mallory"]}))
        show("mallory spends from alice's account",
             mallory.post("/api/transfers", {"fromAccount": ACCOUNTS["alice"], "toAccount": ACCOUNTS["mallory"],
                                             "amount": 1_000_000}, key=new_key()))

        print("\n4. Tampering after approval")
        c2 = alice.challenge(t2["id"])
        approved = device.sign(c2["payload"])
        forged = c2["payload"].replace("amount:50000", "amount:4000000")
        show("signature over edited text (amount 4,000,000)",
             alice.approve(t2["id"], c2, device, signature=device.sign(forged)))
        alice.patch(f"/api/transfers/{t2['id']}", {"toAccount": ACCOUNTS["mallory"], "amount": 4_000_000})
        show("transfer changed after signing, old signature sent",
             alice.approve(t2["id"], c2, device, signature=approved))

        print("\n5. Client-controlled fields and bad amounts")
        show('body with "status": "EXECUTED"',
             alice.post("/api/transfers", {"fromAccount": alice.account, "toAccount": ACCOUNTS["bob"], "amount": 1,
                                           "status": "EXECUTED"}, key=new_key()))
        show("amount -1000000",
             alice.post("/api/transfers", {"fromAccount": alice.account, "toAccount": ACCOUNTS["bob"],
                                           "amount": -1_000_000}, key=new_key()))

        print("\n6. Race: 16 parallel approvals of one signed transfer")
        t3 = alice.create_transfer(ACCOUNTS["bob"], 10_000)
        c3 = alice.challenge(t3["id"])
        sig3 = device.sign(c3["payload"])
        with ThreadPoolExecutor(16) as pool:
            codes = list(pool.map(lambda _: alice.approve(t3["id"], c3, device, signature=sig3).status_code, range(16)))
        print(f"  status codes: {sorted(codes)}")
        print(f"  executed {codes.count(200)} time(s)")
    finally:
        alice.revoke_device(device)
        alice.close()
        mallory.close()
    print("\nCheck the ledger with `make reconcile` and the audit trail with `make audit`.")


if __name__ == "__main__":
    main()
