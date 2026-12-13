# Demo script (about 8 minutes)

Everything runs locally. Prerequisites: Docker with Compose v2, Python 3.12+ with `uv`, `openssl`. Java 21 and Maven are only needed for `make test` and `make mutation`.

## 0. Start (1 minute)

```sh
make up          # builds the API image, creates random passwords in .secrets/, starts PostgreSQL and the API
cat .secrets/password_alice
```

Open http://127.0.0.1:8080 and sign in as `alice`.

## 1. A normal transfer in the browser (2 minutes)

1. **Approval device**: enter alice's password and register the browser. The browser creates a P-256 key it cannot export; the server receives only the public key.
2. **New transfer**: to `9704-0002` (bob), 200000 VND. The transfer is `PENDING_APPROVAL`; no money has moved.
3. **Request approval**: the page shows the recipient, amount and expiry, read from the exact text the server wants signed (open "Text that will be signed").
4. **Approve and sign**: status becomes `EXECUTED`. In **Overview**, the statement shows the debit.

Point to make: the server, not the page, decides that the transfer executes. It accepts only a signature by alice's registered key over that exact text.

## 2. Tampering in the browser (1 minute)

1. Create another transfer and press **Request approval**.
2. In "Change pending transfer", change the amount and save. The transfer is now version 2.
3. Press **Approve and sign**: refused with `challenge_closed`. The approval was for version 1.

## 3. The attacks, from the terminal (2 minutes)

```sh
make demo-attacks
```

It prints each attempt and the server's answer: a retry with the same Idempotency-Key gets the stored answer (no second debit); a replay is refused; mallory gets `404` on alice's transfer and cannot spend from alice's account; a signature over edited text and an old signature after a change are refused; `"status": "EXECUTED"` and negative amounts are rejected; 16 parallel approvals of one transfer execute once.

## 4. Did the money add up? (1 minute)

```sh
make reconcile   # every balance equals the sum of its ledger entries; executed transfers have two entries
make audit       # the refusals above, including mallory's foreign_transfer attempts
```

## 5. How do we know the tests test anything? (1 minute, optional)

```sh
make mutation    # about 5 minutes; removes each control in a copy of the code and expects tests to fail
```

The result is a table like `M1 transfer queries ignore the owner ... KILLED`. A `SURVIVED` line would mean a control with no test behind it.

## Reset

`make reset` wipes the database and recreates the four synthetic users. `make down` stops the lab and keeps the data.
