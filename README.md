# PayProof

[![ci](https://github.com/tranlynhathao/payproof/actions/workflows/ci.yml/badge.svg)](https://github.com/tranlynhathao/payproof/actions/workflows/ci.yml)

A payment API and web client built around one property: **money moves only when its owner approved that exact transfer, and only once**, even under tampering, replay, retries and concurrent requests.

All money, users and accounts are synthetic. PayProof is a security engineering portfolio project, not a banking product.

**Status: LOCAL VERIFIED.** The lab runs on your machine with Docker Compose and in GitHub Actions; no backend is hosted. Tested revision: `86dbef8` (tree `6293a0a`); later commits change only documentation and CI. Results: [FINAL_ACCEPTANCE.md](FINAL_ACCEPTANCE.md).

| Approval: the user sees and signs the exact transfer | Overview: balances, transfers and the ledger statement |
|---|---|
| ![Approval card showing the text that will be signed](docs/images/approval.png) | ![Account overview with transfers and ledger statement](docs/images/overview.png) |

## Contents

- [Architecture](#architecture)
- [Transaction signing with ECDSA P-256](#transaction-signing-with-ecdsa-p-256)
- [Challenge lifecycle](#challenge-lifecycle)
- [Authorization](#authorization)
- [Idempotency](#idempotency)
- [PostgreSQL concurrency](#postgresql-concurrency)
- [Ledger reconciliation](#ledger-reconciliation)
- [Security testing](#security-testing)
- [Limitations and residual risk](#limitations-and-residual-risk)
- [Reproduce](#reproduce)

## Architecture

```mermaid
flowchart LR
    B["Browser client<br/>vanilla JS, WebCrypto<br/>non-extractable P-256 key"] -- "bearer token, Idempotency-Key,<br/>signature" --> A["PayProof API<br/>Spring Boot 4, Java 21<br/>Spring Security 7"]
    A -- "JdbcClient, explicit SQL<br/>role payproof_app" --> D[("PostgreSQL 18")]
    M["Flyway migrations<br/>role payproof_migrator"] --> D
```

- **API.** Spring Boot 4 with Spring Security 7 and Jackson 3 on Java 21. Every query is written by hand with `JdbcClient`, so each lock and each owner filter is visible in the code. Request bodies are explicit records; unknown or duplicate JSON fields are refused and numbers are never coerced from strings or floats.
- **Database.** PostgreSQL 18. `payproof_migrator` owns the schema and runs the Flyway migrations. The application connects as `payproof_app`, which cannot change the schema, cannot update or delete ledger and audit rows, and may update only `users(failed_logins, locked_until)` and `devices(revoked_at)`. `DatabasePrivilegesTest` checks each of these refusals.
- **Client.** A static page served by the API under a strict Content Security Policy (no inline script, `frame-ancestors 'none'`); all output goes through `textContent`.

The approval sequence:

```mermaid
sequenceDiagram
    participant B as Browser (holds approval key)
    participant A as PayProof API
    participant D as PostgreSQL
    B->>A: POST /api/transfers (Idempotency-Key)
    A->>D: insert transfer, version 1, PENDING_APPROVAL
    B->>A: POST /api/transfers/{id}/challenge
    A->>D: store challenge (nonce, expiry, version)
    A-->>B: text to sign: transfer, version, recipient, amount, nonce, expiry
    Note over B: user sees recipient and amount, signs with the key
    B->>A: POST /api/transfers/{id}/approve (challengeId, deviceId, signature, Idempotency-Key)
    A->>D: lock transfer, rebuild text from stored data, verify signature,<br/>lock both accounts, re-check deadlines, close challenge,<br/>check balance, debit + credit + 2 ledger entries, EXECUTED
    A-->>B: 200 EXECUTED (a retry with the same key gets the same answer)
```

Design details, invariants and the threat table (TH-01 to TH-18): [docs/SECURITY_DESIGN.md](docs/SECURITY_DESIGN.md). API reference: [docs/API.md](docs/API.md).

## Transaction signing with ECDSA P-256

1. **Key registration.** The browser generates an ECDSA P-256 key pair with WebCrypto (`extractable: false`) and keeps it in IndexedDB. It sends the public key together with the account password, so a bearer token alone cannot add a key. At most 5 active keys per user.
2. **What is signed.** The server returns a canonical text that binds the approval to one challenge, one transfer and one version of that transfer:
   ```
   PAYPROOF-APPROVAL-V1
   challenge:<uuid>
   transfer:<uuid>
   version:<n>
   from:<account>
   to:<account>
   to_name:<recipient name>
   amount:<integer VND>
   currency:VND
   nonce:<base64url, 32 random bytes>
   expires:<ISO-8601>
   ```
   The client parses the recipient, amount and expiry from this text and shows them, so the user approves what is signed.
3. **Verification.** The server never trusts text sent by the client. It **rebuilds the text from the database** and verifies the 64-byte P1363 signature with `SHA256withECDSAinP1363Format` against one of the caller's active keys. A change to the recipient or amount after signing therefore invalidates the signature, independently of the other checks.

## Challenge lifecycle

```mermaid
stateDiagram-v2
    [*] --> OPEN: POST /challenge (32-byte nonce, 2-minute expiry)
    OPEN --> USED: valid signature, money moved in the same transaction
    OPEN --> SUPERSEDED: a newer challenge for the same transfer
    OPEN --> TRANSFER_CHANGED: recipient or amount changed (version + 1)
    OPEN --> TRANSFER_CLOSED: transfer cancelled or expired
    OPEN --> TOO_MANY_FAILURES: three wrong signatures
```

A challenge belongs to one transfer and one version, can be used once (a unique index allows at most one `USED` challenge per transfer), and expires after 2 minutes, never later than the transfer itself. It is closed as `USED` in the same transaction that moves the money. A request that waited for a lock is judged at the moment the money would move: the clock is read again after the account locks are taken and both deadlines are checked again. Transfers expire after 15 minutes in `PENDING_APPROVAL`, and a user may hold at most 20 pending transfers.

## Authorization

- **Object ownership.** Every query that reads or changes a transfer, account or key has the caller as owner in its `WHERE` clause. A foreign object and a missing object both return the same `404`, and foreign attempts are written to the audit trail.
- **Sessions.** BCrypt password hashes. Five wrong passwords lock the account for 15 minutes, with the same answer for unknown users. Bearer tokens are random, stored only as hashes, valid for 30 minutes and revoked on logout.
- **Step-up for keys.** Registering or revoking an approval key needs the password again, so a stolen token can neither add an attacker's key nor remove the owner's.
- **Approval.** Executing a transfer needs a valid signature by an active key of the transfer's owner. A token alone can create and change pending transfers but cannot move money.

## Idempotency

Creating and approving a transfer require an `Idempotency-Key` scoped to the user. The stored response is written **in the same database transaction as the effect**, so the effect never exists without its record or the record without its effect.

- Same key, same body: the stored response comes back with `Idempotent-Replayed: true` and nothing runs again.
- Same key, different body or endpoint: `422 idempotency_key_reused`.
- Parallel requests with one key create one transfer (`parallelCreatesWithOneKeyMakeOneTransfer`).

## PostgreSQL concurrency

The approval path takes its locks in one fixed order: the transfer row (`FOR UPDATE`), the challenge (`FOR UPDATE`), the approval key (`FOR SHARE`, so a revocation either commits before the check or waits until the approval has committed), then both accounts in id order (`ORDER BY id FOR NO KEY UPDATE`). The fixed order prevents deadlocks between transfers in opposite directions, and `FOR NO KEY UPDATE` does not block the foreign-key checks of concurrent ledger inserts.

The schema adds backstops: `CHECK (balance >= 0)`, a conditional `UPDATE ... WHERE status = 'PENDING_APPROVAL' AND version = ?`, and a unique ledger index on (transfer, account). The JUnit suite runs parallel approvals of one transfer (executed once), parallel approvals that together exceed the balance (no overdraft) and opposite-direction transfers (no deadlock). `ApprovalTimingTest` holds the account locks from a second database connection so that an approval waits behind them while its challenge expires or its key is revoked. The attack demo sends 16 parallel approvals of one transfer; it executes once.

## Ledger reconciliation

Balances never change without ledger entries. The invariants:

- I1: a balance is never negative;
- I2: every balance equals the sum of its ledger entries, and each executed transfer is one debit and one equal credit;
- I3: a transfer moves money at most once.

The JUnit suite checks I1 to I3 across the whole database after every test. On the running lab, `make reconcile` compares every balance with its ledger sum and counts executed transfers that lack two balanced entries ([output](docs/verification/reconcile.txt)).

## Security testing

| Check | Command | Result on the tested revision |
|---|---|---|
| JUnit + Testcontainers (PostgreSQL 18): authorization, approval binding, idempotency, concurrency and lock timing, limits, lockout, database privileges | `make test` | 38 passed |
| Black-box API tests (pytest) against a freshly reset lab | `make api-test` | 39 passed |
| Mutation check: 13 security controls removed one at a time in a temporary copy; a test must fail each time | `make mutation` | 13/13 killed |
| Attack walkthrough: BOLA, tampering, replay, challenge reuse, retry, races | `make demo-attacks` | every attack refused; 16 parallel approvals executed once |
| Ledger reconciliation after the tests | `make reconcile` | all balances equal their ledger sums, 0 unbalanced transfers |
| Semgrep (Java, JavaScript, secrets, SQL injection), gitleaks (working tree; CI also scans the full history), Trivy (dependencies and image, HIGH and CRITICAL) | `make scan` | no findings |

The same checks run in [GitHub Actions](https://github.com/tranlynhathao/payproof/actions/workflows/ci.yml) on every push. Local outputs are in [docs/verification/](docs/verification/).

A scan with no findings shows only that these tools, with these rule sets, reported nothing. It is not evidence that the application is free of vulnerabilities.

The [security assessment](docs/SECURITY_ASSESSMENT.md) lists 14 findings (F-01 to F-14) with their fixes, retests and the items accepted as residual risk. Its review sessions were run by an AI model, not by a person.

## Limitations and residual risk

- **Database credential compromise (F-08, partly fixed).** The application role can no longer replace password hashes or approval keys, but it must still update balances and append ledger rows. With leaked application credentials an attacker could change a balance directly and add matching ledger rows, and `make reconcile` would still pass. Moving all postings into one database function owned by a separate role would close this; it is not done.
- **Browser-held keys.** Script cannot export the approval key, but any script running in the page (after an XSS, or from a malicious extension) could still ask the browser to sign with it. The key is not hardware-backed, the server cannot attest where it lives, and clearing site data loses it. Browser signing is therefore not multi-factor authentication, not hardware-backed signing and not non-repudiation: it shows only that a key registered in that browser profile signed the text.
- **No automated browser tests.** The web client was checked by hand in a headless browser (Playwright, Chromium). No browser test suite runs in CI.
- **No independent human penetration test.** The reviews were AI-model sessions, and no dynamic scanner such as OWASP ZAP was run.
- **Local lab only.** No TLS, hosting or edge rate limiting. No refunds, daily limits, fraud rules, account recovery or mobile client. Idempotency records and expired tokens are kept indefinitely, and the audit trail lives in the same database it records.

## Reproduce

Requirements: Docker with Compose v2, Python 3.12+ with [uv](https://docs.astral.sh/uv/) and `openssl`; Java 21 and Maven for the JUnit suite and the mutation check.

```sh
git clone https://github.com/tranlynhathao/payproof.git && cd payproof
make up                 # http://127.0.0.1:8080; random passwords are created in .secrets/
cat .secrets/password_alice
make test               # JUnit + Testcontainers
make api-test           # wipes the lab database, then runs the black-box tests
make demo-attacks       # each attack and the server's answer
make reconcile          # balances against the ledger
make mutation           # about 5 minutes
make scan               # needs semgrep, gitleaks and trivy
make down               # stop, data kept (make reset wipes it)
```

Users: `alice`, `bob`, `mallory`, `carol`. A guided walkthrough is in [docs/DEMO.md](docs/DEMO.md).

## Layout

```
backend/     Spring Boot API, Flyway migrations, static web client, JUnit tests
db/init/     PostgreSQL roles: schema owner and least-privilege runtime role
tests/api/   black-box security tests and the attack demo (Python)
scripts/     secrets, mutation check, reconciliation
docs/        design, API, demo, assessment, verification outputs, screenshots
```

The commit IDs were reissued once before the first push, when the commit email was changed; the file trees did not change, so tree `6293a0a` is the tested code.
