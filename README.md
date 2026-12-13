# PayProof

A payment API and web client built to show one thing well: **money moves only when its owner approved that exact transfer, and only once**, even under tampering, replay, retries and concurrent requests.

All money, users and accounts are synthetic. This is a security engineering portfolio project, not a banking product.

**Status: LOCAL VERIFIED.** The lab runs on your machine with Docker Compose; nothing is hosted.

## What it does

Four synthetic users can send VND to each other. A transfer is created as `PENDING_APPROVAL`; to execute it, the owner's browser signs the transfer's details with an ECDSA P-256 key it cannot export (WebCrypto), and the server checks that signature against what is stored before it moves the money in one database transaction.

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
    A->>D: lock transfer, rebuild text from stored data, verify signature,<br/>close challenge, lock both accounts, check balance,<br/>debit + credit + 2 ledger entries, EXECUTED
    A-->>B: 200 EXECUTED (a retry with the same key gets the same answer)
```

## Security controls

| Threat | Control |
|---|---|
| Acting on someone else's transfer or account (BOLA) | Owner in every SQL `WHERE`; same `404` for foreign and missing objects; foreign attempts audited |
| Changing recipient or amount after approval | Signature over text rebuilt from the database, including the version; any change closes open challenges |
| Reusing an approval for another transfer, replaying it | Challenge tied to one transfer and version, single use, 2-minute expiry, 32-byte nonce |
| Duplicate execution on retry | Database-backed `Idempotency-Key`: the response is stored in the same transaction as the effect |
| Revocation or expiry racing an approval that waits for a lock | Key row held during approval; deadlines checked again when the money moves |
| One user filling the database | At most 20 pending transfers per user |
| Double spend, overdraft, deadlock under concurrency | Row locks (transfer, then accounts in id order), conditional updates, `CHECK (balance >= 0)`, unique ledger index per transfer and account |
| Stolen bearer token | Cannot approve without a registered key; adding or revoking a key needs the password |
| Client-controlled state and amount tricks | Explicit request records, unknown and duplicate JSON fields refused, no float or string coercion, 50,000,000 VND limit |
| Password guessing, stale sessions | BCrypt, 5-failure lockout, same answer for unknown users, 30-minute server-side tokens with logout |
| Browser attacks | Strict CSP without inline script, `frame-ancestors 'none'`, output via `textContent` |
| Leaked database credentials | App role cannot change the schema, rewrite the ledger and audit trail, or replace password hashes and keys; only token hashes stored |

Details, invariants and trade-offs: [docs/SECURITY_DESIGN.md](docs/SECURITY_DESIGN.md).

## Quick start

Requires Docker with Compose v2, Python 3.12+ with [uv](https://docs.astral.sh/uv/), and `openssl`. Java 21 and Maven for the JUnit suite.

```sh
make up              # http://127.0.0.1:8080, users alice, bob, mallory, carol
cat .secrets/password_alice
make demo-attacks    # each attack and the server's answer
make reconcile       # balances against the ledger
```

Walkthrough: [docs/DEMO.md](docs/DEMO.md). API: [docs/API.md](docs/API.md).

## Verification

| Check | Command | Result |
|---|---|---|
| JUnit + Testcontainers (PostgreSQL 18): authorization, approval binding, idempotency, concurrency and lock timing, limits, lockout, database privileges; ledger invariants checked after every test | `make test` | 38 passed |
| Black-box API tests against a freshly reset lab (pytest) | `make api-test` | 39 passed |
| Mutation check: 13 controls removed one at a time in a copy; a test must fail each time | `make mutation` | 13/13 caught |
| Ledger reconciliation on the lab after the tests | `make reconcile` | all balances match the ledger |
| Semgrep, gitleaks, Trivy (dependencies and image) | `make scan` | 0 findings |

Run on 2026-12-13; outputs in [docs/verification/](docs/verification/), summary in [FINAL_ACCEPTANCE.md](FINAL_ACCEPTANCE.md).

Security assessment with findings, fixes and retests: [docs/SECURITY_ASSESSMENT.md](docs/SECURITY_ASSESSMENT.md).

## Layout

```
backend/     Spring Boot 4 (Java 21) API, Flyway migrations, static web client
db/init/     PostgreSQL roles: schema owner and least-privilege runtime role
tests/api/   black-box security tests and the attack demo (Python)
scripts/     secrets, mutation check, reconciliation
docs/        design, API, demo, assessment
```

## Limitations

- Local lab only: no TLS, hosting or edge rate limiting.
- The approval key lives in the browser profile. It cannot be exported by script, but script on the page could still use it, it is not hardware-backed, and the server cannot attest where it is.
- No refunds, daily limits, fraud rules, multi-factor login or account recovery.
- An Android client using Android Keystore on the same approval protocol is planned, not built.
