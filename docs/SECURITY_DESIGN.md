# Security design and threat model

PayProof is a small payment API with one job: move synthetic money between two accounts only when the owner approved that exact transfer, exactly once. This document states what must always hold, what could break it, and which control and which test cover each threat.

## Scope

| In scope | Out of scope (this release) |
|---|---|
| Spring Boot API, PostgreSQL schema and roles, the static web client | Android client, device attestation, hardware-backed keys |
| Login, bearer tokens, approval keys | Multi-factor login, password reset, account recovery |
| Transfer lifecycle, approval, idempotency, concurrency | Fraud scoring, limits per day, notifications |
| Local deployment with Docker Compose | TLS termination, WAF, rate limiting at the edge, hosting |

All data is synthetic. The lab is meant to run on `127.0.0.1` only.

## Architecture and trust boundaries

```mermaid
flowchart LR
    subgraph Browser["Browser (untrusted)"]
        UI["Web client<br/>static JS"]
        KEY[("Approval key<br/>WebCrypto P-256,<br/>non-extractable")]
    end
    subgraph Host["Docker host, published on 127.0.0.1:8080"]
        API["PayProof API<br/>Spring Boot, non-root,<br/>read-only filesystem"]
        subgraph Internal["internal network, no published port"]
            DB[("PostgreSQL<br/>schema owner: payproof_migrator<br/>runtime role: payproof_app")]
        end
    end
    UI -- "B1: HTTP + bearer token" --> API
    KEY -. "signs approval text" .- UI
    API -- "B2: JDBC as payproof_app" --> DB
```

- **B1, client to API.** Everything the client sends is untrusted: identity comes from the token, never from the body; the client cannot set status, owner or version; amounts and account numbers are validated; the approval is checked by signature, not by a client flag.
- **B2, API to database.** The API connects as `payproof_app`, which owns nothing. It cannot alter the schema, and it can only insert into the ledger and the audit trail (no update, no delete). Migrations run as a separate role.
- The browser holds the approval private key. The server stores only public keys and SHA-256 hashes of bearer tokens.

## Financial invariants

| Id | Invariant | Enforced by |
|---|---|---|
| I1 | A balance is never negative. | Balance check after locking the account; `UPDATE ... WHERE balance >= amount`; `CHECK (balance >= 0)` |
| I2 | Money is conserved: every balance equals the sum of its ledger entries, and each executed transfer is one debit and one equal credit. | Both entries and both balance updates in one transaction; ledger append-only for the app role |
| I3 | A transfer moves money at most once. | Transfer row lock; conditional `UPDATE ... WHERE status = 'PENDING_APPROVAL' AND version = ?`; unique index on (transfer, account) in the ledger; at most one `USED` challenge per transfer |
| I4 | Only the owner can see or act on a transfer, account or approval key. | The owner is part of every query's `WHERE` clause |
| I5 | Money moves only with a valid approval: a signature by one of the owner's active keys over the server's text for the current version of the transfer, with an open, unexpired, single-use challenge. | `TransferService.approve` |
| I6 | A request retried with the same `Idempotency-Key` has at most one effect and gets the same answer. | `IdempotencyService`: the stored response is written in the same transaction as the effect |
| I7 | Only the server changes a transfer's state. | Request records list the accepted fields; unknown fields are rejected (`400 malformed_request`) |

The JUnit suite checks I1-I3 across the whole database after every test (`IntegrationTest.ledgerIsConsistent`), and `make reconcile` checks I2 on the running lab.

## Transfer lifecycle

```mermaid
stateDiagram-v2
    [*] --> PENDING_APPROVAL: create (Idempotency-Key)
    PENDING_APPROVAL --> PENDING_APPROVAL: change recipient or amount (version + 1, open challenges closed)
    PENDING_APPROVAL --> EXECUTED: valid approval, enough money
    PENDING_APPROVAL --> FAILED: valid approval, not enough money
    PENDING_APPROVAL --> CANCELLED: owner cancels
    PENDING_APPROVAL --> EXPIRED: 15 minutes pass
    EXECUTED --> [*]
    FAILED --> [*]
    CANCELLED --> [*]
    EXPIRED --> [*]
```

Balance is checked when the transfer executes, not when it is created; creating a transfer reserves nothing.

## Approval protocol

1. **Key registration.** The browser creates an ECDSA P-256 key pair with WebCrypto (`extractable: false`) and sends the public key with the account password. Re-entering the password means a stolen bearer token alone cannot add a key. Up to 5 active keys per user. Revoking a key also needs the password, so a stolen token cannot remove the owner's keys either.
2. **Challenge.** `POST /api/transfers/{id}/challenge` creates a challenge with a 32-byte random nonce and a 2-minute expiry (never after the transfer's own expiry), closes any earlier open challenge, and returns the text to sign:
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
   nonce:<base64url>
   expires:<ISO-8601>
   ```
   The client shows the recipient, amount and expiry parsed from this text, so the user approves what is signed.
3. **Approve.** `POST /api/transfers/{id}/approve` with `challengeId`, `deviceId`, `signature` and an `Idempotency-Key`. In one transaction the server locks the transfer, checks it is pending and not expired, checks the challenge belongs to this transfer, is open, unexpired and for the current version, checks the key belongs to the caller and is active (and holds its row with `FOR SHARE`, so a revocation either finishes before this check or waits until the approval has committed), **rebuilds the text from the database** and verifies the signature (`SHA256withECDSAinP1363Format`). It then locks both accounts in id order, reads the clock again and re-checks both deadlines (a request that waited for a lock is judged when the money would move), closes the challenge as `USED`, checks the balance and moves the money.
4. **Failures.** Three wrong signatures close the challenge. Every refusal is written to the audit trail. Each audit event carries the request id, the user (when there is one), the action, the outcome, a reason code and the peer address; a token that is not valid is reported in the log only.

Because the text is rebuilt from stored data, a change to the recipient or amount after signing makes the signature invalid even without the other checks; changing a transfer also closes its open challenges and bumps its version.

## Threats, controls and tests

Test names: `J:` JUnit + Testcontainers (`backend/src/test`), `P:` black-box API tests (`tests/api`), `M:` mutation check (`scripts/mutation_check.py`).

| Id | Threat | Control | Tests |
|---|---|---|---|
| TH-01 | Read or act on another user's transfer, account or key (BOLA) | Owner in every query; the same `404` whether the object is foreign or missing; foreign attempts audited as `foreign_transfer` | J: `ObjectAuthorizationTest`; P: `test_access_control.py`; M: M1 |
| TH-02 | Client sets server-owned state (`status`, `approved`, `ownerId`, `version`) | Records with explicit fields; unknown properties rejected | J: `clientCannotSetServerOwnedFields`; P: `test_server_owned_fields_cannot_be_sent` |
| TH-03 | Amount manipulation: negative, zero, fractions, strings, overflow, above limit | Bean validation, strict JSON typing (no float-to-int or string coercion), limit of 50,000,000 VND, `CHECK (amount > 0)` | P: `test_bad_amounts_are_refused` |
| TH-04 | Change recipient or amount after the user approved | Signature over server-rebuilt text with version; change closes challenges | J: `changingTheTransferVoidsTheOutstandingApproval`, `signatureMustCoverTheServersTextExactly`; P: `test_approval.py` |
| TH-05 | Reuse the approval of a small transfer for a large one | Challenge must belong to the transfer being approved | J: `challengeOfOneTransferCannotApproveAnother`; P: same name |
| TH-06 | Replay a captured approval request | Challenge single-use; transfer no longer pending; unique `USED` challenge | P: `test_replaying_an_approval_under_a_new_key_moves_no_money`; M: M3 |
| TH-07 | Duplicate execution when a client retries after a timeout | DB-backed idempotency keys, response stored with the effect | J: `retryWithTheSameKeyReplaysTheStoredResult`, `sameKeyWithADifferentBodyIsRefused`, `parallelCreatesWithOneKeyMakeOneTransfer`; M: M5 |
| TH-08 | Race conditions: double execution, overdraft, deadlock | Row locks (transfer, then accounts in id order), conditional updates, DB constraints | J: `parallelApprovalsOfOneTransferExecuteOnce`, `parallelApprovalsCannotOverdraw`, `transfersInOppositeDirectionsDoNotDeadlock`; P: `test_parallel_*`; M: M4 |
| TH-09 | Stolen bearer token used to move money | Token cannot approve without a registered key; adding a key needs the password | J: `registeringAKeyNeedsThePasswordAndAP256Key`; P: `test_registering_an_approval_key_needs_the_password`; M: M8 |
| TH-10 | Approve with another user's key, an unregistered key or a revoked key | Key must belong to the caller and be active; signature checked against the stored key | J: `anotherUsersKeyOrARevokedKeyCannotApprove`; P: `test_someone_elses_key_cannot_approve`, `test_unregistered_key_*`, `test_revoked_key_cannot_approve`; M: M6, M7 |
| TH-11 | Password guessing | BCrypt; 5 failures lock for 15 minutes; unknown user costs the same hash work and gets the same answer | J: `AuthenticationTest`; M: M9 |
| TH-12 | Token used after logout or expiry | Server-side token table with expiry (30 minutes) and revocation | J: `tokenStopsWorkingAfterLogoutAndAfterExpiry`; P: `test_token_is_dead_after_logout` |
| TH-13 | Script injection or framing in the browser | Strict CSP (`script-src 'self'`, no inline script), `frame-ancestors 'none'`, all output through `textContent` | P: `test_browser_protections.py` |
| TH-14 | Error messages reveal internals | Central error handler, fixed messages, no stack traces | P: `test_errors_do_not_leak_internals` |
| TH-15 | Leaked app DB credentials or a future SQL injection used to rewrite history | `payproof_app` cannot alter schema, update/delete ledger and audit, or change password hashes and approval keys (column-level `UPDATE`); token hashes only; parameterized SQL everywhere | J: `DatabasePrivilegesTest` |
| TH-16 | A revoked key or an expired challenge slips through while the request waits for a lock | Key row held `FOR SHARE` during approval; deadlines checked again after the account locks | J: `ApprovalTimingTest`; M: M10, M11 |
| TH-17 | One user fills the database (OWASP API4) | At most 20 pending transfers per user, counted under a lock on the user row | J: `oneUserCannotKeepMoreThanTwentyTransfersPending`; M: M12 |
| TH-18 | Stolen bearer token used to remove the owner's approval keys | Revocation needs the password | J: `anotherUsersKeyOrARevokedKeyCannotApprove`; P: `test_revoked_key_cannot_approve`; M: M13 |

## Decisions and trade-offs

- **Bearer token in a header, not a cookie.** A cross-site request cannot attach it, so CSRF protection is unnecessary. The cost: the web client keeps the token in `sessionStorage`, readable by script on the origin. The strict CSP is the mitigation, and a stolen token still cannot approve a transfer.
- **ECDSA P-256 with SHA-256.** It is what WebCrypto, WebAuthn (ES256) and Android StrongBox support, which keeps a later Android client on the same protocol. P-384 would also work in the browser and the JDK but not in StrongBox. Neither curve resists a quantum attacker; moving to a post-quantum signature such as ML-DSA would need support on every client platform and is not attempted here.
- **What the browser key protects, and what it does not.** A non-extractable WebCrypto key cannot be copied out by script, but script running on the page (an XSS) can still ask the browser to sign. It is not hardware-backed and the server cannot attest where it lives. It shows the protocol; it is not a claim of device security.
- **`404` for another user's object.** It hides whether an id exists. Account numbers, by contrast, are meant to be shared, so creating a transfer to an unknown number answers `destination_account_invalid`; that allows enumerating account numbers, which in a real system is handled by rate limits and monitoring.
- **Lockout can be abused** to lock someone out on purpose. A real system would add per-IP throttling and a second factor; both are out of scope here.
- **Idempotency semantics.** Keys are per user, 8-64 characters, required on create and approve. A retry must resend the same body. ECDSA signatures are randomized, so a client that signs again on retry sends a different body and gets `422 idempotency_key_reused`; the web client signs once per challenge and reuses the signature. Records are not pruned in this release.
- **READ COMMITTED plus explicit locks** rather than SERIALIZABLE: each lock is visible in the code and can be explained, and there is no retry loop for serialization failures. Rows whose keys never change (accounts, users) are locked `FOR NO KEY UPDATE`, which serializes balance and login-counter updates but does not block the foreign-key checks of other requests that insert rows referring to them.
- **Revocation needs the password.** It makes revoking a lost device one step slower; in exchange, a stolen token cannot strip the owner of every approval key.

## Known limitations

- Local lab only: no TLS, no edge rate limiting, no hosting. Every request that reaches the API is audited, so request volume, not only pending transfers, would need a rate limit in front of it.
- The runtime database role must be able to change balances and append ledger entries. With leaked application credentials an attacker could change a balance directly and even add matching ledger rows; moving all postings into one database function owned by a separate role would close that and is not done here.
- No refunds, reversals, daily limits or fraud rules.
- Idempotency records and expired tokens are kept indefinitely.
- The audit trail is in the same database as the data it records.
- Approval keys live in the browser profile; clearing site data loses the key (register a new one).
